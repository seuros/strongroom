//! Bounded retention sweep.
//!
//! It marks sessions past their expiry, then deletes terminal sessions,
//! verification and recovery links and audit events older than the configured
//! retention. Delegated grants come first: the retirement sweep, then (after
//! the session classes) codes and disconnect receipts, lapsed grants,
//! personal access tokens, old spent refresh tokens, and clients nothing
//! references any more, children before parents.
//!
//! Each delegation stage locks its rows `FOR UPDATE SKIP LOCKED`, then deletes
//! them in a second statement that checks eligibility again with a fresh
//! snapshot, in one transaction. A row skipped because another transaction
//! holds it is deferred, not absent: a stage that leaves an eligible row
//! behind reports it in [`PruneReport::deferred`], so the sweep is not
//! drained. Prune takes no `users` lock and never waits on one.
//!
//! Every statement is bounded by `limit` rows and skips rows another sweep (or a
//! live request) has locked, so a sweep never blocks serving traffic and never
//! grows into an unbounded delete. Run it repeatedly until it reports nothing.
//!
//! Concurrent sweeps are safe, only wasteful: a daemon that sweeps on its own
//! takes the schema's [`PruneLock`] first, so one daemon at a time does.

use std::sync::LazyLock;

use sqlx::pool::PoolConnection;
use sqlx::postgres::PgRow;
use sqlx::{AssertSqlSafe, Connection as _, PgConnection, PgPool, Postgres, Row as _};
use uuid::Uuid;

use crate::auth::delegation::sweep_retired;
use crate::config::{AccountsConfig, DelegationConfig, RetentionConfig, SchemaName};

/// What one sweep did. Any nonzero count means more rows may be due.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PruneReport {
    /// Live sessions past their expiry, moved to `Expired`.
    pub expired: u64,
    /// Terminal session rows deleted beyond the retention window.
    pub sessions: u64,
    /// Verification and recovery links deleted beyond the retention window
    /// after their expiry.
    pub tokens: u64,
    /// Audit events deleted beyond the retention window.
    pub events: u64,
    /// Second-factor lockouts idle for a day past their window: a new failure
    /// would start from zero failures and zero strikes anyway.
    pub mfa_locks: u64,
    /// Grants of retired clients revoked by the retirement sweep.
    pub retired_grants: u64,
    /// Pending codes of retired clients invalidated by the retirement sweep.
    pub retired_codes: u64,
    /// Authorization codes deleted past their expiry plus the retention.
    pub codes: u64,
    /// Disconnect receipts deleted past the retention.
    pub disconnects: u64,
    /// Grants deleted, revoked or lapsed for longer than the retention.
    pub grants: u64,
    /// Personal access tokens deleted, revoked or expired for longer than
    /// the retention.
    pub personal_tokens: u64,
    /// Spent refresh tokens of live grants deleted past the refresh window.
    pub refresh_tokens: u64,
    /// Clients deleted that nothing references any more.
    pub clients: u64,
    /// Devices deleted: revoked, or with nothing live on them, and unseen for
    /// the session retention.
    pub devices: u64,
    /// Eligible rows left behind: locked by another transaction, or beyond a
    /// stage's limit. Nonzero means more is due.
    pub deferred: u64,
}

/// Per-app retention for delegated grants: each delegating namespace's own
/// windows, and the defaults for any other app's rows (a namespace whose
/// delegation was removed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegationRetention {
    apps: Vec<Uuid>,
    revoked_days: Vec<i32>,
    refresh_days: Vec<i32>,
    provisional_hours: Vec<i32>,
    idle_days: Vec<i32>,
    fallback: [i32; 4],
}

impl Default for DelegationRetention {
    fn default() -> Self {
        Self::new(std::iter::empty())
    }
}

impl DelegationRetention {
    /// The windows of each `(app_id, policy)`; other apps get the defaults.
    pub fn new<'a>(policies: impl IntoIterator<Item = (Uuid, &'a DelegationConfig)>) -> Self {
        let windows = |policy: &DelegationConfig| {
            [
                i32::from(policy.revoked_retention_days),
                i32::from(policy.refresh_ttl_days),
                i32::from(policy.provisional_idle_hours),
                i32::from(policy.client_idle_days),
            ]
        };
        let mut retention = Self {
            apps: Vec::new(),
            revoked_days: Vec::new(),
            refresh_days: Vec::new(),
            provisional_hours: Vec::new(),
            idle_days: Vec::new(),
            fallback: windows(&DelegationConfig::with_resources(std::iter::empty())),
        };
        for (app_id, policy) in policies {
            let [revoked, refresh, provisional, idle] = windows(policy);
            retention.apps.push(app_id);
            retention.revoked_days.push(revoked);
            retention.refresh_days.push(refresh);
            retention.provisional_hours.push(provisional);
            retention.idle_days.push(idle);
        }
        retention
    }

    /// Every delegating namespace of `accounts`.
    #[must_use]
    pub fn from_accounts(accounts: &AccountsConfig) -> Self {
        Self::new(accounts.delegations().map(|(_, app_id, policy)| (app_id, policy)))
    }
}

/// A session past its expiry authenticates nothing; record that terminal state
/// instead of leaving the row `Issued` forever. This is a clock fact, not an
/// action, so it writes no audit event.
const EXPIRE_SESSIONS_SQL: &str = "\
WITH due AS (
    SELECT id FROM sessions
    WHERE state IN ('Issued', 'Rotated') AND expires_at <= clock_timestamp()
    ORDER BY expires_at
    LIMIT $1 FOR UPDATE SKIP LOCKED
)
UPDATE sessions s SET state = 'Expired', updated_at = clock_timestamp()
FROM due WHERE s.id = due.id";

const DELETE_SESSIONS_SQL: &str = "\
WITH due AS (
    SELECT id FROM sessions
    WHERE state IN ('Revoked', 'Expired')
      AND updated_at < clock_timestamp() - make_interval(days => $2)
    ORDER BY updated_at
    LIMIT $1 FOR UPDATE SKIP LOCKED
)
DELETE FROM sessions s USING due WHERE s.id = due.id";

/// Every link expires within its TTL, so counting from the expiry retires
/// consumed, revoked and unused ones alike. A consumed link is kept that long
/// so a second click still lands on the success page.
const DELETE_TOKENS_SQL: &str = "\
WITH due AS (
    SELECT id FROM tokens
    WHERE expires_at < clock_timestamp() - CASE
        WHEN kind IN ('webauthn_registration','webauthn_authentication') THEN interval '0'
        ELSE make_interval(days => $2) END
    ORDER BY expires_at
    LIMIT $1 FOR UPDATE SKIP LOCKED
)
DELETE FROM tokens t USING due WHERE t.id = due.id";

const DELETE_EVENTS_SQL: &str = "\
WITH due AS (
    SELECT id FROM events
    WHERE at < clock_timestamp() - make_interval(days => $2)
    ORDER BY at
    LIMIT $1 FOR UPDATE SKIP LOCKED
)
DELETE FROM events e USING due WHERE e.id = due.id";

/// Matches the reset in `second_factor::FAILURE`: a row whose window ended a
/// day ago restarts at one failure and no strikes, exactly like a fresh row.
const DELETE_MFA_LOCKS_SQL: &str = "\
WITH due AS (
    SELECT user_id FROM mfa_login_locks
    WHERE expires_at <= clock_timestamp() - interval '24 hours'
    ORDER BY expires_at
    LIMIT $1 FOR UPDATE SKIP LOCKED
)
DELETE FROM mfa_login_locks l USING due WHERE l.user_id = due.user_id";

/// A revoked device is kept for the session retention, which is how long its
/// identifier stays refused. An active one goes once nothing live is on it.
const DELETE_DEVICES_SQL: &str = "\
WITH due AS (
    SELECT d.id FROM devices d
    WHERE coalesce(d.revoked_at, d.last_seen_at) < clock_timestamp() - make_interval(days => $2)
      AND (d.state = 'Revoked' OR NOT (
          EXISTS (SELECT 1 FROM sessions s WHERE s.device_id = d.id
                  AND s.state = 'Issued' AND s.expires_at > clock_timestamp())
          OR EXISTS (SELECT 1 FROM delegated_grants g WHERE g.client_device_id = d.id
                     AND g.state = 'Granted')))
    ORDER BY d.last_seen_at
    LIMIT $1 FOR UPDATE OF d SKIP LOCKED
)
DELETE FROM devices d USING due WHERE d.id = due.id";

impl PruneReport {
    const fn counts(self) -> [u64; 15] {
        [
            self.expired,
            self.sessions,
            self.tokens,
            self.events,
            self.mfa_locks,
            self.retired_grants,
            self.retired_codes,
            self.codes,
            self.disconnects,
            self.grants,
            self.personal_tokens,
            self.refresh_tokens,
            self.clients,
            self.devices,
            self.deferred,
        ]
    }

    /// Whether every class came in under `limit` and no eligible row was
    /// left behind: nothing more was due.
    #[must_use]
    pub fn drained(self, limit: u32) -> bool {
        self.deferred == 0 && self.counts()[..14].iter().all(|&count| count < u64::from(limit))
    }

    /// Whether the sweep did anything at all, or left anything behind.
    #[must_use]
    pub fn is_empty(self) -> bool {
        self.counts().iter().all(|&count| count == 0)
    }
}

impl std::ops::AddAssign for PruneReport {
    fn add_assign(&mut self, other: Self) {
        self.expired += other.expired;
        self.sessions += other.sessions;
        self.tokens += other.tokens;
        self.events += other.events;
        self.mfa_locks += other.mfa_locks;
        self.retired_grants += other.retired_grants;
        self.retired_codes += other.retired_codes;
        self.codes += other.codes;
        self.disconnects += other.disconnects;
        self.grants += other.grants;
        self.personal_tokens += other.personal_tokens;
        self.refresh_tokens += other.refresh_tokens;
        self.clients += other.clients;
        self.devices += other.devices;
        self.deferred += other.deferred;
    }
}

/// One delegation prune stage: the rows of `from` (aliased `x`) that are
/// `eligible`, keyed by `key`. In `eligible`, `REVOKED`, `REFRESH`,
/// `PROVISIONAL` and `IDLE` stand for the row's app's windows, found through
/// `app`.
struct Stage {
    from: &'static str,
    key: &'static str,
    key_type: &'static str,
    app: &'static str,
    eligible: &'static str,
    order: &'static str,
}

/// The stage's three statements: lock a batch, delete what is still eligible
/// in it, and whether anything eligible remains.
struct StageSql {
    /// Keys are `bytea` digests; otherwise `uuid`s.
    bytea_keys: bool,
    /// Text keys: a composite key rendered as one string.
    text_keys: bool,
    lock: String,
    delete: String,
    remains: String,
}

/// $2 to $6: each delegating app's windows; $7 to $10: everyone else's.
const POLICY_CTE: &str = "WITH policy AS (
    SELECT * FROM unnest($2::uuid[], $3::int[], $4::int[], $5::int[], $6::int[])
        AS p(app_id, revoked_days, refresh_days, provisional_hours, idle_days)
), fallback AS (
    SELECT $7::int AS revoked_days, $8::int AS refresh_days, $9::int AS provisional_hours,
           $10::int AS idle_days
)";

impl Stage {
    fn sql(&self) -> StageSql {
        let window = |column: &str, unit: &str| {
            format!(
                "make_interval({unit} => coalesce(
                    (SELECT p.{column} FROM policy p WHERE p.app_id = {app}),
                    (SELECT f.{column} FROM fallback f)))",
                app = self.app,
            )
        };
        let eligible = self
            .eligible
            .replace("REVOKED", &window("revoked_days", "days"))
            .replace("REFRESH", &window("refresh_days", "days"))
            .replace("PROVISIONAL", &window("provisional_hours", "hours"))
            .replace("IDLE", &window("idle_days", "days"));
        let Self { from, key, key_type, order, .. } = self;
        StageSql {
            bytea_keys: *key_type == "bytea",
            text_keys: *key_type == "text",
            lock: format!(
                "{POLICY_CTE}\nSELECT {key} FROM {from} WHERE {eligible}\n\
                 ORDER BY {order} LIMIT $1 FOR UPDATE OF x SKIP LOCKED"
            ),
            delete: format!(
                "{POLICY_CTE}\nDELETE FROM {from} WHERE {key} = ANY ($1::{key_type}[]) AND {eligible}"
            ),
            remains: format!(
                "{POLICY_CTE}\nSELECT EXISTS (SELECT 1 FROM {from} WHERE {eligible} LIMIT $1)"
            ),
        }
    }
}

/// Codes past their expiry plus the retention: a consumed code is replay
/// evidence until then.
static CODES: LazyLock<StageSql> = LazyLock::new(|| {
    Stage {
        from: "delegated_codes x",
        key: "x.digest",
        key_type: "bytea",
        app: "x.app_id",
        eligible: "x.expires_at < clock_timestamp() - REVOKED",
        order: "x.expires_at",
    }
    .sql()
});

/// Disconnect receipts past the retention, which outlives their retry window.
/// Keyed by the whole primary key: an operation id is unique only within its
/// namespace, so a bare id could select one receipt and delete another.
static DISCONNECTS: LazyLock<StageSql> = LazyLock::new(|| {
    Stage {
        from: "delegated_disconnects x",
        key: "(x.org_id::text || '/' || x.app_id::text || '/' || x.operation_id::text)",
        key_type: "text",
        app: "x.app_id",
        eligible: "x.at < clock_timestamp() - REVOKED",
        order: "x.at",
    }
    .sql()
});

/// Grants revoked, or past their last usable moment, for longer than the
/// retention, that no retained code names: its replay must still find it.
/// Their refresh tokens cascade.
static GRANTS: LazyLock<StageSql> = LazyLock::new(|| {
    Stage {
        from: "delegated_grants x",
        key: "x.id",
        key_type: "uuid",
        app: "x.app_id",
        eligible: "((x.state = 'Revoked' AND x.revoked_at < clock_timestamp() - REVOKED)
            OR least(greatest(x.access_expires_at, x.refresh_expires_at), x.absolute_expires_at)
               < clock_timestamp() - REVOKED)
            AND NOT EXISTS (SELECT 1 FROM delegated_codes c WHERE c.issued_grant_id = x.id)",
        order: "x.id",
    }
    .sql()
});

static PERSONAL_TOKENS: LazyLock<StageSql> = LazyLock::new(|| {
    Stage {
        from: "personal_access_tokens x",
        key: "x.id",
        key_type: "uuid",
        app: "x.app_id",
        eligible: "((x.state = 'Revoked' AND x.revoked_at < clock_timestamp() - REVOKED)
            OR x.expires_at < clock_timestamp() - REVOKED)",
        order: "x.id",
    }
    .sql()
});

/// Spent refresh tokens of grants that stopped refreshing (a refresh trims
/// its own grant's history).
static REFRESH_TOKENS: LazyLock<StageSql> = LazyLock::new(|| {
    Stage {
        from: "delegated_refresh_tokens x",
        key: "x.digest",
        key_type: "bytea",
        app: "(SELECT g.app_id FROM delegated_grants g WHERE g.id = x.grant_id)",
        eligible: "x.spent_at IS NOT NULL AND x.spent_at < clock_timestamp() - REFRESH",
        order: "x.spent_at",
    }
    .sql()
});

/// Clients no code or grant references: retired ones of any origin (the
/// retirement sweep is done with them); dynamic and metadata-document ones idle past
/// `provisional_idle_hours`, and also past `client_idle_days` once their
/// activity moved after registration (they were used).
static CLIENTS: LazyLock<StageSql> = LazyLock::new(|| {
    Stage {
        from: "delegated_clients x",
        key: "x.id",
        key_type: "uuid",
        app: "x.app_id",
        eligible: "NOT EXISTS (SELECT 1 FROM delegated_codes c WHERE c.client_id = x.id)
            AND NOT EXISTS (SELECT 1 FROM delegated_grants g WHERE g.client_id = x.id)
            AND (x.retired_at IS NOT NULL
                 OR (x.origin IN ('dynamic', 'metadata_document')
                     AND x.last_activity_at < clock_timestamp() - PROVISIONAL
                     -- Never used: a bump only lands an hour or more after the
                     -- last activity, so an exact timestamp equality is not needed.
                     AND (x.last_activity_at < x.created_at + interval '1 hour'
                          OR x.last_activity_at < clock_timestamp() - IDLE)))",
        order: "x.last_activity_at",
    }
    .sql()
});

/// Sweeps at most `limit` rows per class.
///
/// # Errors
///
/// Returns [`sqlx::Error`] when a statement fails. Each statement commits on its
/// own, so an earlier phase's work is kept.
pub async fn prune(
    pool: &PgPool,
    retention: RetentionConfig,
    delegation: &DelegationRetention,
    limit: u32,
) -> Result<PruneReport, sqlx::Error> {
    sweep(&mut *pool.acquire().await?, retention, delegation, limit).await
}

async fn sweep(
    conn: &mut PgConnection,
    retention: RetentionConfig,
    delegation: &DelegationRetention,
    limit: u32,
) -> Result<PruneReport, sqlx::Error> {
    let retired = sweep_retired(&mut *conn, limit).await?;
    let rows = i64::from(limit);
    let mut swept = async |sql, days: Option<i32>| {
        let mut query = sqlx::query(sql).bind(rows);
        if let Some(days) = days {
            query = query.bind(days);
        }
        query.execute(&mut *conn).await.map(|done| done.rows_affected())
    };
    let mut report = PruneReport {
        expired: swept(EXPIRE_SESSIONS_SQL, None).await?,
        sessions: swept(DELETE_SESSIONS_SQL, Some(retention.sessions_days.get().into())).await?,
        tokens: swept(DELETE_TOKENS_SQL, Some(retention.tokens_days.get().into())).await?,
        events: swept(DELETE_EVENTS_SQL, Some(retention.events_days.get().into())).await?,
        mfa_locks: swept(DELETE_MFA_LOCKS_SQL, None).await?,
        retired_grants: retired.grants,
        retired_codes: retired.codes,
        deferred: retired.deferred,
        ..PruneReport::default()
    };
    let mut deferred = 0;
    let mut stage = async |sql: &StageSql| {
        let (deleted, left) = prune_stage(&mut *conn, sql, delegation, limit).await?;
        deferred += u64::from(left);
        Ok::<_, sqlx::Error>(deleted)
    };
    report.codes = stage(&CODES).await?;
    report.disconnects = stage(&DISCONNECTS).await?;
    report.grants = stage(&GRANTS).await?;
    report.personal_tokens = stage(&PERSONAL_TOKENS).await?;
    report.refresh_tokens = stage(&REFRESH_TOKENS).await?;
    report.clients = stage(&CLIENTS).await?;
    report.deferred += deferred;
    report.devices = sqlx::query(DELETE_DEVICES_SQL)
        .bind(rows)
        .bind(i32::from(retention.sessions_days.get()))
        .execute(&mut *conn)
        .await?
        .rows_affected();
    Ok(report)
}

/// One delegation stage in its own transaction: lock at most `limit` eligible
/// rows without waiting, delete those still eligible under the lock, then ask
/// whether an eligible row remains (a short batch that leaves one behind
/// skipped a locked row). The deleted count, and whether one remains.
async fn prune_stage(
    conn: &mut PgConnection,
    sql: &StageSql,
    delegation: &DelegationRetention,
    limit: u32,
) -> Result<(u64, bool), sqlx::Error> {
    macro_rules! windows {
        ($query:expr) => {
            $query
                .bind(&delegation.apps)
                .bind(&delegation.revoked_days)
                .bind(&delegation.refresh_days)
                .bind(&delegation.provisional_hours)
                .bind(&delegation.idle_days)
                .bind(delegation.fallback[0])
                .bind(delegation.fallback[1])
                .bind(delegation.fallback[2])
                .bind(delegation.fallback[3])
        };
    }
    let rows = i64::from(limit);
    let mut tx = conn.begin().await?;
    sqlx::query("SET LOCAL lock_timeout = '2s'").execute(&mut *tx).await?;
    let locked: Vec<PgRow> = windows!(sqlx::query(AssertSqlSafe(sql.lock.as_str())).bind(rows))
        .fetch_all(&mut *tx)
        .await?;
    let deleted = if locked.is_empty() {
        0
    } else if sql.text_keys {
        let keys: Vec<String> =
            locked.iter().map(|row| row.try_get(0)).collect::<Result<_, _>>()?;
        windows!(sqlx::query(AssertSqlSafe(sql.delete.as_str())).bind(keys))
            .execute(&mut *tx)
            .await?
            .rows_affected()
    } else if sql.bytea_keys {
        let keys: Vec<Vec<u8>> =
            locked.iter().map(|row| row.try_get(0)).collect::<Result<_, _>>()?;
        windows!(sqlx::query(AssertSqlSafe(sql.delete.as_str())).bind(keys))
            .execute(&mut *tx)
            .await?
            .rows_affected()
    } else {
        let keys: Vec<Uuid> = locked.iter().map(|row| row.try_get(0)).collect::<Result<_, _>>()?;
        windows!(sqlx::query(AssertSqlSafe(sql.delete.as_str())).bind(keys))
            .execute(&mut *tx)
            .await?
            .rows_affected()
    };
    tx.commit().await?;
    if deleted >= u64::from(limit) {
        return Ok((deleted, false));
    }
    let remains: bool =
        windows!(sqlx::query_scalar(AssertSqlSafe(sql.remains.as_str())).bind(1_i64))
            .fetch_one(&mut *conn)
            .await?;
    Ok((deleted, remains))
}

/// The schema's sweeper lock, one holder across every daemon of the database.
///
/// It is a session-level advisory lock held on a connection of its own. That
/// connection is closed when this drops, never returned to the pool, so the
/// lock cannot outlive the sweep on any path (an error, a cancelled future, a
/// panic).
pub struct PruneLock(PoolConnection<Postgres>);

impl PruneLock {
    /// Takes the lock for `schema` without waiting; `None` while another
    /// sweeper, in this process or any other, holds it.
    ///
    /// # Errors
    ///
    /// Returns [`sqlx::Error`] when no connection can be had or the query fails.
    pub async fn try_acquire(
        pool: &PgPool,
        schema: &SchemaName,
    ) -> Result<Option<Self>, sqlx::Error> {
        let mut conn = pool.acquire().await?;
        conn.close_on_drop();
        let locked: bool =
            sqlx::query_scalar("SELECT pg_try_advisory_lock(hashtextextended($1, 0))")
                .bind(format!("strongroom:prune:v1:{schema}"))
                .fetch_one(&mut *conn)
                .await?;
        Ok(locked.then_some(Self(conn)))
    }

    /// One bounded sweep, as [`prune`] runs it.
    ///
    /// # Errors
    ///
    /// Returns [`sqlx::Error`] when a statement fails; earlier statements' work is kept.
    pub async fn prune(
        &mut self,
        retention: RetentionConfig,
        delegation: &DelegationRetention,
        limit: u32,
    ) -> Result<PruneReport, sqlx::Error> {
        sweep(&mut self.0, retention, delegation, limit).await
    }
}
