//! Bounded retention sweep: mark sessions past their expiry, then delete
//! terminal sessions, verification and recovery links and audit events older
//! than the configured retention.
//!
//! Every statement is bounded by `limit` rows and skips rows another sweep (or a
//! live request) has locked, so a sweep never blocks serving traffic and never
//! grows into an unbounded delete. Run it repeatedly until it reports nothing.
//!
//! Concurrent sweeps are safe, only wasteful: a daemon that sweeps on its own
//! takes the schema's [`PruneLock`] first, so one daemon at a time does.

use sqlx::pool::PoolConnection;
use sqlx::{PgConnection, PgPool, Postgres};

use crate::config::{RetentionConfig, SchemaName};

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
    WHERE expires_at < clock_timestamp() - make_interval(days => $2)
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

impl PruneReport {
    /// Whether every class came in under `limit`: nothing more was due.
    #[must_use]
    pub fn drained(self, limit: u32) -> bool {
        [self.expired, self.sessions, self.tokens, self.events]
            .into_iter()
            .all(|count| count < u64::from(limit))
    }

    /// Whether the sweep did anything at all.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.expired == 0 && self.sessions == 0 && self.tokens == 0 && self.events == 0
    }
}

impl std::ops::AddAssign for PruneReport {
    fn add_assign(&mut self, other: Self) {
        self.expired += other.expired;
        self.sessions += other.sessions;
        self.tokens += other.tokens;
        self.events += other.events;
    }
}

/// Sweeps at most `limit` rows per class.
///
/// # Errors
///
/// Returns [`sqlx::Error`] when a statement fails. Each statement commits on its
/// own, so an earlier phase's work is kept.
pub async fn prune(
    pool: &PgPool,
    retention: RetentionConfig,
    limit: u32,
) -> Result<PruneReport, sqlx::Error> {
    sweep(&mut *pool.acquire().await?, retention, limit).await
}

async fn sweep(
    conn: &mut PgConnection,
    retention: RetentionConfig,
    limit: u32,
) -> Result<PruneReport, sqlx::Error> {
    let rows = i64::from(limit);
    let mut swept = async |sql, days: Option<i32>| {
        let mut query = sqlx::query(sql).bind(rows);
        if let Some(days) = days {
            query = query.bind(days);
        }
        query.execute(&mut *conn).await.map(|done| done.rows_affected())
    };
    Ok(PruneReport {
        expired: swept(EXPIRE_SESSIONS_SQL, None).await?,
        sessions: swept(DELETE_SESSIONS_SQL, Some(retention.sessions_days.get().into())).await?,
        tokens: swept(DELETE_TOKENS_SQL, Some(retention.tokens_days.get().into())).await?,
        events: swept(DELETE_EVENTS_SQL, Some(retention.events_days.get().into())).await?,
    })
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
        limit: u32,
    ) -> Result<PruneReport, sqlx::Error> {
        sweep(&mut self.0, retention, limit).await
    }
}
