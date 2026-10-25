//! Connection pool setup.

use std::time::Duration;

use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{Executor as _, PgPool};

use crate::config::{DatabaseConfig, SchemaName};

/// Server-side bounds on every pooled session, plus the wait for a free one, so a
/// stuck lock, query or client cannot hold a connection (or a request) forever.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timeouts {
    /// Longest single statement, lock waits included; zero disables it.
    pub statement: Duration,
    pub lock: Duration,
    /// An open transaction with no statement running (a client that went away).
    pub idle_in_transaction: Duration,
    /// Waiting for a pooled connection; exhaustion fails fast instead of queueing.
    pub acquire: Duration,
}

impl Timeouts {
    /// Request serving, as configured in `[database]`.
    #[must_use]
    pub const fn serving(config: &DatabaseConfig) -> Self {
        Self {
            statement: Duration::from_secs(config.statement_timeout_seconds as u64),
            lock: Duration::from_secs(config.lock_timeout_seconds as u64),
            idle_in_transaction: Duration::from_secs(
                config.idle_in_transaction_timeout_seconds as u64,
            ),
            acquire: Duration::from_secs(config.acquire_timeout_seconds as u64),
        }
    }

    /// Schema upgrades: unbounded statements, but no endless queue behind traffic.
    pub const MAINTENANCE: Self = Self {
        statement: Duration::ZERO,
        lock: Duration::from_secs(30),
        idle_in_transaction: Duration::from_secs(300),
        acquire: Duration::from_secs(30),
    };
}

/// [`connect_with`] using [`Timeouts::serving`].
///
/// # Errors
///
/// Returns [`sqlx::Error`] when the URL is malformed or the first connection fails.
pub async fn connect(config: &DatabaseConfig) -> Result<PgPool, sqlx::Error> {
    connect_with(config, Timeouts::serving(config)).await
}

/// Opens a pool whose connections resolve unqualified names in the configured schema.
///
/// `search_path` and the timeouts are startup parameters, so they apply before the
/// first query on every (re)connection without an extra round trip.
///
/// Released connections are rolled back: a `begin()` cancelled after sending
/// `BEGIN` (sqlx 0.9) would otherwise leave later autocommit statements, such as
/// a logout's revocation, uncommitted inside it. `client_min_messages = error`
/// silences the "no transaction in progress" warning that ROLLBACK usually gets.
///
/// # Errors
///
/// Returns [`sqlx::Error`] when the URL is malformed or the first connection fails.
pub async fn connect_with(
    config: &DatabaseConfig,
    timeouts: Timeouts,
) -> Result<PgPool, sqlx::Error> {
    PgPoolOptions::new()
        .max_connections(config.max_connections)
        .acquire_timeout(timeouts.acquire)
        .after_release(|conn, _| {
            Box::pin(async move {
                conn.execute("ROLLBACK").await?;
                Ok(true)
            })
        })
        .connect_with(options(config, timeouts)?)
        .await
}

/// The highest applied migration in `schema`, or `None` without a ledger.
///
/// # Errors
///
/// Returns [`sqlx::Error`] when the database cannot be queried.
pub async fn schema_version(
    pool: &PgPool,
    schema: &SchemaName,
) -> Result<Option<i64>, sqlx::Error> {
    let ledger = format!("{schema}._strongroom_migrations");
    let tracked: bool = sqlx::query_scalar("SELECT to_regclass($1) IS NOT NULL")
        .bind(&ledger)
        .fetch_one(pool)
        .await?;
    if !tracked {
        return Ok(None);
    }
    // SchemaName admits only plain lowercase identifiers.
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT max(version) FROM {ledger}")))
        .fetch_one(pool)
        .await
}

/// The setting the `events_notify` trigger reads: comma-separated app IDs.
pub const NOTIFY_APPS_SETTING: &str = "strongroom.notify_apps";

fn options(config: &DatabaseConfig, timeouts: Timeouts) -> Result<PgConnectOptions, sqlx::Error> {
    let millis = |duration: Duration| duration.as_millis().to_string();
    let options = config.url.parse::<PgConnectOptions>()?.options([
        ("search_path", config.schema.as_str().to_owned()),
        ("client_min_messages", "error".to_owned()),
        ("statement_timeout", millis(timeouts.statement)),
        ("lock_timeout", millis(timeouts.lock)),
        ("idle_in_transaction_session_timeout", millis(timeouts.idle_in_transaction)),
    ]);
    // Unset means no app notifies: the trigger reads a missing setting as empty.
    if config.notify_apps.is_empty() {
        return Ok(options);
    }
    let apps = config.notify_apps.iter().map(ToString::to_string).collect::<Vec<_>>().join(",");
    Ok(options.options([(NOTIFY_APPS_SETTING, apps)]))
}

#[cfg(test)]
mod tests;
