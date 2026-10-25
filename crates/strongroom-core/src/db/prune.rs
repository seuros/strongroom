//! Bounded retention sweep: mark sessions past their expiry, then delete
//! terminal sessions, verification and recovery links and audit events older
//! than the configured retention.
//!
//! Every statement is bounded by `limit` rows and skips rows another sweep (or a
//! live request) has locked, so a sweep never blocks serving traffic and never
//! grows into an unbounded delete. Run it repeatedly until it reports nothing.

use sqlx::PgPool;

use crate::config::RetentionConfig;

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
    let rows = i64::from(limit);
    let sweep = async |sql, days: Option<i32>| {
        let mut query = sqlx::query(sql).bind(rows);
        if let Some(days) = days {
            query = query.bind(days);
        }
        query.execute(pool).await.map(|done| done.rows_affected())
    };
    Ok(PruneReport {
        expired: sweep(EXPIRE_SESSIONS_SQL, None).await?,
        sessions: sweep(DELETE_SESSIONS_SQL, Some(retention.sessions_days.get().into())).await?,
        tokens: sweep(DELETE_TOKENS_SQL, Some(retention.tokens_days.get().into())).await?,
        events: sweep(DELETE_EVENTS_SQL, Some(retention.events_days.get().into())).await?,
    })
}
