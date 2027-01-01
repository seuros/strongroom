//! The daemon's own retention sweeps, when `[retention]
//! prune_interval_minutes` asks for them: a bounded `strongroom-admin prune`
//! repeated until nothing is due, by one daemon of the database at a time.
//! Each round runs the delegated-grant retirement sweep first.

use std::time::Duration;

use sqlx::PgPool;
use strongroom_core::config::{RetentionConfig, SchemaName};
use strongroom_core::db::prune::{DelegationRetention, PruneLock, PruneReport};
use strongroom_http::{ServeError, WeakScope};
use tokio::time::{Instant, MissedTickBehavior};

/// Rounds of one sweep. A larger backlog drains over the next intervals
/// rather than keeping a connection busy for long.
const MAX_ROUNDS: u32 = 100;

/// The first sweep comes this soon after start at most, so frequent restarts
/// cannot keep postponing it past a long interval.
const FIRST_SWEEP: Duration = Duration::from_secs(60);

/// Sweeps every `every` until shutdown. A failed sweep is logged and retried
/// at the next interval; it never stops the daemon.
///
/// # Errors
///
/// Never: the signature matches the listeners the daemon joins it with.
pub async fn run(
    pool: PgPool,
    schema: SchemaName,
    retention: RetentionConfig,
    delegation: DelegationRetention,
    every: Duration,
    scope: WeakScope,
) -> Result<(), ServeError> {
    let batch = u32::from(retention.prune_batch.get());
    let mut ticks = tokio::time::interval_at(Instant::now() + every.min(FIRST_SWEEP), every);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            () = scope.cancelled() => return Ok(()),
            _ = ticks.tick() => {}
        }
        // Shutdown waits for the round under way, never for the next tick. A
        // scope that takes no hold has drained already: nothing would wait.
        let Ok(_sweeping) = scope.try_hold() else {
            return Ok(());
        };
        match sweep(&pool, &schema, retention, &delegation, batch, &scope).await {
            Ok(Some(swept)) if !swept.is_empty() => tracing::info!(
                expired = swept.expired,
                sessions = swept.sessions,
                tokens = swept.tokens,
                events = swept.events,
                mfa_locks = swept.mfa_locks,
                retired_grants = swept.retired_grants,
                retired_codes = swept.retired_codes,
                codes = swept.codes,
                disconnects = swept.disconnects,
                grants = swept.grants,
                personal_tokens = swept.personal_tokens,
                refresh_tokens = swept.refresh_tokens,
                clients = swept.clients,
                devices = swept.devices,
                deferred = swept.deferred,
                "retention sweep",
            ),
            Ok(Some(_)) => tracing::debug!("retention sweep: nothing due"),
            Ok(None) => tracing::debug!("retention sweep skipped: another daemon holds the lock"),
            Err(error) => tracing::warn!(
                error = &error as &(dyn std::error::Error + 'static),
                "retention sweep failed; retrying at the next interval",
            ),
        }
    }
}

/// One sweep under the schema's lock; `None` when another daemon holds it.
async fn sweep(
    pool: &PgPool,
    schema: &SchemaName,
    retention: RetentionConfig,
    delegation: &DelegationRetention,
    batch: u32,
    scope: &WeakScope,
) -> Result<Option<PruneReport>, sqlx::Error> {
    let Some(mut lock) = PruneLock::try_acquire(pool, schema).await? else {
        return Ok(None);
    };
    let stopping = scope.cancelled();
    tokio::pin!(stopping);
    let mut total = PruneReport::default();
    for _ in 0..MAX_ROUNDS {
        let round = lock.prune(retention, delegation, batch).await?;
        total += round;
        if round.drained(batch) {
            break;
        }
        // Checked between rounds only, so no statement is abandoned half way.
        tokio::select! {
            biased;
            () = &mut stopping => break,
            () = std::future::ready(()) => {}
        }
    }
    Ok(Some(total))
}

#[cfg(test)]
mod tests;
