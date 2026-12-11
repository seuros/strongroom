//! The serving pool behind a circuit breaker: while Postgres is unreachable,
//! requests are refused at once instead of each waiting out the acquire timeout.

use std::fmt;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use breaker_machines::{AsyncCircuitBreaker, Policy, Recovery, Threshold};
use sqlx::PgPool;

use crate::metrics::Metrics;
use crate::public::response::ApiError;

const FAILURES: u32 = 5;
const WINDOW: Duration = Duration::from_secs(10);
const COOLDOWN: Duration = Duration::from_secs(5);

/// `failures` failed calls within `window` open the circuit; after `cooldown`
/// (no jitter) one probe at a time runs, and `successes` successful probes
/// close it. No failure-rate rule and no concurrency cap.
///
/// # Panics
///
/// On a zero count or window, which only a programming error supplies.
pub(crate) fn breaker_policy(
    failures: u32,
    window: Duration,
    cooldown: Duration,
    successes: u32,
) -> Policy {
    let nonzero = |count| NonZeroU32::new(count).expect("a non-zero breaker count");
    let threshold = Threshold::new(Some(nonzero(failures)), None, 0).expect("a count threshold");
    let recovery = Recovery::new(cooldown, 0.0, nonzero(successes), NonZeroU32::MIN)
        .expect("no jitter is valid");
    Policy::new(threshold, window, recovery, None).expect("a non-zero window")
}

#[derive(Clone)]
pub struct Db {
    pool: PgPool,
    breaker: Arc<AsyncCircuitBreaker>,
    metrics: Arc<Metrics>,
}

#[derive(Debug)]
struct Outage;

impl Db {
    #[must_use]
    pub fn new(pool: PgPool, metrics: Arc<Metrics>) -> Self {
        let (opened, closed) = (Arc::clone(&metrics), Arc::clone(&metrics));
        let breaker =
            AsyncCircuitBreaker::builder("postgres", breaker_policy(FAILURES, WINDOW, COOLDOWN, 1))
                .on_open(move |_| {
                    opened.db_open(true);
                    tracing::error!("database unreachable; refusing requests");
                })
                .on_close(move |_| {
                    closed.db_open(false);
                    tracing::info!("database reachable again");
                })
                .build_async();
        Self { pool, breaker: Arc::new(breaker), metrics }
    }

    #[must_use]
    pub fn metrics(&self) -> Arc<Metrics> {
        Arc::clone(&self.metrics)
    }

    pub(crate) async fn run<'a, T, E, Fut>(
        &'a self,
        work: impl FnOnce(&'a PgPool) -> Fut,
    ) -> Result<T, ApiError>
    where
        E: Into<ApiError>,
        Fut: Future<Output = Result<T, E>>,
    {
        let Ok(ticket) = self.breaker.admit() else {
            self.metrics.db_refused();
            return Err(ApiError::DbDown(self.retry_after()));
        };
        let result = work(&self.pool).await.map_err(Into::into);
        let outcome = match &result {
            Err(err) if err.is_outage() => Err(Outage),
            _ => Ok(()),
        };
        ticket.complete(outcome).unwrap_or_default();
        result
    }

    fn retry_after(&self) -> Duration {
        self.breaker.retry_after().unwrap_or(Duration::from_secs(1))
    }
}

impl From<PgPool> for Db {
    fn from(pool: PgPool) -> Self {
        Self::new(pool, Arc::default())
    }
}

impl fmt::Debug for Db {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Db")
            .field("pool", &self.pool)
            .field("breaker", &self.breaker.state().name())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests;
