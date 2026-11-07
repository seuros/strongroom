//! The serving pool behind a circuit breaker: while Postgres is unreachable,
//! requests are refused at once instead of each waiting out the acquire timeout.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use breaker_machines::AsyncCircuitBreaker;
use sqlx::PgPool;

use crate::metrics::Metrics;
use crate::public::response::ApiError;

const FAILURES: usize = 5;
const WINDOW_SECS: f64 = 10.0;
const COOLDOWN_SECS: f64 = 5.0;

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
        let breaker = AsyncCircuitBreaker::builder("postgres")
            .failure_threshold(FAILURES)
            .failure_window_secs(WINDOW_SECS)
            .half_open_timeout_secs(COOLDOWN_SECS)
            .success_threshold(1)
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
        let Ok(ticket) = self.breaker.try_acquire() else {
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
        self.breaker
            .retry_after()
            .and_then(|secs| Duration::try_from_secs_f64(secs).ok())
            .unwrap_or(Duration::from_secs(1))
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
            .field("breaker", &self.breaker.state_name())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests;
