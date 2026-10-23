//! Login admission, cheapest refusal first:
//!
//! 1. a body-reader slot, then the client's own budget, then the router-wide
//!    breaker: one client's junk never spends what other clients need;
//! 2. the body is read under a short deadline while holding only a reader slot;
//! 3. a work slot, then the identity budget, held through database/hash work.
//!
//! No step queues. Budgets are per process, reset on restart and not shared
//! between instances.

use std::net::IpAddr;
use std::time::Duration;

use strongroom_core::config::LoginLimits;
use throttle_machines::{Decision, GcraParams, KeyedGcra};
use tokio::sync::{Semaphore, SemaphorePermit};

use super::LoginBody;
use super::response::ApiError;

/// Which budget refused an attempt. Logged, never disclosed to the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Limiter {
    Client,
    Global,
    Identity,
}

#[derive(Debug)]
pub(super) struct LoginAdmission {
    pub(super) readers: Semaphore,
    pub(super) clients: KeyedGcra<IpAddr>,
    pub(super) global: KeyedGcra<()>,
    pub(super) workers: Semaphore,
    pub(super) identities: KeyedGcra<[u8; 32]>,
}

impl LoginAdmission {
    pub fn new(limits: LoginLimits) -> Self {
        let rate = |attempts: u16, seconds: u16| f64::from(attempts) / f64::from(seconds);
        let clients = GcraParams::from_rate(
            rate(limits.client_attempts.get(), limits.client_period_seconds.get()),
            u32::from(limits.client_burst.get()),
        );
        let global = GcraParams::from_rate(
            rate(limits.global_attempts.get(), limits.global_period_seconds.get()),
            u32::from(limits.global_burst.get()),
        );
        let identity = GcraParams::from_rate(
            rate(1, limits.identity_period_seconds.get()),
            u32::from(limits.identity_burst.get()),
        );
        Self {
            readers: Semaphore::new(usize::from(limits.max_body_readers.get())),
            clients: KeyedGcra::new(clients)
                .max_keys_per_shard(usize::from(limits.client_keys_per_shard.get())),
            global: KeyedGcra::new(global).max_keys_per_shard(1),
            workers: Semaphore::new(usize::from(limits.max_in_flight.get())),
            identities: KeyedGcra::new(identity)
                .max_keys_per_shard(usize::from(limits.identity_keys_per_shard.get())),
        }
    }

    /// Admits `client` to send its body. Charges nothing when no reader slot is free.
    pub fn admit(&self, client: IpAddr) -> Result<SemaphorePermit<'_>, ApiError> {
        let reader = self.readers.try_acquire().map_err(|_| ApiError::Busy)?;
        Self::allow(Limiter::Client, self.clients.check(&client))?;
        Self::allow(Limiter::Global, self.global.check(&()))?;
        Ok(reader)
    }

    /// Admits a decoded login to database and hash work. Hold the slot until done.
    pub fn work(&self, body: &LoginBody<'_>) -> Result<SemaphorePermit<'_>, ApiError> {
        let worker = self.workers.try_acquire().map_err(|_| ApiError::Busy)?;
        self.check_identity(body)?;
        Ok(worker)
    }

    pub fn check_identity(&self, body: &LoginBody<'_>) -> Result<(), ApiError> {
        Self::allow(Limiter::Identity, self.identities.check(&body.admission_key()))
    }

    fn allow(limiter: Limiter, decision: Decision<f64>) -> Result<(), ApiError> {
        if decision.allowed {
            Ok(())
        } else {
            // Configuration supplies finite, positive GCRA parameters. Still
            // fail closed if a future implementation supplies an invalid hint.
            Err(ApiError::Throttled(
                limiter,
                Duration::try_from_secs_f64(decision.retry_after).unwrap_or(Duration::from_secs(1)),
            ))
        }
    }
}

#[cfg(test)]
mod tests;
