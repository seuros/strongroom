//! Admission budgets, one table per route family: password login, service
//! registration, verification issuing and verification links.
//!
//! Nonzero, bounded integers keep every GCRA parameter finite and prevent
//! accidental disabling or unbounded semaphore/map sizing through configuration.

use std::num::NonZeroU16;

use serde::Deserialize;

use super::{ConfigError, invalid};

const fn n(value: u16) -> NonZeroU16 {
    NonZeroU16::new(value).expect("nonzero default")
}

/// Per-public-router login admission. Defaults favor mixed legacy workloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LoginLimits {
    /// Logins doing database and password-hash work at once (after the body).
    pub max_in_flight: NonZeroU16,
    /// Logins still receiving their (small, time-bounded) bodies.
    pub max_body_readers: NonZeroU16,
    /// Sustained attempts per period for one client address (IPv6: its /64).
    pub client_attempts: NonZeroU16,
    pub client_period_seconds: NonZeroU16,
    pub client_burst: NonZeroU16,
    /// Sixteen shards of tracked client addresses; a full shard refuses new ones.
    pub client_keys_per_shard: NonZeroU16,
    /// Router-wide breaker across all clients, charged after the client budget.
    pub global_attempts: NonZeroU16,
    pub global_period_seconds: NonZeroU16,
    pub global_burst: NonZeroU16,
    /// One sustained attempt per this many seconds, per identity.
    pub identity_period_seconds: NonZeroU16,
    pub identity_burst: NonZeroU16,
    /// Sixteen shards; unused capacity in another shard is not borrowed.
    pub identity_keys_per_shard: NonZeroU16,
}

impl Default for LoginLimits {
    fn default() -> Self {
        Self {
            max_in_flight: n(4),
            max_body_readers: n(64),
            client_attempts: n(1),
            client_period_seconds: n(1),
            client_burst: n(10),
            client_keys_per_shard: n(1024),
            global_attempts: n(20),
            global_period_seconds: n(1),
            global_burst: n(40),
            identity_period_seconds: n(10),
            identity_burst: n(10),
            identity_keys_per_shard: n(256),
        }
    }
}

/// `[registration_limits]`: the service route that creates accounts. Every
/// caller is the application's server, so there is no per-client budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RegistrationLimits {
    /// Registrations doing database and hash work at once; they also share the
    /// process's password workers with logins.
    pub max_in_flight: NonZeroU16,
    pub global_attempts: NonZeroU16,
    pub global_period_seconds: NonZeroU16,
    pub global_burst: NonZeroU16,
    /// One sustained attempt per this many seconds, per identity.
    pub identity_period_seconds: NonZeroU16,
    pub identity_burst: NonZeroU16,
    pub identity_keys_per_shard: NonZeroU16,
}

impl Default for RegistrationLimits {
    fn default() -> Self {
        Self {
            max_in_flight: n(2),
            global_attempts: n(2),
            global_period_seconds: n(1),
            global_burst: n(20),
            identity_period_seconds: n(60),
            identity_burst: n(3),
            identity_keys_per_shard: n(256),
        }
    }
}

/// `[verification_issue_limits]`: new verification links. The per-user budget
/// keeps a caller from mail-bombing one address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct VerificationIssueLimits {
    pub global_attempts: NonZeroU16,
    pub global_period_seconds: NonZeroU16,
    pub global_burst: NonZeroU16,
    /// One sustained link per this many seconds, per user.
    pub user_period_seconds: NonZeroU16,
    pub user_burst: NonZeroU16,
    pub user_keys_per_shard: NonZeroU16,
}

impl Default for VerificationIssueLimits {
    fn default() -> Self {
        Self {
            global_attempts: n(2),
            global_period_seconds: n(1),
            global_burst: n(20),
            user_period_seconds: n(600),
            user_burst: n(3),
            user_keys_per_shard: n(512),
        }
    }
}

/// `[verify_limits]`: verification link confirmations on the public listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct VerifyLimits {
    /// Sustained attempts per period for one client address (IPv6: its /64).
    pub client_attempts: NonZeroU16,
    pub client_period_seconds: NonZeroU16,
    pub client_burst: NonZeroU16,
    pub client_keys_per_shard: NonZeroU16,
    pub global_attempts: NonZeroU16,
    pub global_period_seconds: NonZeroU16,
    pub global_burst: NonZeroU16,
}

impl Default for VerifyLimits {
    fn default() -> Self {
        Self {
            client_attempts: n(1),
            client_period_seconds: n(1),
            client_burst: n(10),
            client_keys_per_shard: n(1024),
            global_attempts: n(20),
            global_period_seconds: n(1),
            global_burst: n(40),
        }
    }
}

/// A new key stays tracked for one key period, and the global breaker bounds
/// how many new keys that period can admit: at most
/// `global_burst + global rate x key period`. Keep that a quarter of the store
/// so uneven shards do not fill and lock out unseen keys.
fn store_fits(
    [burst, attempts, period]: [NonZeroU16; 3],
    key_period: NonZeroU16,
    keys_per_shard: NonZeroU16,
) -> bool {
    let [burst, attempts, period, key_period, keys] =
        [burst, attempts, period, key_period, keys_per_shard].map(|value| u64::from(value.get()));
    4 * (burst * period + attempts * key_period) <= 16 * keys * period
}

impl LoginLimits {
    pub(super) fn validate(&self) -> Result<(), ConfigError> {
        store_fits(
            [self.global_burst, self.global_attempts, self.global_period_seconds],
            self.identity_period_seconds,
            self.identity_keys_per_shard,
        )
        .ok_or(invalid(
            "login_limits",
            "4 x (global_burst + global rate x identity_period_seconds) must not exceed \
             16 x identity_keys_per_shard",
        ))
    }
}

impl RegistrationLimits {
    pub(super) fn validate(&self) -> Result<(), ConfigError> {
        store_fits(
            [self.global_burst, self.global_attempts, self.global_period_seconds],
            self.identity_period_seconds,
            self.identity_keys_per_shard,
        )
        .ok_or(invalid(
            "registration_limits",
            "4 x (global_burst + global rate x identity_period_seconds) must not exceed \
             16 x identity_keys_per_shard",
        ))
    }
}

impl VerificationIssueLimits {
    pub(super) fn validate(&self) -> Result<(), ConfigError> {
        store_fits(
            [self.global_burst, self.global_attempts, self.global_period_seconds],
            self.user_period_seconds,
            self.user_keys_per_shard,
        )
        .ok_or(invalid(
            "verification_issue_limits",
            "4 x (global_burst + global rate x user_period_seconds) must not exceed \
             16 x user_keys_per_shard",
        ))
    }
}

#[cfg(test)]
mod tests;
