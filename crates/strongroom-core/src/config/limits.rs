//! Admission budgets, one table per route family: password login, session
//! rotation, service registration and its cancellation, verification and
//! recovery links (issued and followed), password changes, the event feed,
//! account control and imports.
//!
//! Nonzero, bounded integers keep every GCRA parameter finite and prevent
//! accidental disabling or unbounded semaphore/map sizing through configuration.

use std::num::NonZeroU16;

use serde::Deserialize;

use super::{ConfigError, invalid, n};

/// Per-public-router login admission. Defaults favor mixed legacy workloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LoginLimits {
    /// Logins doing database and password-hash work at once (after the body).
    pub max_in_flight: NonZeroU16,
    /// Of those, at most this many for one org. Default: half, rounded up.
    pub org_max_in_flight: Option<NonZeroU16>,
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
            org_max_in_flight: None,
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

/// `[rotation_limits]`: explicit rotations, charged before the database.
///
/// The client's budget, the router-wide breaker, then the presented token's
/// own. Each attempt locks its session row, which a recovery, a password change
/// or a cancellation of the same user then has to step around. The minimum
/// interval between two rotations of one session (`[sessions]`) still applies
/// after these.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RotationLimits {
    /// Sustained attempts per period for one client address (IPv6: its /64).
    pub client_attempts: NonZeroU16,
    pub client_period_seconds: NonZeroU16,
    pub client_burst: NonZeroU16,
    pub client_keys_per_shard: NonZeroU16,
    pub global_attempts: NonZeroU16,
    pub global_period_seconds: NonZeroU16,
    pub global_burst: NonZeroU16,
    /// One sustained attempt per this many seconds, per presented token.
    pub session_period_seconds: NonZeroU16,
    pub session_burst: NonZeroU16,
    pub session_keys_per_shard: NonZeroU16,
}

impl Default for RotationLimits {
    fn default() -> Self {
        Self {
            client_attempts: n(20),
            client_period_seconds: n(1),
            client_burst: n(100),
            client_keys_per_shard: n(1024),
            global_attempts: n(100),
            global_period_seconds: n(1),
            global_burst: n(200),
            session_period_seconds: n(10),
            session_burst: n(5),
            session_keys_per_shard: n(1024),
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

/// `[recovery_issue_limits]`: new recovery links, on the service listener.
/// The per-identity budget keeps a caller from mail-bombing one address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RecoveryIssueLimits {
    pub global_attempts: NonZeroU16,
    pub global_period_seconds: NonZeroU16,
    pub global_burst: NonZeroU16,
    /// One sustained link per this many seconds, per identity.
    pub identity_period_seconds: NonZeroU16,
    pub identity_burst: NonZeroU16,
    pub identity_keys_per_shard: NonZeroU16,
}

impl Default for RecoveryIssueLimits {
    fn default() -> Self {
        Self {
            global_attempts: n(2),
            global_period_seconds: n(1),
            global_burst: n(20),
            identity_period_seconds: n(600),
            identity_burst: n(3),
            identity_keys_per_shard: n(512),
        }
    }
}

/// `[recovery_limits]`: recovery link completions on the public listener,
/// each of which hashes a new password.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RecoveryLimits {
    /// Completions doing database and hash work at once; they share the
    /// process's password workers with logins.
    pub max_in_flight: NonZeroU16,
    /// Sustained attempts per period for one client address (IPv6: its /64).
    pub client_attempts: NonZeroU16,
    pub client_period_seconds: NonZeroU16,
    pub client_burst: NonZeroU16,
    pub client_keys_per_shard: NonZeroU16,
    pub global_attempts: NonZeroU16,
    pub global_period_seconds: NonZeroU16,
    pub global_burst: NonZeroU16,
}

impl Default for RecoveryLimits {
    fn default() -> Self {
        Self {
            max_in_flight: n(2),
            client_attempts: n(1),
            client_period_seconds: n(1),
            client_burst: n(10),
            client_keys_per_shard: n(1024),
            global_attempts: n(5),
            global_period_seconds: n(1),
            global_burst: n(20),
        }
    }
}

/// `[password_change_limits]`: self-service password changes on the public
/// listener. The caller is often the application's server, so the budgets
/// are router-wide and per user, never per client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PasswordChangeLimits {
    /// Changes doing database and hash work at once; they share the process's
    /// password workers with logins.
    pub max_in_flight: NonZeroU16,
    pub global_attempts: NonZeroU16,
    pub global_period_seconds: NonZeroU16,
    pub global_burst: NonZeroU16,
    /// One sustained attempt per this many seconds, per user: each attempt
    /// verifies a guess of the current password.
    pub user_period_seconds: NonZeroU16,
    pub user_burst: NonZeroU16,
    pub user_keys_per_shard: NonZeroU16,
}

impl Default for PasswordChangeLimits {
    fn default() -> Self {
        Self {
            max_in_flight: n(2),
            global_attempts: n(5),
            global_period_seconds: n(1),
            global_burst: n(20),
            user_period_seconds: n(60),
            user_burst: n(5),
            user_keys_per_shard: n(512),
        }
    }
}

/// `[registration_cancel_limits]`: a namespace's registration cancellations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RegistrationCancelLimits {
    pub global_attempts: NonZeroU16,
    pub global_period_seconds: NonZeroU16,
    pub global_burst: NonZeroU16,
}

impl Default for RegistrationCancelLimits {
    fn default() -> Self {
        Self { global_attempts: n(2), global_period_seconds: n(1), global_burst: n(20) }
    }
}

/// `[event_feed_limits]`: a namespace's event feed reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EventFeedLimits {
    pub global_attempts: NonZeroU16,
    pub global_period_seconds: NonZeroU16,
    pub global_burst: NonZeroU16,
}

impl Default for EventFeedLimits {
    fn default() -> Self {
        Self { global_attempts: n(20), global_period_seconds: n(1), global_burst: n(40) }
    }
}

/// `[account_control_limits]`: a namespace's suspensions, reinstatements and
/// session revocations, together.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AccountControlLimits {
    pub global_attempts: NonZeroU16,
    pub global_period_seconds: NonZeroU16,
    pub global_burst: NonZeroU16,
}

impl Default for AccountControlLimits {
    fn default() -> Self {
        Self { global_attempts: n(5), global_period_seconds: n(1), global_burst: n(50) }
    }
}

/// `[import_limits]`: a namespace's imports and imported password
/// replacements, together. Neither hashes anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ImportLimits {
    pub global_attempts: NonZeroU16,
    pub global_period_seconds: NonZeroU16,
    pub global_burst: NonZeroU16,
}

impl Default for ImportLimits {
    fn default() -> Self {
        Self { global_attempts: n(20), global_period_seconds: n(1), global_burst: n(100) }
    }
}

/// `[delegation_client_limits]`: a namespace's dynamic client registrations
/// (`POST .../delegation/clients`), which any internet client can trigger
/// through the application's open registration endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DelegationClientLimits {
    pub global_attempts: NonZeroU16,
    pub global_period_seconds: NonZeroU16,
    pub global_burst: NonZeroU16,
}

impl Default for DelegationClientLimits {
    fn default() -> Self {
        Self { global_attempts: n(2), global_period_seconds: n(1), global_burst: n(20) }
    }
}

/// `[delegation_limits]`: every other delegated-grant request of a namespace.
///
/// Authorization checks, codes, exchanges, refreshes, introspections, lists,
/// disconnects and personal tokens, together. Introspection runs on every
/// protected request, so the default is generous.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DelegationLimits {
    pub global_attempts: NonZeroU16,
    pub global_period_seconds: NonZeroU16,
    pub global_burst: NonZeroU16,
}

impl Default for DelegationLimits {
    fn default() -> Self {
        Self { global_attempts: n(500), global_period_seconds: n(1), global_burst: n(2000) }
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

/// The capacity rule for a store keyed by identity, as the refusal states it.
const IDENTITY_STORE: &str = "4 x (global_burst + global rate x identity_period_seconds) must \
                              not exceed 16 x identity_keys_per_shard";
/// The capacity rule for a store keyed by client address.
const CLIENT_STORE: &str = "4 x (global_burst + global rate x client_period_seconds) must not \
                            exceed 16 x client_keys_per_shard";
/// The capacity rule for a store keyed by presented session token.
const SESSION_STORE: &str = "4 x (global_burst + global rate x session_period_seconds) must \
                             not exceed 16 x session_keys_per_shard";
/// The capacity rule for a store keyed by user.
const USER_STORE: &str = "4 x (global_burst + global rate x user_period_seconds) must not \
                          exceed 16 x user_keys_per_shard";

/// `attempts` per `period` seconds sustained, bursting to `burst`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rate {
    pub attempts: NonZeroU16,
    pub period: NonZeroU16,
    pub burst: NonZeroU16,
}

/// A [`Rate`] per key, over at most `keys_per_shard` keys in each of 16 shards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyedRate {
    pub rate: Rate,
    pub keys_per_shard: NonZeroU16,
}

const ONE: NonZeroU16 = NonZeroU16::MIN;

/// [`store_fits`] for `table`, refused with `rule` naming its keyed store.
///
/// A client store is charged before the global budget, so one client's junk
/// never spends what other clients need: the rule sizes it for the clients the
/// global budget admits, while a spray of distinct addresses can still fill it
/// and refuse new clients until their keys age out.
fn keyed(
    table: &'static str,
    rule: &'static str,
    global: Rate,
    key: KeyedRate,
) -> Result<(), ConfigError> {
    let global = [global.burst, global.attempts, global.period];
    store_fits(global, key.rate.period, key.keys_per_shard).ok_or(invalid(table, rule))
}

macro_rules! keyed_rate {
    ($self:ident, $attempts:expr, $period:ident, $burst:ident, $keys:ident) => {
        KeyedRate {
            rate: Rate { attempts: $attempts, period: $self.$period, burst: $self.$burst },
            keys_per_shard: $self.$keys,
        }
    };
}

macro_rules! budget_accessor {
    (clients) => {
        #[must_use]
        pub const fn clients(&self) -> KeyedRate {
            keyed_rate!(
                self,
                self.client_attempts,
                client_period_seconds,
                client_burst,
                client_keys_per_shard
            )
        }
    };
    (identities) => {
        #[must_use]
        pub const fn identities(&self) -> KeyedRate {
            keyed_rate!(self, ONE, identity_period_seconds, identity_burst, identity_keys_per_shard)
        }
    };
    (users) => {
        #[must_use]
        pub const fn users(&self) -> KeyedRate {
            keyed_rate!(self, ONE, user_period_seconds, user_burst, user_keys_per_shard)
        }
    };
    (sessions) => {
        #[must_use]
        pub const fn sessions(&self) -> KeyedRate {
            keyed_rate!(self, ONE, session_period_seconds, session_burst, session_keys_per_shard)
        }
    };
}

macro_rules! global_rate {
    ($($ty:ident),*) => {$(
        impl $ty {
            #[must_use]
            pub const fn global(&self) -> Rate {
                Rate {
                    attempts: self.global_attempts,
                    period: self.global_period_seconds,
                    burst: self.global_burst,
                }
            }
        }
    )*};
}

macro_rules! keyed_budgets {
    ($($ty:ident $table:literal [$($key:ident $(: $rule:ident)?),+];)*) => {
        global_rate!($($ty),*);
        $(impl $ty {
            $(budget_accessor!($key);)+

            pub(super) fn validate(&self) -> Result<(), ConfigError> {
                $($(keyed($table, $rule, self.global(), self.$key())?;)?)+
                Ok(())
            }
        })*
    };
}

keyed_budgets! {
    LoginLimits "login_limits" [clients, identities: IDENTITY_STORE];
    RotationLimits "rotation_limits" [clients: CLIENT_STORE, sessions: SESSION_STORE];
    RegistrationLimits "registration_limits" [identities: IDENTITY_STORE];
    VerificationIssueLimits "verification_issue_limits" [users: USER_STORE];
    VerifyLimits "verify_limits" [clients: CLIENT_STORE];
    RecoveryIssueLimits "recovery_issue_limits" [identities: IDENTITY_STORE];
    RecoveryLimits "recovery_limits" [clients: CLIENT_STORE];
    PasswordChangeLimits "password_change_limits" [users: USER_STORE];
}

global_rate!(
    RegistrationCancelLimits,
    EventFeedLimits,
    AccountControlLimits,
    ImportLimits,
    DelegationClientLimits,
    DelegationLimits
);

impl LoginLimits {
    #[must_use]
    pub fn org_slots(&self) -> NonZeroU16 {
        self.org_max_in_flight.unwrap_or_else(|| self.max_in_flight.div_ceil(n(2)))
    }

    pub(super) fn validate_slots(&self) -> Result<(), ConfigError> {
        (self.org_slots() <= self.max_in_flight).ok_or(invalid(
            "login_limits.org_max_in_flight",
            "must not exceed login_limits.max_in_flight",
        ))
    }
}

#[cfg(test)]
mod tests;
