//! Admission, cheapest refusal first, for every route family with a budget.
//!
//! Login:
//!
//! 1. a body-reader slot, then the client's own budget, then the router-wide
//!    breaker: one client's junk never spends what other clients need;
//! 2. the body is read under a short deadline while holding only a reader slot;
//! 3. a work slot, then the identity budget, held through database/hash work.
//!
//! Registration takes the global budget before its body, then the identity
//! budget and a work slot. Verification issuing takes the global budget, then
//! the user's; recovery issuing the global budget before its body, then the
//! identity's. A followed verification link takes the client's budget, then
//! the global one; a followed recovery link the same, then a work slot. A
//! password change takes the global budget before its body and, once its
//! session is known, the user's budget and a work slot. A rotation takes the
//! client's budget, the router-wide one and the presented token's, all before
//! the database. Cancellations, event feed reads, account control
//! (suspensions, reinstatements and session revocations) and imports (with
//! imported password replacements) take a router-wide budget of their own.
//!
//! No step queues. Budgets are per process, reset on restart and not shared
//! between instances.

use std::hash::Hash;
use std::net::IpAddr;
use std::num::NonZeroU16;
use std::time::Duration;

use sha2::{Digest, Sha256};
use strongroom_core::config::{
    AccountControlLimits, EventFeedLimits, ImportLimits, LoginLimits, PasswordChangeLimits,
    RecoveryIssueLimits, RecoveryLimits, RegistrationCancelLimits, RegistrationLimits,
    RotationLimits, VerificationIssueLimits, VerifyLimits,
};
use throttle_machines::{Decision, GcraParams, KeyedGcra};
use tokio::sync::{Semaphore, SemaphorePermit};
use uuid::Uuid;

use super::LoginBody;
use super::response::ApiError;

/// Which budget refused an attempt. Logged, never disclosed to the client
/// beyond the route family its message names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Limiter {
    Client,
    Global,
    Identity,
    RegistrationGlobal,
    RegistrationIdentity,
    IssueGlobal,
    IssueUser,
    VerifyClient,
    VerifyGlobal,
    RecoveryIssueGlobal,
    RecoveryIssueIdentity,
    RecoveryClient,
    RecoveryGlobal,
    PasswordChangeGlobal,
    PasswordChangeUser,
    CancelGlobal,
    FeedGlobal,
    AccountControlGlobal,
    ImportGlobal,
    RotationClient,
    RotationGlobal,
    RotationSession,
}

impl Limiter {
    /// The refusal message, naming the route family and nothing else.
    pub const fn message(self) -> &'static str {
        match self {
            Self::Client | Self::Global | Self::Identity => "login rate limited",
            Self::RegistrationGlobal | Self::RegistrationIdentity => "registration rate limited",
            Self::IssueGlobal | Self::IssueUser => "verification rate limited",
            Self::VerifyClient | Self::VerifyGlobal => "verify rate limited",
            Self::RecoveryIssueGlobal | Self::RecoveryIssueIdentity => {
                "recovery issue rate limited"
            }
            Self::RecoveryClient | Self::RecoveryGlobal => "recovery rate limited",
            Self::PasswordChangeGlobal | Self::PasswordChangeUser => "password change rate limited",
            Self::CancelGlobal => "cancellation rate limited",
            Self::FeedGlobal => "event feed rate limited",
            Self::AccountControlGlobal => "account control rate limited",
            Self::ImportGlobal => "import rate limited",
            Self::RotationClient | Self::RotationGlobal | Self::RotationSession => {
                "rotation rate limited"
            }
        }
    }
}

#[derive(Debug)]
pub struct LoginAdmission {
    pub(super) readers: Semaphore,
    pub(super) clients: KeyedGcra<IpAddr>,
    pub(super) global: KeyedGcra<()>,
    pub(super) workers: Semaphore,
    pub(super) identities: KeyedGcra<[u8; 32]>,
}

/// Registration on the service listener: its caller is the application's
/// server, so the budgets are router-wide and per identity, never per client.
#[derive(Debug)]
pub struct RegistrationAdmission {
    global: KeyedGcra<()>,
    workers: Semaphore,
    identities: KeyedGcra<[u8; 32]>,
}

/// New verification links: router-wide, then per user (no mail-bombing).
#[derive(Debug)]
pub struct IssueAdmission {
    global: KeyedGcra<()>,
    users: KeyedGcra<Uuid>,
}

/// Followed verification links on the public listener.
#[derive(Debug)]
pub struct VerifyAdmission {
    clients: KeyedGcra<IpAddr>,
    global: KeyedGcra<()>,
}

/// New recovery links: router-wide before the body, then per identity (no
/// mail-bombing an address, whether or not it has an account).
#[derive(Debug)]
pub struct RecoveryIssueAdmission {
    global: KeyedGcra<()>,
    identities: KeyedGcra<[u8; 32]>,
}

/// Followed recovery links on the public listener: per client and router-wide,
/// then a work slot for the hash.
#[derive(Debug)]
pub struct RecoveryAdmission {
    clients: KeyedGcra<IpAddr>,
    global: KeyedGcra<()>,
    workers: Semaphore,
}

/// Password changes on the public listener. Their caller is often the
/// application's server, so the budgets are router-wide and per user.
#[derive(Debug)]
pub struct PasswordChangeAdmission {
    global: KeyedGcra<()>,
    users: KeyedGcra<Uuid>,
    workers: Semaphore,
}

/// Explicit rotations: per client, router-wide, then per presented token, so a
/// stolen session cannot be rotated (and its row held) as fast as a client
/// can ask.
#[derive(Debug)]
pub struct RotationAdmission {
    clients: KeyedGcra<IpAddr>,
    global: KeyedGcra<()>,
    sessions: KeyedGcra<[u8; 32]>,
}

/// One router-wide budget for a route family without a key of its own.
#[derive(Debug)]
pub struct Breaker {
    limiter: Limiter,
    budget: KeyedGcra<()>,
}

/// `attempts` per `period` sustained, bursting to `burst`, over at most
/// `keys_per_shard` tracked keys in each of the sixteen shards.
fn budget<K: Hash + Eq>(
    attempts: NonZeroU16,
    period: NonZeroU16,
    burst: NonZeroU16,
    keys_per_shard: NonZeroU16,
) -> KeyedGcra<K> {
    let rate = f64::from(attempts.get()) / f64::from(period.get());
    KeyedGcra::new(GcraParams::from_rate(rate, u32::from(burst.get())))
        .max_keys_per_shard(usize::from(keys_per_shard.get()))
}

/// A router-wide breaker: one key.
fn breaker(attempts: NonZeroU16, period: NonZeroU16, burst: NonZeroU16) -> KeyedGcra<()> {
    budget(attempts, period, burst, NonZeroU16::MIN)
}

const ONE: NonZeroU16 = NonZeroU16::MIN;

/// A fixed-size, domain-separated key for one identity in one org: budgets
/// never retain attacker-sized strings. Fields are length-prefixed.
pub fn identity_key(domain: &[u8], org: Uuid, kind: &str, identity: &str) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(domain);
    hash.update(org.as_bytes());
    for field in [kind.as_bytes(), identity.as_bytes()] {
        hash.update(field.len().to_le_bytes());
        hash.update(field);
    }
    hash.finalize().into()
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

impl LoginAdmission {
    pub fn new(limits: LoginLimits) -> Self {
        Self {
            readers: Semaphore::new(usize::from(limits.max_body_readers.get())),
            clients: budget(
                limits.client_attempts,
                limits.client_period_seconds,
                limits.client_burst,
                limits.client_keys_per_shard,
            ),
            global: breaker(
                limits.global_attempts,
                limits.global_period_seconds,
                limits.global_burst,
            ),
            workers: Semaphore::new(usize::from(limits.max_in_flight.get())),
            identities: budget(
                ONE,
                limits.identity_period_seconds,
                limits.identity_burst,
                limits.identity_keys_per_shard,
            ),
        }
    }

    /// Admits `client` to send its body. Charges nothing when no reader slot is free.
    pub fn admit(&self, client: IpAddr) -> Result<SemaphorePermit<'_>, ApiError> {
        let reader = self.readers.try_acquire().map_err(|_| ApiError::Busy)?;
        allow(Limiter::Client, self.clients.check(&client))?;
        allow(Limiter::Global, self.global.check(&()))?;
        Ok(reader)
    }

    /// Admits a decoded login to database and hash work. Hold the slot until done.
    pub(super) fn work(&self, body: &LoginBody<'_>) -> Result<SemaphorePermit<'_>, ApiError> {
        let worker = self.workers.try_acquire().map_err(|_| ApiError::Busy)?;
        self.check_identity(body)?;
        Ok(worker)
    }

    pub(super) fn check_identity(&self, body: &LoginBody<'_>) -> Result<(), ApiError> {
        allow(Limiter::Identity, self.identities.check(&body.admission_key()))
    }
}

impl RegistrationAdmission {
    pub fn new(limits: RegistrationLimits) -> Self {
        Self {
            global: breaker(
                limits.global_attempts,
                limits.global_period_seconds,
                limits.global_burst,
            ),
            workers: Semaphore::new(usize::from(limits.max_in_flight.get())),
            identities: budget(
                ONE,
                limits.identity_period_seconds,
                limits.identity_burst,
                limits.identity_keys_per_shard,
            ),
        }
    }

    /// Before the body is read.
    pub fn admit(&self) -> Result<(), ApiError> {
        allow(Limiter::RegistrationGlobal, self.global.check(&()))
    }

    /// After the body: the identity's budget, then a work slot held through the
    /// database and hash work.
    pub fn work(&self, identity_key: &[u8; 32]) -> Result<SemaphorePermit<'_>, ApiError> {
        allow(Limiter::RegistrationIdentity, self.identities.check(identity_key))?;
        self.workers.try_acquire().map_err(|_| ApiError::Saturated)
    }
}

impl IssueAdmission {
    pub fn new(limits: VerificationIssueLimits) -> Self {
        Self {
            global: breaker(
                limits.global_attempts,
                limits.global_period_seconds,
                limits.global_burst,
            ),
            users: budget(
                ONE,
                limits.user_period_seconds,
                limits.user_burst,
                limits.user_keys_per_shard,
            ),
        }
    }

    pub fn admit(&self, user: Uuid) -> Result<(), ApiError> {
        allow(Limiter::IssueGlobal, self.global.check(&()))?;
        allow(Limiter::IssueUser, self.users.check(&user))
    }
}

impl RecoveryIssueAdmission {
    pub fn new(limits: RecoveryIssueLimits) -> Self {
        Self {
            global: breaker(
                limits.global_attempts,
                limits.global_period_seconds,
                limits.global_burst,
            ),
            identities: budget(
                ONE,
                limits.identity_period_seconds,
                limits.identity_burst,
                limits.identity_keys_per_shard,
            ),
        }
    }

    /// Before the body is read.
    pub fn admit(&self) -> Result<(), ApiError> {
        allow(Limiter::RecoveryIssueGlobal, self.global.check(&()))
    }

    /// After the body, before the database: charged for unknown identities too.
    pub fn identity(&self, identity_key: &[u8; 32]) -> Result<(), ApiError> {
        allow(Limiter::RecoveryIssueIdentity, self.identities.check(identity_key))
    }
}

impl RecoveryAdmission {
    pub fn new(limits: RecoveryLimits) -> Self {
        Self {
            clients: budget(
                limits.client_attempts,
                limits.client_period_seconds,
                limits.client_burst,
                limits.client_keys_per_shard,
            ),
            global: breaker(
                limits.global_attempts,
                limits.global_period_seconds,
                limits.global_burst,
            ),
            workers: Semaphore::new(usize::from(limits.max_in_flight.get())),
        }
    }

    /// Before the body is read.
    pub fn admit(&self, client: IpAddr) -> Result<(), ApiError> {
        allow(Limiter::RecoveryClient, self.clients.check(&client))?;
        allow(Limiter::RecoveryGlobal, self.global.check(&()))
    }

    /// A slot held through the database and hash work.
    pub fn work(&self) -> Result<SemaphorePermit<'_>, ApiError> {
        self.workers.try_acquire().map_err(|_| ApiError::Saturated)
    }
}

impl PasswordChangeAdmission {
    pub fn new(limits: PasswordChangeLimits) -> Self {
        Self {
            global: breaker(
                limits.global_attempts,
                limits.global_period_seconds,
                limits.global_burst,
            ),
            users: budget(
                ONE,
                limits.user_period_seconds,
                limits.user_burst,
                limits.user_keys_per_shard,
            ),
            workers: Semaphore::new(usize::from(limits.max_in_flight.get())),
        }
    }

    /// Before the body is read.
    pub fn admit(&self) -> Result<(), ApiError> {
        allow(Limiter::PasswordChangeGlobal, self.global.check(&()))
    }

    /// Once the session names its user: the user's budget, then a work slot
    /// held through the verification, the hash and the database work.
    pub fn work(&self, user: Uuid) -> Result<SemaphorePermit<'_>, ApiError> {
        allow(Limiter::PasswordChangeUser, self.users.check(&user))?;
        self.workers.try_acquire().map_err(|_| ApiError::Saturated)
    }
}

impl RotationAdmission {
    pub fn new(limits: RotationLimits) -> Self {
        Self {
            clients: budget(
                limits.client_attempts,
                limits.client_period_seconds,
                limits.client_burst,
                limits.client_keys_per_shard,
            ),
            global: breaker(
                limits.global_attempts,
                limits.global_period_seconds,
                limits.global_burst,
            ),
            sessions: budget(
                ONE,
                limits.session_period_seconds,
                limits.session_burst,
                limits.session_keys_per_shard,
            ),
        }
    }

    /// Before the database; `session` is the presented token's digest.
    pub fn admit(&self, client: IpAddr, session: &[u8; 32]) -> Result<(), ApiError> {
        allow(Limiter::RotationClient, self.clients.check(&client))?;
        allow(Limiter::RotationGlobal, self.global.check(&()))?;
        allow(Limiter::RotationSession, self.sessions.check(session))
    }
}

impl Breaker {
    pub fn cancellations(limits: RegistrationCancelLimits) -> Self {
        Self {
            limiter: Limiter::CancelGlobal,
            budget: breaker(
                limits.global_attempts,
                limits.global_period_seconds,
                limits.global_burst,
            ),
        }
    }

    pub fn feed(limits: EventFeedLimits) -> Self {
        Self {
            limiter: Limiter::FeedGlobal,
            budget: breaker(
                limits.global_attempts,
                limits.global_period_seconds,
                limits.global_burst,
            ),
        }
    }

    pub fn account_control(limits: AccountControlLimits) -> Self {
        Self {
            limiter: Limiter::AccountControlGlobal,
            budget: breaker(
                limits.global_attempts,
                limits.global_period_seconds,
                limits.global_burst,
            ),
        }
    }

    pub fn imports(limits: ImportLimits) -> Self {
        Self {
            limiter: Limiter::ImportGlobal,
            budget: breaker(
                limits.global_attempts,
                limits.global_period_seconds,
                limits.global_burst,
            ),
        }
    }

    pub fn admit(&self) -> Result<(), ApiError> {
        allow(self.limiter, self.budget.check(&()))
    }
}

impl VerifyAdmission {
    pub fn new(limits: VerifyLimits) -> Self {
        Self {
            clients: budget(
                limits.client_attempts,
                limits.client_period_seconds,
                limits.client_burst,
                limits.client_keys_per_shard,
            ),
            global: breaker(
                limits.global_attempts,
                limits.global_period_seconds,
                limits.global_burst,
            ),
        }
    }

    pub fn admit(&self, client: IpAddr) -> Result<(), ApiError> {
        allow(Limiter::VerifyClient, self.clients.check(&client))?;
        allow(Limiter::VerifyGlobal, self.global.check(&()))
    }
}

#[cfg(test)]
mod tests;
