//! Admission, cheapest refusal first, for every route family with a budget.
//!
//! Login:
//!
//! 1. a body-reader slot, then the client's own budget, then the router-wide
//!    budget: one client's junk never spends what other clients need;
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
//! (suspensions, reinstatements and session revocations), imports (with
//! imported password replacements), dynamic client registrations and the other
//! delegated-grant requests take a router-wide budget of their own.
//!
//! No step queues. Budgets are per process, reset on restart and not shared
//! between instances.

use std::hash::{BuildHasher, Hash, RandomState};
use std::net::IpAddr;
use std::num::{NonZeroU16, NonZeroU32, NonZeroU64, NonZeroUsize};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use fair_machines::{KeyedFair, Lane};
use sha2::{Digest, Sha256};
use strongroom_core::config::{
    KeyedRate, LoginLimits, PasswordChangeLimits, Rate, RecoveryIssueLimits, RecoveryLimits,
    RegistrationLimits, RotationLimits, VerificationIssueLimits, VerifyLimits,
};
use throttle_machines::{GcraPolicy, KeyedGcra, Refusal};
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
    DelegationClientGlobal,
    DelegationGlobal,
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
            Self::DelegationClientGlobal => "client registration rate limited",
            Self::DelegationGlobal => "delegation rate limited",
            Self::RotationClient | Self::RotationGlobal | Self::RotationSession => {
                "rotation rate limited"
            }
        }
    }
}

#[derive(Debug)]
pub struct LoginAdmission {
    pub(super) readers: Semaphore,
    pub(super) clients: Budget<IpAddr>,
    pub(super) global: Budget<()>,
    pub(super) workers: Semaphore,
    orgs: Orgs,
    pub(super) identities: Budget<[u8; 32]>,
}

const ORG_LANES: usize = 64;

#[derive(Debug)]
struct Orgs {
    lanes: Mutex<KeyedFair<ORG_LANES>>,
    seed: RandomState,
}

impl Orgs {
    fn new(slots: NonZeroU16) -> Self {
        let lanes = KeyedFair::new(NonZeroU32::from(slots));
        Self { lanes: Mutex::new(lanes), seed: RandomState::new() }
    }

    fn lanes(&self) -> MutexGuard<'_, KeyedFair<ORG_LANES>> {
        self.lanes.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn admit(&self, org: Uuid) -> Option<OrgSlot<'_>> {
        let lane = self.lanes().admit(self.seed.hash_one(org), NonZeroU32::MIN).ok()?;
        Some(OrgSlot { orgs: self, lane })
    }
}

/// One org's share of the login work slots, returned on drop.
#[derive(Debug)]
pub struct OrgSlot<'a> {
    orgs: &'a Orgs,
    lane: Lane,
}

impl Drop for OrgSlot<'_> {
    fn drop(&mut self) {
        let released = self.orgs.lanes().release(self.lane, NonZeroU32::MIN);
        debug_assert!(released.is_ok(), "{released:?}");
    }
}

/// Registration on the service listener: its caller is the application's
/// server, so the budgets are router-wide and per identity, never per client.
#[derive(Debug)]
pub struct RegistrationAdmission {
    global: Budget<()>,
    workers: Semaphore,
    identities: Budget<[u8; 32]>,
}

/// New verification links: router-wide, then per user (no mail-bombing).
#[derive(Debug)]
pub struct IssueAdmission {
    global: Budget<()>,
    users: Budget<Uuid>,
}

/// Followed verification links on the public listener.
#[derive(Debug)]
pub struct VerifyAdmission {
    clients: Budget<IpAddr>,
    global: Budget<()>,
}

/// New recovery links: router-wide before the body, then per identity (no
/// mail-bombing an address, whether or not it has an account).
#[derive(Debug)]
pub struct RecoveryIssueAdmission {
    global: Budget<()>,
    identities: Budget<[u8; 32]>,
}

/// Followed recovery links on the public listener: per client and router-wide,
/// then a work slot for the hash.
#[derive(Debug)]
pub struct RecoveryAdmission {
    clients: Budget<IpAddr>,
    global: Budget<()>,
    workers: Semaphore,
}

/// Password changes on the public listener. Their caller is often the
/// application's server, so the budgets are router-wide and per user.
#[derive(Debug)]
pub struct PasswordChangeAdmission {
    global: Budget<()>,
    users: Budget<Uuid>,
    workers: Semaphore,
}

/// Explicit rotations: per client, router-wide, then per presented token, so a
/// stolen session cannot be rotated (and its row held) as fast as a client
/// can ask.
#[derive(Debug)]
pub struct RotationAdmission {
    clients: Budget<IpAddr>,
    global: Budget<()>,
    sessions: Budget<[u8; 32]>,
}

/// One router-wide budget for a route family without a key of its own.
#[derive(Debug)]
pub struct RouteBudget {
    limiter: Limiter,
    budget: Budget<()>,
}

/// A [`KeyedGcra`] on its own monotonic clock, started when it is built.
#[derive(Debug)]
pub struct Budget<K> {
    gcra: KeyedGcra<K>,
    epoch: Instant,
}

impl<K: Hash + Eq> Budget<K> {
    pub(super) fn new(gcra: KeyedGcra<K>) -> Self {
        Self { gcra, epoch: Instant::now() }
    }

    #[cfg(test)]
    pub(super) const fn policy(&self) -> GcraPolicy {
        self.gcra.policy()
    }

    /// Keys tracked, recovered ones not yet swept included.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.gcra.len()
    }

    /// `burst` attempts, then one an hour: a budget a test spends at once.
    #[cfg(test)]
    pub(crate) fn hourly(burst: u64) -> Self {
        let one = NonZeroU64::MIN;
        let burst = NonZeroU64::new(burst).expect("non-zero burst");
        Self::new(KeyedGcra::new(
            GcraPolicy::per(Duration::from_secs(3600), one, burst).expect("policy"),
        ))
    }

    /// [`check`](Self::check) at `now` on this budget's clock.
    #[cfg(test)]
    pub(super) fn check_at<Q>(&self, key: &Q, now: Duration) -> Result<(), Duration>
    where
        K: std::borrow::Borrow<Q>,
        Q: Hash + Eq + ToOwned<Owned = K> + ?Sized,
    {
        self.gcra.check_with_retry_after(key, now).map(drop).map_err(|(_, wait)| wait)
    }

    /// Spends one admission for `key` now, or answers how long to wait.
    fn check<Q>(&self, key: &Q) -> Result<(), Duration>
    where
        K: std::borrow::Borrow<Q>,
        Q: Hash + Eq + ToOwned<Owned = K> + ?Sized,
    {
        match self.gcra.check_with_retry_after(key, self.epoch.elapsed()) {
            Ok(_) => Ok(()),
            Err((Refusal::Throttled | Refusal::Full, wait)) => Err(wait),
            // A TAT past Duration::MAX: unreachable for configured rates. Fail
            // closed with a short hint rather than a never.
            Err((Refusal::Overflow, _)) => Err(Duration::from_secs(1)),
        }
    }
}

/// `attempts` per `period` seconds, `burst` back to back from idle.
pub(super) fn policy(rate: Rate) -> GcraPolicy {
    let Rate { attempts, period, burst } = rate;
    // A non-zero period of at most 65535 s and a burst of at most 65535
    // intervals always fit a Duration.
    GcraPolicy::per(
        Duration::from_secs(period.get().into()),
        NonZeroU64::from(attempts),
        NonZeroU64::from(burst),
    )
    .expect("configured rates are finite and non-zero")
}

/// The shard count the store sizing rule assumes.
pub(super) const SHARDS: NonZeroUsize = NonZeroUsize::new(16).expect("16 is non-zero");

fn keyed<K: Hash + Eq>(key: KeyedRate) -> Budget<K> {
    Budget::new(KeyedGcra::with_hasher(
        policy(key.rate),
        SHARDS,
        NonZeroUsize::from(key.keys_per_shard),
        RandomState::new(),
    ))
}

fn global(rate: Rate) -> Budget<()> {
    keyed(KeyedRate { rate, keys_per_shard: NonZeroU16::MIN })
}

fn slots(count: NonZeroU16) -> Semaphore {
    Semaphore::new(usize::from(count.get()))
}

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

fn allow(limiter: Limiter, decision: Result<(), Duration>) -> Result<(), ApiError> {
    decision.map_err(|wait| ApiError::Throttled(limiter, wait))
}

impl LoginAdmission {
    pub fn new(limits: LoginLimits) -> Self {
        Self {
            readers: slots(limits.max_body_readers),
            clients: keyed(limits.clients()),
            global: global(limits.global()),
            workers: slots(limits.max_in_flight),
            orgs: Orgs::new(limits.org_slots()),
            identities: keyed(limits.identities()),
        }
    }

    /// Admits `client` to send its body. Charges nothing when no reader slot is free.
    pub fn admit(&self, client: IpAddr) -> Result<SemaphorePermit<'_>, ApiError> {
        let reader = self.readers.try_acquire().map_err(|_| ApiError::Busy)?;
        allow(Limiter::Client, self.clients.check(&client))?;
        allow(Limiter::Global, self.global.check(&()))?;
        Ok(reader)
    }

    /// Admits a decoded login to database and hash work. Hold the slots until done.
    pub(super) fn work(
        &self,
        body: &LoginBody<'_>,
    ) -> Result<(SemaphorePermit<'_>, OrgSlot<'_>), ApiError> {
        let worker = self.workers.try_acquire().map_err(|_| ApiError::Busy)?;
        let org = self.orgs.admit(body.org_id).ok_or(ApiError::Busy)?;
        self.check_identity(body)?;
        Ok((worker, org))
    }

    pub(super) fn check_identity(&self, body: &LoginBody<'_>) -> Result<(), ApiError> {
        allow(Limiter::Identity, self.identities.check(&body.admission_key()))
    }
}

impl RegistrationAdmission {
    pub fn new(limits: RegistrationLimits) -> Self {
        Self {
            global: global(limits.global()),
            workers: slots(limits.max_in_flight),
            identities: keyed(limits.identities()),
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
        Self { global: global(limits.global()), users: keyed(limits.users()) }
    }

    pub fn admit(&self, user: Uuid) -> Result<(), ApiError> {
        allow(Limiter::IssueGlobal, self.global.check(&()))?;
        allow(Limiter::IssueUser, self.users.check(&user))
    }
}

impl RecoveryIssueAdmission {
    pub fn new(limits: RecoveryIssueLimits) -> Self {
        Self { global: global(limits.global()), identities: keyed(limits.identities()) }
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
            clients: keyed(limits.clients()),
            global: global(limits.global()),
            workers: slots(limits.max_in_flight),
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
            global: global(limits.global()),
            users: keyed(limits.users()),
            workers: slots(limits.max_in_flight),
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
            clients: keyed(limits.clients()),
            global: global(limits.global()),
            sessions: keyed(limits.sessions()),
        }
    }

    /// Before the database; `session` is the presented token's digest.
    pub fn admit(&self, client: IpAddr, session: &[u8; 32]) -> Result<(), ApiError> {
        allow(Limiter::RotationClient, self.clients.check(&client))?;
        allow(Limiter::RotationGlobal, self.global.check(&()))?;
        allow(Limiter::RotationSession, self.sessions.check(session))
    }
}

impl RouteBudget {
    pub fn new(limiter: Limiter, rate: Rate) -> Self {
        Self { limiter, budget: global(rate) }
    }

    pub fn admit(&self) -> Result<(), ApiError> {
        allow(self.limiter, self.budget.check(&()))
    }
}

impl VerifyAdmission {
    pub fn new(limits: VerifyLimits) -> Self {
        Self { clients: keyed(limits.clients()), global: global(limits.global()) }
    }

    pub fn admit(&self, client: IpAddr) -> Result<(), ApiError> {
        allow(Limiter::VerifyClient, self.clients.check(&client))?;
        allow(Limiter::VerifyGlobal, self.global.check(&()))
    }
}

#[cfg(test)]
mod tests;
