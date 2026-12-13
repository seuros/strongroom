//! Process-local counters, rendered in the Prometheus text format on the admin
//! listener. Counters and one cardinality estimate: never identities, addresses,
//! tokens or credentials.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;

use distinct::DistinctWindow;

pub(crate) mod distinct;

/// One labelled counter family: a closed set of outcomes.
pub trait Outcome: Copy + 'static {
    const ALL: &'static [Self];
    /// Metric name and help text.
    const FAMILY: (&'static str, &'static str);

    fn label(self) -> &'static str;
}

/// Declares an outcome enum with its labels and its counter family.
macro_rules! outcomes {
    (
        $(#[$meta:meta])*
        $name:ident: $metric:literal, $help:literal {
            $($(#[$variant_meta:meta])* $variant:ident => $label:literal,)+
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum $name {
            $($(#[$variant_meta])* $variant,)+
        }

        impl Outcome for $name {
            const ALL: &'static [Self] = &[$(Self::$variant),+];
            const FAMILY: (&'static str, &'static str) = ($metric, $help);

            fn label(self) -> &'static str {
                match self {
                    $(Self::$variant => $label,)+
                }
            }
        }
    };
}

outcomes! {
    /// How one login attempt ended. Logged and counted, never shown to clients
    /// beyond the generic status they already receive.
    LoginOutcome: "strongroom_login_total", "Login attempts by outcome." {
        Success => "success",
        /// Unknown identity, wrong password or inactive access.
        Refused => "refused",
        /// Malformed, oversized or slow body.
        Invalid => "invalid",
        /// Browser policy (origin or intent header).
        Forbidden => "forbidden",
        ThrottledClient => "throttled_client",
        ThrottledGlobal => "throttled_global",
        ThrottledIdentity => "throttled_identity",
        /// No reader or worker slot.
        Busy => "busy",
        /// Database wait deadline (pool, lock or statement).
        Unavailable => "unavailable",
        Error => "error",
    }
}

outcomes! {
    /// How one service registration ended.
    RegistrationOutcome: "strongroom_registration_total", "Service registrations by outcome." {
        Created => "created",
        /// An exact replay answered with its receipt.
        Replayed => "replayed",
        /// A binding conflict, a taken identity, or a refused password or field.
        Refused => "refused",
        /// Service key or browser policy.
        Unauthorized => "unauthorized",
        Throttled => "throttled",
        Busy => "busy",
        Error => "error",
    }
}

outcomes! {
    /// How one request for a verification link ended.
    IssueOutcome: "strongroom_verification_issue_total", "Verification links requested, by outcome." {
        Issued => "issued",
        /// Unknown user, or already verified.
        Refused => "refused",
        Unauthorized => "unauthorized",
        Throttled => "throttled",
        Error => "error",
    }
}

outcomes! {
    /// How one cancelled registration ended.
    CancelOutcome: "strongroom_registration_cancel_total", "Registration cancellations by outcome." {
        Cancelled => "cancelled",
        /// Unknown external ID, verified or disabled identity.
        Refused => "refused",
        Unauthorized => "unauthorized",
        /// A session mid-rotation, or a database wait deadline: retry.
        Busy => "busy",
        Error => "error",
    }
}

outcomes! {
    /// How one verification link confirmation ended.
    VerifyOutcome: "strongroom_verify_total", "Verification links confirmed, by outcome." {
        Verified => "verified",
        /// Consumed before (a second click), identity verified.
        AlreadyVerified => "already_verified",
        Expired => "expired",
        Invalid => "invalid",
        /// Not JSON, unknown fields, or oversized.
        Malformed => "malformed",
        /// Browser policy (origin or intent header).
        Forbidden => "forbidden",
        Throttled => "throttled",
        /// Database wait deadline (pool, lock or statement).
        Unavailable => "unavailable",
        Error => "error",
    }
}

outcomes! {
    /// How one request for a recovery link ended.
    RecoveryIssueOutcome: "strongroom_recovery_issue_total",
        "Recovery links requested, by outcome." {
        Issued => "issued",
        /// No usable identity, or an invalid request.
        Refused => "refused",
        Unauthorized => "unauthorized",
        Throttled => "throttled",
        Error => "error",
    }
}

outcomes! {
    /// How one recovery link completion ended.
    RecoveryOutcome: "strongroom_recovery_total", "Recovery links completed, by outcome." {
        Recovered => "recovered",
        Expired => "expired",
        Invalid => "invalid",
        /// The `[passwords]` policy refused the new password; the link is unused.
        InvalidPassword => "invalid_password",
        /// Not JSON, unknown fields, or oversized.
        Malformed => "malformed",
        /// Browser policy (origin or intent header).
        Forbidden => "forbidden",
        Throttled => "throttled",
        /// No work slot.
        Busy => "busy",
        /// Database wait deadline (pool, lock or statement).
        Unavailable => "unavailable",
        Error => "error",
    }
}

outcomes! {
    /// How one password change ended.
    PasswordChangeOutcome: "strongroom_password_change_total", "Password changes by outcome." {
        Changed => "changed",
        /// A wrong current password.
        Refused => "refused",
        InvalidSession => "invalid_session",
        /// The `[passwords]` policy refused the new password.
        InvalidPassword => "invalid_password",
        /// An unverified identity, or a session whose credential is not the
        /// identity's current one.
        Conflict => "conflict",
        /// Not JSON, unknown fields, or oversized.
        Malformed => "malformed",
        /// Browser policy (origin or intent header).
        Forbidden => "forbidden",
        Throttled => "throttled",
        /// No work slot.
        Busy => "busy",
        /// Database wait deadline (pool, lock or statement), or the presented
        /// session mid-rotation.
        Unavailable => "unavailable",
        Error => "error",
    }
}

outcomes! {
    /// How one suspension, reinstatement or session revocation ended.
    AccountControlOutcome: "strongroom_account_control_total",
        "Suspensions, reinstatements, closures, renames and session revocations, by outcome." {
        Suspended => "suspended",
        Reinstated => "reinstated",
        Revoked => "revoked",
        /// An account closed for good.
        Closed => "closed",
        /// A username changed.
        Renamed => "renamed",
        /// Suspended or active already: nothing changed.
        Unchanged => "unchanged",
        /// Unknown user, a disabled account or an invalid request.
        Refused => "refused",
        Unauthorized => "unauthorized",
        Throttled => "throttled",
        /// A session mid-rotation or logout, or a database wait deadline: retry.
        Busy => "busy",
        Error => "error",
    }
}

outcomes! {
    /// How one import or imported password replacement ended.
    ImportOutcome: "strongroom_import_total", "Imports and imported password replacements, by outcome." {
        Created => "created",
        /// An exact replay answered with its receipt.
        Replayed => "replayed",
        Replaced => "replaced",
        /// The hash was the active one already: nothing changed.
        Unchanged => "unchanged",
        /// An invalid request, an unsupported policy, a binding or identity
        /// conflict, an unknown binding or a changed credential.
        Refused => "refused",
        Unauthorized => "unauthorized",
        Throttled => "throttled",
        /// A database wait deadline: retry.
        Busy => "busy",
        Error => "error",
    }
}

outcomes! {
    /// How one delegated-grant service request ended (registration,
    /// authorization check, code, exchange, refresh, introspection, list,
    /// disconnect or personal token).
    DelegationOutcome: "strongroom_delegation_total", "Delegated-grant service requests, by outcome." {
        /// Answered with what was asked: issued, refreshed, listed, an active
        /// or inactive introspection, a disconnect.
        Answered => "answered",
        /// `invalid_grant`, `invalid_target`, `invalid_scope`, `invalid_request`,
        /// `invalid_client`, a quota, a conflict or an unknown token.
        Refused => "refused",
        Unauthorized => "unauthorized",
        Throttled => "throttled",
        /// A lock wait past two seconds or a database wait deadline: retry.
        Busy => "busy",
        Error => "error",
    }
}

/// Counters for one [`Outcome`] family, indexed by declaration order.
#[derive(Debug)]
struct Counters<const N: usize>([AtomicU64; N]);

impl<const N: usize> Default for Counters<N> {
    fn default() -> Self {
        Self(std::array::from_fn(|_| AtomicU64::new(0)))
    }
}

impl<const N: usize> Counters<N> {
    fn add<O: Outcome + PartialEq>(&self, outcome: O) {
        if let Some(index) = O::ALL.iter().position(|known| *known == outcome) {
            self.0[index].fetch_add(1, Ordering::Relaxed);
        }
    }

    fn render<O: Outcome>(&self, out: &mut String) {
        let (name, help) = O::FAMILY;
        writeln!(out, "# HELP {name} {help}\n# TYPE {name} counter")
            .expect("formatting into a String cannot fail");
        for (outcome, count) in O::ALL.iter().zip(&self.0) {
            let count = count.load(Ordering::Relaxed);
            writeln!(out, "{name}{{outcome=\"{}\"}} {count}", outcome.label())
                .expect("formatting into a String cannot fail");
        }
    }
}

#[derive(Debug, Default)]
pub struct Metrics {
    logins: Counters<{ LoginOutcome::ALL.len() }>,
    registrations: Counters<{ RegistrationOutcome::ALL.len() }>,
    issues: Counters<{ IssueOutcome::ALL.len() }>,
    cancels: Counters<{ CancelOutcome::ALL.len() }>,
    verifies: Counters<{ VerifyOutcome::ALL.len() }>,
    recovery_issues: Counters<{ RecoveryIssueOutcome::ALL.len() }>,
    recoveries: Counters<{ RecoveryOutcome::ALL.len() }>,
    password_changes: Counters<{ PasswordChangeOutcome::ALL.len() }>,
    account_controls: Counters<{ AccountControlOutcome::ALL.len() }>,
    imports: Counters<{ ImportOutcome::ALL.len() }>,
    delegations: Counters<{ DelegationOutcome::ALL.len() }>,
    sessions_busy: AtomicU64,
    rotations_throttled: AtomicU64,
    rotations_rate_limited: AtomicU64,
    tokens_issued: AtomicU64,
    connections_refused: AtomicU64,
    request_timeouts: AtomicU64,
    db_refusals: AtomicU64,
    db_open: AtomicBool,
    pub(crate) refused_identities: DistinctWindow,
}

impl Metrics {
    pub fn login(&self, outcome: LoginOutcome) {
        self.logins.add(outcome);
    }

    /// Counts the keyed identity tag of a refused login towards the distinct
    /// estimate.
    pub fn refused_identity(&self, tag: u64) {
        self.refused_identities.add(tag, Instant::now());
    }

    pub fn registration(&self, outcome: RegistrationOutcome) {
        self.registrations.add(outcome);
    }

    pub fn issue(&self, outcome: IssueOutcome) {
        self.issues.add(outcome);
    }

    pub fn cancel(&self, outcome: CancelOutcome) {
        self.cancels.add(outcome);
    }

    pub fn verify(&self, outcome: VerifyOutcome) {
        self.verifies.add(outcome);
    }

    pub fn recovery_issue(&self, outcome: RecoveryIssueOutcome) {
        self.recovery_issues.add(outcome);
    }

    pub fn recovery(&self, outcome: RecoveryOutcome) {
        self.recoveries.add(outcome);
    }

    pub fn password_change(&self, outcome: PasswordChangeOutcome) {
        self.password_changes.add(outcome);
    }

    pub fn account_control(&self, outcome: AccountControlOutcome) {
        self.account_controls.add(outcome);
    }

    pub fn import(&self, outcome: ImportOutcome) {
        self.imports.add(outcome);
    }

    pub fn delegation(&self, outcome: DelegationOutcome) {
        self.delegations.add(outcome);
    }

    pub fn session_busy(&self) {
        self.sessions_busy.fetch_add(1, Ordering::Relaxed);
    }

    pub fn rotation_throttled(&self) {
        self.rotations_throttled.fetch_add(1, Ordering::Relaxed);
    }

    pub fn token_issued(&self) {
        self.tokens_issued.fetch_add(1, Ordering::Relaxed);
    }

    pub fn rotation_rate_limited(&self) {
        self.rotations_rate_limited.fetch_add(1, Ordering::Relaxed);
    }

    pub fn connection_refused(&self) {
        self.connections_refused.fetch_add(1, Ordering::Relaxed);
    }

    pub fn request_timeout(&self) {
        self.request_timeouts.fetch_add(1, Ordering::Relaxed);
    }

    pub fn db_refused(&self) {
        self.db_refusals.fetch_add(1, Ordering::Relaxed);
    }

    pub fn db_open(&self, open: bool) {
        self.db_open.store(open, Ordering::Relaxed);
    }

    /// Prometheus text exposition format 0.0.4.
    #[must_use]
    pub fn render(&self) -> String {
        let mut out = String::with_capacity(4096);
        self.logins.render::<LoginOutcome>(&mut out);
        self.registrations.render::<RegistrationOutcome>(&mut out);
        self.issues.render::<IssueOutcome>(&mut out);
        self.cancels.render::<CancelOutcome>(&mut out);
        self.verifies.render::<VerifyOutcome>(&mut out);
        self.recovery_issues.render::<RecoveryIssueOutcome>(&mut out);
        self.recoveries.render::<RecoveryOutcome>(&mut out);
        self.password_changes.render::<PasswordChangeOutcome>(&mut out);
        self.account_controls.render::<AccountControlOutcome>(&mut out);
        self.imports.render::<ImportOutcome>(&mut out);
        self.delegations.render::<DelegationOutcome>(&mut out);
        for (name, help, counter) in [
            (
                "strongroom_session_busy_total",
                "Session requests refused for lack of a slot.",
                &self.sessions_busy,
            ),
            (
                "strongroom_audience_tokens_issued_total",
                "Audience tokens minted from a live session.",
                &self.tokens_issued,
            ),
            (
                "strongroom_rotations_throttled_total",
                "Rotations refused by the minimum interval between rotations.",
                &self.rotations_throttled,
            ),
            (
                "strongroom_rotations_rate_limited_total",
                "Rotations refused by [rotation_limits] before the database.",
                &self.rotations_rate_limited,
            ),
            (
                "strongroom_connections_refused_total",
                "Connections closed at the connection cap.",
                &self.connections_refused,
            ),
            (
                "strongroom_request_timeouts_total",
                "Requests answered by the request deadline.",
                &self.request_timeouts,
            ),
            (
                "strongroom_db_breaker_refusals_total",
                "Requests refused while the database circuit was open.",
                &self.db_refusals,
            ),
        ] {
            let count = counter.load(Ordering::Relaxed);
            writeln!(out, "# HELP {name} {help}\n# TYPE {name} counter\n{name} {count}")
                .expect("formatting into a String cannot fail");
        }
        let name = "strongroom_db_breaker_open";
        let open = u8::from(self.db_open.load(Ordering::Relaxed));
        writeln!(
            out,
            "# HELP {name} 1 while the database circuit refuses requests.\n# TYPE {name} gauge\n{name} {open}"
        )
        .expect("formatting into a String cannot fail");
        let name = "strongroom_login_refused_distinct_identities";
        let help = "Estimated distinct identities refused a login in the last complete minute: \
                    many suggests credential stuffing, few a targeted guess.";
        let estimate = self.refused_identities.estimate(Instant::now());
        writeln!(out, "# HELP {name} {help}\n# TYPE {name} gauge\n{name} {estimate:.0}")
            .expect("formatting into a String cannot fail");
        out
    }
}

#[cfg(test)]
mod tests;
