//! Process-local counters, rendered in the Prometheus text format on the admin
//! listener. Counters only: never identities, addresses or credentials.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};

/// How one login attempt ended. Logged and counted, never shown to clients
/// beyond the generic status they already receive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginOutcome {
    Success,
    /// Unknown identity, wrong password or inactive access.
    Refused,
    /// Malformed, oversized or slow body.
    Invalid,
    /// Browser policy (origin or intent header).
    Forbidden,
    ThrottledClient,
    ThrottledGlobal,
    ThrottledIdentity,
    /// No reader or worker slot.
    Busy,
    /// Database wait deadline (pool, lock or statement).
    Unavailable,
    Error,
}

impl LoginOutcome {
    const ALL: [Self; 10] = [
        Self::Success,
        Self::Refused,
        Self::Invalid,
        Self::Forbidden,
        Self::ThrottledClient,
        Self::ThrottledGlobal,
        Self::ThrottledIdentity,
        Self::Busy,
        Self::Unavailable,
        Self::Error,
    ];

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Refused => "refused",
            Self::Invalid => "invalid",
            Self::Forbidden => "forbidden",
            Self::ThrottledClient => "throttled_client",
            Self::ThrottledGlobal => "throttled_global",
            Self::ThrottledIdentity => "throttled_identity",
            Self::Busy => "busy",
            Self::Unavailable => "unavailable",
            Self::Error => "error",
        }
    }
}

#[derive(Debug, Default)]
pub struct Metrics {
    logins: [AtomicU64; LoginOutcome::ALL.len()],
    sessions_busy: AtomicU64,
    rotations_throttled: AtomicU64,
    connections_refused: AtomicU64,
    request_timeouts: AtomicU64,
}

impl Metrics {
    pub fn login(&self, outcome: LoginOutcome) {
        self.logins[outcome as usize].fetch_add(1, Ordering::Relaxed);
    }

    pub fn session_busy(&self) {
        self.sessions_busy.fetch_add(1, Ordering::Relaxed);
    }

    pub fn rotation_throttled(&self) {
        self.rotations_throttled.fetch_add(1, Ordering::Relaxed);
    }

    pub fn connection_refused(&self) {
        self.connections_refused.fetch_add(1, Ordering::Relaxed);
    }

    pub fn request_timeout(&self) {
        self.request_timeouts.fetch_add(1, Ordering::Relaxed);
    }

    /// Prometheus text exposition format 0.0.4.
    #[must_use]
    pub fn render(&self) -> String {
        let mut out = String::with_capacity(1024);
        let load = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        out.push_str("# HELP strongroom_login_total Login attempts by outcome.\n");
        out.push_str("# TYPE strongroom_login_total counter\n");
        for outcome in LoginOutcome::ALL {
            let count = load(&self.logins[outcome as usize]);
            writeln!(out, "strongroom_login_total{{outcome=\"{}\"}} {count}", outcome.label())
                .expect("formatting into a String cannot fail");
        }
        for (name, help, counter) in [
            (
                "strongroom_session_busy_total",
                "Session requests refused for lack of a slot.",
                &self.sessions_busy,
            ),
            (
                "strongroom_rotations_throttled_total",
                "Rotations refused by the minimum interval between rotations.",
                &self.rotations_throttled,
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
        ] {
            writeln!(out, "# HELP {name} {help}\n# TYPE {name} counter\n{name} {}", load(counter))
                .expect("formatting into a String cannot fail");
        }
        out
    }
}

#[cfg(test)]
mod tests;
