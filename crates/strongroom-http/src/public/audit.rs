//! One `info` line per login decision (target `strongroom::login`): outcome, reason,
//! namespace, org/app, a keyed tag of the identity and the client address.
//! Passwords, tokens, cookies and plaintext identities are never logged.

use std::fmt::{self, Display};
use std::hash::{BuildHasher, RandomState};

use rama::http::{Response, StatusCode};
use uuid::Uuid;

use super::LoginBody;
use super::admission::Limiter;
use super::client::Client;
use super::response::ApiError;
use crate::metrics::{LoginOutcome, Metrics, Outcome as _};

/// Per-process key for identity tags: lines of one process correlate, but a tag
/// cannot be reversed by hashing guessed email addresses.
#[derive(Debug, Default)]
pub(super) struct IdentityTags(RandomState);

pub(super) struct LoginAudit<'a> {
    account: &'a str,
    client: Client,
    scope: Option<(Uuid, Uuid)>,
    identity: Option<u64>,
}

impl<'a> LoginAudit<'a> {
    pub const fn new(account: &'a str, client: Client) -> Self {
        Self { account, client, scope: None, identity: None }
    }

    pub const fn client(&self) -> Client {
        self.client
    }

    /// Records who the attempt is for, once the body has been decoded.
    pub fn identified(&mut self, body: &LoginBody<'_>, tags: &IdentityTags) {
        self.scope = Some((body.org_id, body.app_id));
        self.identity = Some(tags.0.hash_one(body.admission_key()));
    }

    pub fn finish(self, result: &Result<Response, ApiError>, metrics: &Metrics) {
        let (outcome, reason) = classify(result);
        metrics.login(outcome);
        if let (LoginOutcome::Refused, Some(tag)) = (outcome, self.identity) {
            metrics.refused_identity(tag);
        }
        tracing::info!(
            target: "strongroom::login",
            outcome = %outcome.label(),
            reason = %shown(reason),
            account = %if self.account.is_empty() { "-" } else { self.account },
            org_id = %shown(self.scope.map(|(org, _)| org)),
            app_id = %shown(self.scope.map(|(_, app)| app)),
            identity = %shown(self.identity.map(|tag| fmt::from_fn(move |f| write!(f, "{tag:016x}")))),
            client = %shown(self.client.ip),
            peer = %shown(self.client.peer.filter(|peer| Some(*peer) != self.client.ip)),
            "login decision",
        );
    }
}

fn classify(result: &Result<Response, ApiError>) -> (LoginOutcome, Option<String>) {
    let Err(error) = result else {
        return (LoginOutcome::Success, None);
    };
    match error {
        ApiError::Auth(reason) => (LoginOutcome::Refused, Some(reason.to_string())),
        ApiError::Throttled(Limiter::Client, _) => (LoginOutcome::ThrottledClient, None),
        ApiError::Throttled(Limiter::Global, _) => (LoginOutcome::ThrottledGlobal, None),
        ApiError::Throttled(Limiter::Identity, _) => (LoginOutcome::ThrottledIdentity, None),
        ApiError::Busy | ApiError::Saturated => (LoginOutcome::Busy, None),
        ApiError::Overloaded(_) | ApiError::DbDown(_) => (LoginOutcome::Unavailable, None),
        ApiError::Rejected(StatusCode::FORBIDDEN, _) => (LoginOutcome::Forbidden, None),
        ApiError::Rejected(_, message) => (LoginOutcome::Invalid, Some((*message).to_owned())),
        // Rotation throttling and the other routes' refusals never reach
        // here: only logins are audited.
        ApiError::RotationThrottled(_)
        | ApiError::RetryLater(..)
        | ApiError::Reasoned(..)
        | ApiError::Redirectable(..)
        | ApiError::Throttled(
            Limiter::RegistrationGlobal
            | Limiter::RegistrationIdentity
            | Limiter::IssueGlobal
            | Limiter::IssueUser
            | Limiter::VerifyClient
            | Limiter::VerifyGlobal
            | Limiter::RecoveryIssueGlobal
            | Limiter::RecoveryIssueIdentity
            | Limiter::RecoveryClient
            | Limiter::RecoveryGlobal
            | Limiter::PasswordChangeGlobal
            | Limiter::PasswordChangeUser
            | Limiter::CancelGlobal
            | Limiter::FeedGlobal
            | Limiter::AccountControlGlobal
            | Limiter::ImportGlobal
            | Limiter::DelegationClientGlobal
            | Limiter::DelegationGlobal
            | Limiter::RotationClient
            | Limiter::RotationGlobal
            | Limiter::RotationSession,
            _,
        )
        | ApiError::Conflict(_)
        | ApiError::InvalidPassword(_)
        | ApiError::InvalidToken(_)
        | ApiError::Core(_)
        | ApiError::Header(_) => (LoginOutcome::Error, None),
    }
}

/// `-` for a field the attempt never reached.
pub(super) fn shown<T: Display>(value: Option<T>) -> impl Display {
    fmt::from_fn(move |f| match &value {
        Some(value) => value.fmt(f),
        None => f.write_str("-"),
    })
}

#[cfg(test)]
mod tests;
