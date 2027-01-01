//! JSON responses and the error type every public handler returns.

use std::convert::Infallible;
use std::error::Error as StdError;
use std::fmt;
use std::time::Duration;

use rama::http::header::{self, InvalidHeaderValue};
use rama::http::service::web::response::{IntoResponse, Json};
use rama::http::{HeaderMap, HeaderValue, Response, StatusCode};
use serde::ser::{Serialize, SerializeMap, Serializer};
use strongroom_core::auth::account_control::AccountControlError;
use strongroom_core::auth::delegation::DelegationError;
use strongroom_core::auth::events::FeedError;
use strongroom_core::auth::password_change::PasswordChangeError;
use strongroom_core::auth::provision::ProvisionError;
use strongroom_core::auth::recovery::RecoveryError;
use strongroom_core::auth::registration::RegistrationError;
use strongroom_core::auth::replacement::ReplacementError;
use strongroom_core::config::PasswordRefusal;
use strongroom_core::{AuthError, Error};

use super::admission::Limiter;

/// A handler failure, rendered as `{"error": "<message>"}`.
#[derive(Debug)]
pub enum ApiError {
    /// Client error with a fixed message.
    Rejected(StatusCode, &'static str),
    /// Admission budget exhausted; independent of account existence or status.
    Throttled(Limiter, Duration),
    /// A request that conflicts with stored state, by code: `binding_conflict`,
    /// `identity_taken`, `already_verified`, `identity_disabled`,
    /// `cursor_ahead`, `identity_unverified`, `credential_changed`,
    /// `account_disabled` or `no_active_credential`.
    Conflict(&'static str),
    /// A new password the policy refuses, with the reason to report.
    InvalidPassword(PasswordRefusal),
    /// A verification or recovery token that is unknown, used, revoked or
    /// expired: `invalid` or `expired`.
    InvalidToken(&'static str),
    /// The session rotated too recently for the configured minimum interval.
    /// Unlike a denial this keeps the presented session usable.
    RotationThrottled(Duration),
    /// A refusal that may succeed later: `429` with `Retry-After` and this code.
    RetryLater(&'static str, Duration),
    /// A `400`-family refusal with a code the caller maps and the fixed reason
    /// it acts on: `{"error": <code>, "reason": <why>}`.
    Reasoned(StatusCode, &'static str, &'static str),
    /// A `400` authorization refusal the application may send back to the
    /// client: `{"error", "reason", "redirect_uri"}`, with the concrete URI
    /// Strongroom matched against the client's registration.
    Redirectable(&'static str, &'static str, Box<str>),
    /// All in-flight login slots are occupied; never queue another request.
    Busy,
    /// Every session-endpoint slot is occupied; never queue another request.
    Saturated,
    /// Internal refusal reason; never rendered verbatim to public clients.
    Auth(AuthError),
    /// Server-side failure: logged, answered with a generic 500.
    Core(Error),
    /// The database is unreachable (connection, TLS, pool) or a wait hit its
    /// deadline (pool, lock or statement): retryable 503, the same answer the
    /// open circuit gives. Unexpected SQL errors stay [`Self::Core`] (500).
    Overloaded(Error),
    /// The database circuit is open: refused before any database work.
    DbDown(Duration),
    /// A `Set-Cookie` value could not be encoded.
    Header(InvalidHeaderValue),
}

impl ApiError {
    pub const FORBIDDEN: Self = Self::Rejected(StatusCode::FORBIDDEN, "request not allowed");
    pub const INVALID_SESSION: Self = Self::Rejected(StatusCode::UNAUTHORIZED, "invalid session");
    pub const INVALID_JSON: Self = Self::Rejected(StatusCode::BAD_REQUEST, "invalid json");
    pub const INVALID_BODY: Self = Self::Rejected(StatusCode::BAD_REQUEST, "invalid request body");
    pub const INVALID_LOGIN: Self =
        Self::Rejected(StatusCode::BAD_REQUEST, "invalid login request");
    pub const BODY_TOO_LARGE: Self =
        Self::Rejected(StatusCode::PAYLOAD_TOO_LARGE, "request body too large");
    /// Missing, duplicate, malformed or wrong: one answer for all of them.
    pub const INVALID_SERVICE_KEY: Self =
        Self::Rejected(StatusCode::UNAUTHORIZED, "invalid service key");
    pub const NOT_FOUND: Self = Self::Rejected(StatusCode::NOT_FOUND, "not found");
    pub const UNKNOWN_AUDIENCE: Self = Self::Rejected(StatusCode::BAD_REQUEST, "unknown audience");
    pub const INVALID_REGISTRATION: Self =
        Self::Rejected(StatusCode::BAD_REQUEST, "invalid registration request");
    pub const INVALID_RECOVERY: Self =
        Self::Rejected(StatusCode::BAD_REQUEST, "invalid recovery request");
    pub const IDENTITY_UNVERIFIED: Self = Self::Conflict("identity_unverified");
    pub const INVALID_IMPORT: Self =
        Self::Rejected(StatusCode::BAD_REQUEST, "invalid import request");
    pub const UNSUPPORTED_IMPORT: Self =
        Self::Rejected(StatusCode::BAD_REQUEST, "unsupported import policy");
}

impl From<AccountControlError> for ApiError {
    fn from(err: AccountControlError) -> Self {
        match err {
            AccountControlError::NotFound => Self::NOT_FOUND,
            AccountControlError::AccountDisabled => Self::Conflict("account_disabled"),
            AccountControlError::AccountInactive => Self::Conflict("account_inactive"),
            AccountControlError::IdentityTaken => Self::Conflict("identity_taken"),
            AccountControlError::NoUsername => Self::Conflict("no_username"),
            AccountControlError::InvalidUsername => {
                Self::Rejected(StatusCode::BAD_REQUEST, "invalid_username")
            }
            AccountControlError::InvalidLabel => {
                Self::Rejected(StatusCode::BAD_REQUEST, "invalid_label")
            }
            AccountControlError::Core(core) => core.into(),
        }
    }
}

impl From<DelegationError> for ApiError {
    fn from(err: DelegationError) -> Self {
        match err {
            DelegationError::InvalidRequest => {
                Self::Rejected(StatusCode::BAD_REQUEST, "invalid_request")
            }
            // A lock wait past two seconds, or a link that changed twice.
            DelegationError::Busy => Self::Saturated,
            DelegationError::Core(core) => core.into(),
        }
    }
}

impl From<FeedError> for ApiError {
    fn from(err: FeedError) -> Self {
        match err {
            // Restored, failed over or copied: the consumer must start over.
            FeedError::CursorAhead => Self::Conflict("cursor_ahead"),
            FeedError::Core(core) => core.into(),
        }
    }
}

impl From<ProvisionError> for ApiError {
    fn from(err: ProvisionError) -> Self {
        match err {
            ProvisionError::InvalidDocument => Self::INVALID_IMPORT,
            ProvisionError::UnsupportedPolicy => Self::UNSUPPORTED_IMPORT,
            ProvisionError::BindingConflict => Self::Conflict("binding_conflict"),
            ProvisionError::IdentityConflict => Self::Conflict("identity_taken"),
            // The namespace's org/app binding is wrong: a deployment error.
            ProvisionError::InvalidScope => Self::invalid_scope(),
            ProvisionError::Database(db) => Error::Db(db).into(),
        }
    }
}

impl From<ReplacementError> for ApiError {
    fn from(err: ReplacementError) -> Self {
        match err {
            ReplacementError::InvalidDocument => Self::INVALID_IMPORT,
            ReplacementError::UnknownBinding
            | ReplacementError::UnknownUsername
            | ReplacementError::UnknownRegistration => Self::NOT_FOUND,
            ReplacementError::NoActiveCredential => Self::Conflict("no_active_credential"),
            ReplacementError::CredentialChanged => Self::Conflict("credential_changed"),
            ReplacementError::Database(db) => Error::Db(db).into(),
        }
    }
}

impl From<RecoveryError> for ApiError {
    fn from(err: RecoveryError) -> Self {
        match err {
            RecoveryError::InvalidRequest => Self::INVALID_RECOVERY,
            RecoveryError::InvalidPassword(reason) => Self::InvalidPassword(reason),
            RecoveryError::Core(core) => core.into(),
        }
    }
}

impl From<PasswordChangeError> for ApiError {
    fn from(err: PasswordChangeError) -> Self {
        match err {
            PasswordChangeError::InvalidSession => Self::INVALID_SESSION,
            // Rendered like a refused login: `invalid credentials`.
            PasswordChangeError::InvalidCredentials => Self::Auth(AuthError::InvalidCredentials),
            PasswordChangeError::IdentityUnverified => Self::IDENTITY_UNVERIFIED,
            PasswordChangeError::CredentialChanged => Self::Conflict("credential_changed"),
            PasswordChangeError::InvalidPassword(reason) => Self::InvalidPassword(reason),
            PasswordChangeError::Core(core) => core.into(),
        }
    }
}

impl From<RegistrationError> for ApiError {
    fn from(err: RegistrationError) -> Self {
        match err {
            RegistrationError::InvalidRequest => Self::INVALID_REGISTRATION,
            RegistrationError::InvalidPassword(reason) => Self::InvalidPassword(reason),
            RegistrationError::BindingConflict => Self::Conflict("binding_conflict"),
            RegistrationError::IdentityTaken => Self::Conflict("identity_taken"),
            // The namespace's org/app binding is wrong: a deployment error.
            RegistrationError::InvalidScope => Self::invalid_scope(),
            RegistrationError::NotFound => Self::NOT_FOUND,
            RegistrationError::AlreadyVerified => Self::Conflict("already_verified"),
            RegistrationError::IdentityDisabled => Self::Conflict("identity_disabled"),
            RegistrationError::Core(core) => core.into(),
        }
    }
}

impl From<Error> for ApiError {
    fn from(err: Error) -> Self {
        match err {
            Error::Auth(AuthError::SessionNotFound) => Self::INVALID_SESSION,
            Error::Auth(auth) => Self::Auth(auth),
            Error::Db(ref db) if overloaded(db) || unreachable(db) => Self::Overloaded(err),
            other => Self::Core(other),
        }
    }
}

impl ApiError {
    fn invalid_scope() -> Self {
        Self::Core(Error::Db(sqlx::Error::Protocol(
            "the namespace's app does not belong to its org".into(),
        )))
    }

    pub(crate) const fn is_outage(&self) -> bool {
        matches!(self, Self::Core(Error::Db(db)) | Self::Overloaded(Error::Db(db)) if unreachable(db))
    }
}

const fn unreachable(err: &sqlx::Error) -> bool {
    matches!(
        err,
        sqlx::Error::PoolTimedOut
            | sqlx::Error::PoolClosed
            | sqlx::Error::Io(_)
            | sqlx::Error::Tls(_)
            | sqlx::Error::WorkerCrashed
    )
}

/// Pool exhaustion, `lock_not_available` (55P03) or `query_canceled` (57014).
fn overloaded(err: &sqlx::Error) -> bool {
    matches!(err, sqlx::Error::PoolTimedOut)
        || err
            .as_database_error()
            .and_then(sqlx::error::DatabaseError::code)
            .is_some_and(|code| code == "55P03" || code == "57014")
}

impl From<InvalidHeaderValue> for ApiError {
    fn from(err: InvalidHeaderValue) -> Self {
        Self::Header(err)
    }
}

/// Extractor rejections that cannot happen (`State`, `Request`).
impl From<Infallible> for ApiError {
    fn from(never: Infallible) -> Self {
        match never {}
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        match self {
            Self::Rejected(status, message) => error(status, message),
            Self::Throttled(limiter, delay) => {
                retryable(StatusCode::TOO_MANY_REQUESTS, limiter.message(), delay)
            }
            Self::Conflict(code) => error(StatusCode::CONFLICT, code),
            Self::InvalidPassword(reason) => json(
                StatusCode::UNPROCESSABLE_ENTITY,
                Reasoned { error: "invalid_password", reason: reason.code() },
                None,
            ),
            Self::InvalidToken(reason) => {
                json(StatusCode::BAD_REQUEST, Reasoned { error: "invalid_token", reason }, None)
            }
            Self::RotationThrottled(delay) => {
                retryable(StatusCode::TOO_MANY_REQUESTS, "rotation rate limited", delay)
            }
            Self::RetryLater(code, delay) => retryable(StatusCode::TOO_MANY_REQUESTS, code, delay),
            Self::Reasoned(status, error, reason) => json(status, Reasoned { error, reason }, None),
            Self::Redirectable(error, reason, redirect_uri) => json(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "error": error, "reason": reason, "redirect_uri": redirect_uri }),
                None,
            ),
            Self::Busy => {
                retryable(StatusCode::SERVICE_UNAVAILABLE, "login busy", Duration::from_secs(1))
            }
            Self::Saturated => {
                retryable(StatusCode::SERVICE_UNAVAILABLE, "server busy", Duration::from_secs(1))
            }
            Self::Auth(_) => error(StatusCode::UNAUTHORIZED, "invalid credentials"),
            Self::Core(err) => internal(&err),
            Self::Overloaded(err) => {
                tracing::warn!(
                    error = &err as &(dyn StdError + 'static),
                    "database unavailable or wait timed out"
                );
                retryable(StatusCode::SERVICE_UNAVAILABLE, "server busy", Duration::from_secs(1))
            }
            Self::DbDown(delay) => retryable(StatusCode::SERVICE_UNAVAILABLE, "server busy", delay),
            Self::Header(err) => internal(&err),
        }
    }
}

/// Logs a server-side failure and hides its details from the client.
fn internal(err: &(dyn StdError + 'static)) -> Response {
    tracing::error!(error = err, "request failed");
    error(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
}

/// JSON response, optionally setting the session cookie.
pub fn json(status: StatusCode, body: impl Serialize, cookie: Option<HeaderValue>) -> Response {
    let mut response =
        (status, cookie.map(|value| [(header::SET_COOKIE, value)]), Json(body)).into_response();
    private(response.headers_mut());
    response
}

pub fn private(headers: &mut HeaderMap) {
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
}

fn error(status: StatusCode, message: impl fmt::Display) -> Response {
    json(status, ErrorBody(message), None)
}

pub(super) fn retryable(status: StatusCode, message: &'static str, delay: Duration) -> Response {
    // HTTP delta-seconds must round up, never advertise an early retry.
    let seconds = delay.as_secs().saturating_add(u64::from(delay.subsec_nanos() != 0)).max(1);
    let mut response = error(status, message);
    response.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from(seconds));
    response
}

/// `{"error": <code>, "reason": <why>}`: a refusal the caller acts on.
#[derive(serde::Serialize)]
struct Reasoned {
    error: &'static str,
    reason: &'static str,
}

/// `{"error": <message>}`, serialized from `Display` without an intermediate `String`.
struct ErrorBody<D>(D);

impl<D: fmt::Display> Serialize for ErrorBody<D> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(1))?;
        map.serialize_entry("error", &format_args!("{}", self.0))?;
        map.end()
    }
}

#[cfg(test)]
mod tests;
