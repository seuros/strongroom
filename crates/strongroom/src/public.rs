//! The typed client for the public listener: what a member does, called by
//! the application's server on the member's behalf.
//!
//! Login, logout, rotation, session lookup and password change. The session
//! token travels the way the README documents for clients that keep no
//! cookies: Strongroom delivers it only in `Set-Cookie`, this client reads it
//! from there, and presents it back as `Authorization: Bearer`.
//!
//! The application's server calls without an `Origin`, so the browser policy
//! does not apply to it. Pass the visitor's address where a call takes one:
//! Strongroom's login and password limits count it, provided the server's own
//! address is in Strongroom's `trusted_proxies`.
//!
//! Only named namespaces (`/accounts/<name>/...`) are supported.

use std::fmt;
use std::net::IpAddr;
use std::time::Duration;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::client::{
    BaseUrlError, HttpTransport, InvalidNamespace, Method, TransportError, WireRequest,
    WireResponse,
};
use crate::login::{LoginResponse, MfaRequired, SessionIssued};

/// The header that marks intent on every `POST` and `DELETE`. Not a secret.
pub const INTENT_HEADER: &str = "x-strongroom-request";

#[cfg(test)]
mod tests;

/// A session token (`sr1_...`). `Debug` is redacted; there is no `Display`.
/// Keep it where only the member's browser can present it.
#[derive(Clone, PartialEq, Eq)]
pub struct SessionToken(String);

/// A string that is not a session token. It never echoes one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid session token: expected `sr1_` followed by visible ASCII")]
pub struct InvalidSessionToken;

impl SessionToken {
    /// Checks the token's shape; Strongroom checks its value.
    ///
    /// # Errors
    ///
    /// [`InvalidSessionToken`] unless `token` is `sr1_` and visible ASCII a
    /// header can carry.
    pub fn new(token: impl Into<String>) -> Result<Self, InvalidSessionToken> {
        let token = token.into();
        let shaped = token.len() > 4
            && token.len() <= 512
            && token.starts_with("sr1_")
            && token.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte));
        shaped.then_some(Self(token)).ok_or(InvalidSessionToken)
    }

    /// The wire form, for the member's own cookie. Never log it.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// The token a response delivered: the value of the one `Set-Cookie`
    /// that carries a session. A cleared cookie carries none.
    #[must_use]
    pub fn from_cookies<S: AsRef<str>>(cookies: &[S]) -> Option<Self> {
        let mut found = cookies.iter().filter_map(|cookie| {
            let pair = cookie.as_ref().split(';').next()?;
            let (_, value) = pair.split_once('=')?;
            Self::new(value.trim()).ok()
        });
        let token = found.next()?;
        // Two session cookies in one answer: which one is the member's is
        // not this client's guess to make.
        found.next().is_none().then_some(token)
    }
}

impl fmt::Debug for SessionToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionToken(sr1_<redacted>)")
    }
}

/// One request to the public listener.
#[derive(Debug)]
pub struct PublicRequest {
    pub wire: WireRequest,
    /// The session to present as `Authorization: Bearer`.
    pub bearer: Option<String>,
    /// The visitor this call is made for, sent as `X-Forwarded-For`.
    pub visitor: Option<IpAddr>,
}

/// One answer from the public listener, with the session it delivered.
#[derive(Debug)]
pub struct PublicResponse {
    pub answer: WireResponse,
    pub session: Option<SessionToken>,
}

/// Sends public requests. Implement it to use another HTTP stack; it must
/// send exactly one `X-Strongroom-Request: 1` on anything but a `GET`, the
/// bearer and the visitor when given, and no `Origin` or cookie.
pub trait PublicTransport: Send + Sync {
    fn send(
        &self,
        request: PublicRequest,
    ) -> impl Future<Output = Result<PublicResponse, TransportError>> + Send;
}

/// Why a public call did not answer what was asked. No variant carries a
/// password, a token or the request.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PublicError {
    /// `401 invalid credentials`: a wrong identity or password. Strongroom
    /// does not say which.
    #[error("invalid credentials")]
    InvalidCredentials,
    /// `401 invalid session`: the token is unknown, expired, revoked or
    /// already rotated. Presenting a rotated token to rotation or logout is
    /// reuse and ended its whole family.
    #[error("invalid session")]
    InvalidSession,
    /// `409 identity_unverified`: nobody has proven they own the identity,
    /// so its password cannot be changed here.
    #[error("identity_unverified")]
    IdentityUnverified,
    /// `409 credential_changed`: the session was issued with another
    /// password than the one a login now verifies. Log in again.
    #[error("credential_changed")]
    CredentialChanged,
    /// `422`: a new password the policy refuses, with its reason.
    #[error("invalid_password: {reason}")]
    InvalidPassword { reason: String },
    /// `400`: a malformed request, with the message when given.
    #[error("invalid request")]
    InvalidRequest { reason: Option<String> },
    /// `403`: the origin or intent was refused. A server-side caller sees it
    /// only when its transport adds browser headers.
    #[error("forbidden")]
    Forbidden,
    /// `429`: a login, rotation or password-change limit; retry after.
    #[error("rate limited")]
    RateLimited { retry_after: Duration },
    /// `503`: busy, or the session was being rotated by another request at
    /// that moment. Nothing changed; retry after.
    #[error("busy")]
    Busy { retry_after: Duration },
    /// A success that carried no session token, or a body this client
    /// cannot read: a version mismatch or a proxy in the way.
    #[error("the answer did not carry what the wire documents")]
    Malformed,
    /// Anything the wire does not document.
    #[error("unexpected answer {status}")]
    Unexpected { status: u16, code: Option<String> },
    /// The request never got an answer.
    #[error(transparent)]
    Transport(#[from] TransportError),
}

impl PublicError {
    /// Whether a retry may succeed (`429`, `503`, a transport failure).
    #[must_use]
    pub const fn is_retryable(&self) -> bool {
        matches!(self, Self::RateLimited { .. } | Self::Busy { .. } | Self::Transport(_))
    }

    /// Maps a non-success answer to its documented meaning.
    #[must_use]
    pub fn from_answer(status: u16, body: &[u8], retry_after: Option<Duration>) -> Self {
        #[derive(Deserialize)]
        struct Body {
            error: Option<String>,
            reason: Option<String>,
        }
        let Body { error, reason } =
            serde_json::from_slice(body).unwrap_or(Body { error: None, reason: None });
        let wait = retry_after.unwrap_or(Duration::from_secs(1));
        match (status, error.as_deref()) {
            (400, other) => Self::InvalidRequest { reason: other.map(str::to_owned) },
            (401, Some("invalid session")) => Self::InvalidSession,
            (401, _) => Self::InvalidCredentials,
            (403, _) => Self::Forbidden,
            (409, Some("identity_unverified")) => Self::IdentityUnverified,
            (409, Some("credential_changed")) => Self::CredentialChanged,
            (422, _) => Self::InvalidPassword { reason: reason.unwrap_or_default() },
            (429, _) => Self::RateLimited { retry_after: wait },
            (503, _) => Self::Busy { retry_after: wait },
            (status, code) => Self::Unexpected { status, code: code.map(str::to_owned) },
        }
    }
}

/// What an identity is named by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum IdentityKind {
    Email,
    Username,
}

/// A live session as rotation, lookup and password change describe it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct SessionInfo {
    pub session_id: Uuid,
    pub org_id: Uuid,
    pub app_id: Uuid,
    pub user_id: Uuid,
    pub expires_at: Timestamp,
    /// `false` only for an unverified identity inside its namespace's grace.
    pub identity_verified: bool,
}

/// A session Strongroom just issued or rotated: the token to hand to the
/// member's browser, and what it stands for. The token it replaced is dead.
#[derive(Debug)]
pub struct Rotated {
    pub token: SessionToken,
    pub session: SessionInfo,
}

/// How a password login ended.
#[derive(Debug)]
#[non_exhaustive]
pub enum Login {
    /// Logged in.
    Session { token: SessionToken, issued: SessionIssued },
    /// The password was right and a second factor is owed: its challenge
    /// goes to `/auth/mfa` or a passkey ceremony.
    SecondFactor(MfaRequired),
}

/// One namespace's public API.
#[derive(Debug)]
pub struct PublicClient<T = HttpTransport> {
    transport: T,
    /// `/accounts/{name}`.
    prefix: String,
}

/// Why a [`PublicClient`] could not be made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PublicClientError {
    #[error(transparent)]
    BaseUrl(#[from] BaseUrlError),
    #[error(transparent)]
    Namespace(#[from] InvalidNamespace),
}

impl PublicClient<HttpTransport> {
    /// The client for `namespace` on the public listener at `base_url`, e.g.
    /// `http://127.0.0.1:8080`.
    ///
    /// # Errors
    ///
    /// [`PublicClientError`] for a base URL that is not plain `http` with a
    /// host, or a name Strongroom would not accept.
    pub fn new(base_url: &str, namespace: &str) -> Result<Self, PublicClientError> {
        Ok(Self::with_transport(HttpTransport::new(base_url)?, namespace)?)
    }
}

impl<T: PublicTransport> PublicClient<T> {
    /// The client for `namespace` over another transport.
    ///
    /// # Errors
    ///
    /// [`InvalidNamespace`] unless the name is `[a-z][a-z0-9_]*`, at most 32
    /// bytes.
    pub fn with_transport(transport: T, namespace: &str) -> Result<Self, InvalidNamespace> {
        let named = namespace.len() <= 32
            && namespace.starts_with(|first: char| first.is_ascii_lowercase())
            && namespace
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_');
        if !named {
            return Err(InvalidNamespace);
        }
        Ok(Self { transport, prefix: format!("/accounts/{namespace}") })
    }

    /// Checks a password and opens a session.
    ///
    /// # Errors
    ///
    /// [`PublicError::InvalidCredentials`] for a wrong identity or password,
    /// [`PublicError::RateLimited`] past the login limits.
    pub async fn login(
        &self,
        kind: IdentityKind,
        identity: &str,
        password: &str,
        visitor: Option<IpAddr>,
    ) -> Result<Login, PublicError> {
        #[derive(Serialize)]
        struct Body<'a> {
            identity_kind: IdentityKind,
            identity: &'a str,
            password: &'a str,
        }
        let body = Body { identity_kind: kind, identity, password };
        let answer = self.call(Method::Post, "/auth/login", Some(&body), None, visitor).await?;
        match parse(&answer.answer)? {
            LoginResponse::Mfa(owed) => Ok(Login::SecondFactor(owed)),
            LoginResponse::Session(issued) => {
                let token = answer.session.ok_or(PublicError::Malformed)?;
                Ok(Login::Session { token, issued })
            }
        }
    }

    /// Ends the session and its whole token family.
    ///
    /// # Errors
    ///
    /// [`PublicError::InvalidSession`] when it was not live any more.
    pub async fn logout(&self, token: &SessionToken) -> Result<(), PublicError> {
        self.call::<()>(Method::Delete, "/auth/logout", None, Some(token), None).await.map(|_| ())
    }

    /// Describes the session. Changes nothing.
    ///
    /// # Errors
    ///
    /// [`PublicError::InvalidSession`] when it is not live.
    pub async fn me(&self, token: &SessionToken) -> Result<SessionInfo, PublicError> {
        let answer = self.call::<()>(Method::Get, "/me", None, Some(token), None).await?;
        parse(&answer.answer)
    }

    /// Replaces the session with a new one. `token` is dead afterwards:
    /// presenting it again ends the family, so one caller rotates at a time.
    ///
    /// # Errors
    ///
    /// [`PublicError::InvalidSession`] when it is not live,
    /// [`PublicError::RateLimited`] inside the minimum rotation interval
    /// (the session keeps working).
    pub async fn rotate(
        &self,
        token: &SessionToken,
        visitor: Option<IpAddr>,
    ) -> Result<Rotated, PublicError> {
        let answer =
            self.call::<()>(Method::Post, "/auth/rotate", None, Some(token), visitor).await?;
        rotated(answer)
    }

    /// Changes the session's password. Every other session of the member
    /// ends, and this one is rotated: `token` is dead, store the new one.
    ///
    /// # Errors
    ///
    /// [`PublicError::InvalidCredentials`] for a wrong current password,
    /// [`PublicError::InvalidPassword`] for a new one the policy refuses,
    /// [`PublicError::CredentialChanged`] and
    /// [`PublicError::IdentityUnverified`] as documented. None of them
    /// changes anything: the session keeps working.
    pub async fn change_password(
        &self,
        token: &SessionToken,
        current_password: &str,
        new_password: &str,
        visitor: Option<IpAddr>,
    ) -> Result<Rotated, PublicError> {
        #[derive(Serialize)]
        struct Body<'a> {
            current_password: &'a str,
            new_password: &'a str,
        }
        let body = Body { current_password, new_password };
        let answer =
            self.call(Method::Post, "/auth/password", Some(&body), Some(token), visitor).await?;
        rotated(answer)
    }

    async fn call<B: Serialize + Sync>(
        &self,
        method: Method,
        path: &str,
        body: Option<&B>,
        token: Option<&SessionToken>,
        visitor: Option<IpAddr>,
    ) -> Result<PublicResponse, PublicError> {
        let body = match body {
            Some(body) => Some(serde_json::to_vec(body).map_err(|_| PublicError::Malformed)?),
            None => None,
        };
        let request = PublicRequest {
            wire: WireRequest { method, path: format!("{}{path}", self.prefix), body },
            bearer: token.map(|token| token.expose().to_owned()),
            visitor,
        };
        let answer = self.transport.send(request).await?;
        if matches!(answer.answer.status, 200..=299) {
            return Ok(answer);
        }
        let WireResponse { status, retry_after, body } = &answer.answer;
        Err(PublicError::from_answer(*status, body, *retry_after))
    }
}

fn parse<D: serde::de::DeserializeOwned>(answer: &WireResponse) -> Result<D, PublicError> {
    serde_json::from_slice(&answer.body).map_err(|_| PublicError::Malformed)
}

fn rotated(answer: PublicResponse) -> Result<Rotated, PublicError> {
    let session = parse(&answer.answer)?;
    let token = answer.session.ok_or(PublicError::Malformed)?;
    Ok(Rotated { token, session })
}
