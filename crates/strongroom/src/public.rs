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
    BaseUrlError, ErrorBody, HttpTransport, InvalidNamespace, Method, TransportError, WireRequest,
    WireResponse,
};
use crate::login::{
    AudienceToken, LoginResponse, MfaRequired, OidcAssertion, OidcCallback, OidcLink, OidcLinked,
    OidcRedirect, OidcStepUp, OidcUnlinkRequest, PasskeyAssertion, PasskeyOptions,
    PasskeyRegistered, PasskeyRegistration, PasskeyRemove, RecoveryCodes, SessionIssued,
    TotpEnrollment,
};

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
    /// `409 mfa_enrolled`: TOTP is active already; remove it first.
    #[error("mfa_enrolled")]
    MfaEnrolled,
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
        let ErrorBody { error, reason } = ErrorBody::parse(body);
        let wait = retry_after.unwrap_or(Duration::from_secs(1));
        match (status, error.as_deref()) {
            (400, other) => Self::InvalidRequest { reason: other.map(str::to_owned) },
            (401, Some("invalid session")) => Self::InvalidSession,
            (401, _) => Self::InvalidCredentials,
            (403, _) => Self::Forbidden,
            (409, Some("identity_unverified")) => Self::IdentityUnverified,
            (409, Some("credential_changed")) => Self::CredentialChanged,
            (409, Some("mfa_enrolled")) => Self::MfaEnrolled,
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
    /// The device the sign-in was linked to, if the login declared one.
    pub device_id: Option<Uuid>,
}

/// What a device is, as the application describes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum DeviceKind {
    Browser,
    Native,
    Cli,
    Other,
}

/// The device a sign-in comes from, as the application declares it.
///
/// `id` is the application's own identifier: generate a random one per
/// device and keep it there (a long-lived cookie, the keychain). Strongroom
/// does not authenticate it, so a device is a label for listing and
/// revocation, never a reason to trust a sign-in. `id` and `label` are 1 to
/// 128 bytes without control characters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct DeviceDeclaration<'a> {
    pub id: &'a str,
    pub label: &'a str,
    pub kind: DeviceKind,
}

/// A session Strongroom just issued or rotated: the token to hand to the
/// member's browser, and what it stands for. The token it replaced is dead.
#[derive(Debug)]
pub struct Rotated {
    pub token: SessionToken,
    pub session: SessionInfo,
}

/// How a sign-in request ended.
#[derive(Debug)]
#[non_exhaustive]
pub enum Login {
    /// Signed in.
    Session { token: SessionToken, issued: SessionIssued },
    /// A second factor is owed: its challenge goes to
    /// [`PublicClient::second_factor`] or [`PublicClient::begin_passkey`].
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
        self.login_on(kind, identity, password, None, visitor).await
    }

    /// [`PublicClient::login`] on a device. When a second factor is owed,
    /// the device counts on the request that answers it.
    ///
    /// # Errors
    ///
    /// As [`PublicClient::login`], and [`PublicError::InvalidRequest`] for a device
    /// `id` or `label` out of bounds.
    pub async fn login_on(
        &self,
        kind: IdentityKind,
        identity: &str,
        password: &str,
        device: Option<DeviceDeclaration<'_>>,
        visitor: Option<IpAddr>,
    ) -> Result<Login, PublicError> {
        #[derive(Serialize)]
        struct Fields<'a> {
            identity_kind: IdentityKind,
            identity: &'a str,
            password: &'a str,
        }
        let fields = Fields { identity_kind: kind, identity, password };
        self.sign_in("/auth/login", &fields, device, visitor).await
    }

    /// Answers the second factor a sign-in owes with a TOTP or recovery `code`.
    ///
    /// # Errors
    ///
    /// [`PublicError::InvalidCredentials`] for a wrong code or a dead challenge.
    pub async fn second_factor(
        &self,
        challenge: &str,
        code: &str,
        device: Option<DeviceDeclaration<'_>>,
        visitor: Option<IpAddr>,
    ) -> Result<Login, PublicError> {
        let fields = serde_json::json!({ "challenge": challenge, "code": code });
        self.sign_in("/auth/mfa", &fields, device, visitor).await
    }

    /// The WebAuthn request options of a passkey sign-in: passwordless
    /// without a `challenge`, the second factor with the
    /// [`MfaRequired::challenge`] of the sign-in that owes one. Run them in
    /// the browser, then [`PublicClient::passkey`].
    ///
    /// # Errors
    ///
    /// [`PublicError::InvalidCredentials`] for a dead challenge.
    pub async fn begin_passkey(
        &self,
        challenge: Option<&str>,
        visitor: Option<IpAddr>,
    ) -> Result<PasskeyOptions, PublicError> {
        #[derive(Serialize)]
        struct Body<'a> {
            #[serde(skip_serializing_if = "Option::is_none")]
            challenge: Option<&'a str>,
        }
        let path =
            if challenge.is_some() { "/auth/mfa/passkey/begin" } else { "/auth/passkey/begin" };
        let answer =
            self.call(Method::Post, path, Some(&Body { challenge }), None, visitor).await?;
        parse(&answer.answer)
    }

    /// Signs in with the browser's passkey `assertion`: as the second factor
    /// when it carries the `challenge` given to [`PublicClient::begin_passkey`],
    /// passwordless without one.
    ///
    /// # Errors
    ///
    /// [`PublicError::InvalidCredentials`] for an assertion that does not verify.
    pub async fn passkey(
        &self,
        assertion: &PasskeyAssertion<'_>,
        device: Option<DeviceDeclaration<'_>>,
        visitor: Option<IpAddr>,
    ) -> Result<Login, PublicError> {
        let path = if assertion.challenge.is_some() {
            "/auth/mfa/passkey/finish"
        } else {
            "/auth/passkey/finish"
        };
        self.sign_in(path, assertion, device, visitor).await
    }

    /// Signs in with an ID token the application obtained, whose `nonce` it
    /// kept server-side. A member with a second factor owes it next.
    ///
    /// # Errors
    ///
    /// [`PublicError::InvalidCredentials`] for a token that does not verify
    /// or names no member.
    pub async fn federated_login(
        &self,
        assertion: &OidcAssertion<'_>,
        device: Option<DeviceDeclaration<'_>>,
        visitor: Option<IpAddr>,
    ) -> Result<Login, PublicError> {
        self.sign_in("/auth/oidc", assertion, device, visitor).await
    }

    /// Starts a sign-in with a provider Strongroom manages: redirect the
    /// browser, keep the transaction for [`PublicClient::complete_oidc_login`].
    ///
    /// # Errors
    ///
    /// [`PublicError::InvalidRequest`] for an invalid provider name.
    pub async fn begin_oidc_login(
        &self,
        provider: &str,
        visitor: Option<IpAddr>,
    ) -> Result<OidcRedirect, PublicError> {
        let path = managed_oidc(provider, "begin")?;
        let body = serde_json::json!({});
        parse(&self.call(Method::Post, &path, Some(&body), None, visitor).await?.answer)
    }

    /// Signs in with the provider's callback. A member with a second factor
    /// owes it next.
    ///
    /// # Errors
    ///
    /// [`PublicError::InvalidCredentials`] for a callback that does not
    /// verify or names no member.
    pub async fn complete_oidc_login(
        &self,
        provider: &str,
        callback: &OidcCallback<'_>,
        device: Option<DeviceDeclaration<'_>>,
        visitor: Option<IpAddr>,
    ) -> Result<Login, PublicError> {
        self.sign_in(&managed_oidc(provider, "complete")?, callback, device, visitor).await
    }

    /// Begins TOTP enrolment; [`PublicClient::confirm_totp`] activates it.
    /// Beginning again replaces a pending seed.
    ///
    /// # Errors
    ///
    /// [`PublicError::MfaEnrolled`] when TOTP is active already.
    pub async fn begin_totp(&self, token: &SessionToken) -> Result<TotpEnrollment, PublicError> {
        self.member::<(), _>("/auth/mfa/begin", None, token).await
    }

    /// Activates the pending TOTP seed with a current `code`.
    ///
    /// # Errors
    ///
    /// [`PublicError::InvalidRequest`] for a wrong code.
    pub async fn confirm_totp(
        &self,
        token: &SessionToken,
        code: &str,
    ) -> Result<RecoveryCodes, PublicError> {
        let body = serde_json::json!({ "code": code });
        self.member("/auth/mfa/confirm", Some(&body), token).await
    }

    /// Removes TOTP. Existing sessions stay.
    ///
    /// # Errors
    ///
    /// [`PublicError::InvalidCredentials`] for a proof that does not verify.
    pub async fn remove_totp(
        &self,
        token: &SessionToken,
        proof: &OidcStepUp<'_>,
    ) -> Result<(), PublicError> {
        self.change("/auth/mfa/remove", proof, token).await
    }

    /// The WebAuthn request options of a passkey step-up bound to the
    /// session: its `ceremony` and the browser's assertion are an
    /// [`OidcStepUp`] proof for one guarded change.
    ///
    /// # Errors
    ///
    /// [`PublicError::InvalidSession`] when the session is not live.
    pub async fn begin_passkey_step_up(
        &self,
        token: &SessionToken,
    ) -> Result<PasskeyOptions, PublicError> {
        let body = serde_json::json!({});
        self.member("/auth/passkey/step-up/begin", Some(&body), token).await
    }

    /// The WebAuthn creation options for a new passkey. `display_name` is the
    /// account name the authenticator shows.
    ///
    /// # Errors
    ///
    /// [`PublicError::InvalidCredentials`] for a proof that does not verify.
    pub async fn begin_passkey_registration(
        &self,
        token: &SessionToken,
        proof: &OidcStepUp<'_>,
        display_name: Option<&str>,
    ) -> Result<PasskeyOptions, PublicError> {
        self.begin_registration(token, proof, display_name, false).await
    }

    /// [`PublicClient::begin_passkey_registration`] for a hardware key used
    /// as a second factor only: it is asked for a non-resident credential
    /// where it supports one, sparing its slots, and never signs in alone.
    ///
    /// # Errors
    ///
    /// As [`PublicClient::begin_passkey_registration`].
    pub async fn begin_security_key_registration(
        &self,
        token: &SessionToken,
        proof: &OidcStepUp<'_>,
        display_name: Option<&str>,
    ) -> Result<PasskeyOptions, PublicError> {
        self.begin_registration(token, proof, display_name, true).await
    }

    async fn begin_registration(
        &self,
        token: &SessionToken,
        proof: &OidcStepUp<'_>,
        display_name: Option<&str>,
        second_factor_only: bool,
    ) -> Result<PasskeyOptions, PublicError> {
        #[derive(Serialize)]
        struct Body<'a> {
            #[serde(flatten)]
            proof: &'a OidcStepUp<'a>,
            #[serde(skip_serializing_if = "Option::is_none")]
            display_name: Option<&'a str>,
            #[serde(skip_serializing_if = "std::ops::Not::not")]
            second_factor_only: bool,
        }
        let body = Body { proof, display_name, second_factor_only };
        self.member("/auth/passkey/register/begin", Some(&body), token).await
    }

    /// Registers the passkey the browser created.
    ///
    /// # Errors
    ///
    /// [`PublicError::InvalidRequest`] for an attestation that does not verify.
    pub async fn register_passkey(
        &self,
        token: &SessionToken,
        registration: &PasskeyRegistration<'_>,
    ) -> Result<PasskeyRegistered, PublicError> {
        self.member("/auth/passkey/register/finish", Some(registration), token).await
    }

    /// Removes a passkey and ends the sessions it opened. Strongroom refuses
    /// to remove the member's last login.
    ///
    /// # Errors
    ///
    /// [`PublicError::InvalidCredentials`] for a proof that does not verify.
    pub async fn remove_passkey(
        &self,
        token: &SessionToken,
        removal: &PasskeyRemove<'_>,
    ) -> Result<(), PublicError> {
        self.change("/auth/passkey/remove", removal, token).await
    }

    /// Links a verified provider identity to the member: its `identity_id`.
    ///
    /// # Errors
    ///
    /// [`PublicError::InvalidCredentials`] for a proof or an ID token that
    /// does not verify.
    pub async fn link_oidc(
        &self,
        token: &SessionToken,
        link: &OidcLink<'_>,
    ) -> Result<Uuid, PublicError> {
        let linked: OidcLinked = self.member("/oidc/link", Some(link), token).await?;
        Ok(linked.identity_id)
    }

    /// Unlinks a provider identity and ends the sessions it authenticated.
    /// Strongroom refuses to remove the member's last login.
    ///
    /// # Errors
    ///
    /// [`PublicError::InvalidCredentials`] for a proof that does not verify.
    pub async fn unlink_oidc(
        &self,
        token: &SessionToken,
        unlink: &OidcUnlinkRequest<'_>,
    ) -> Result<(), PublicError> {
        self.change("/oidc/unlink", unlink, token).await
    }

    /// Mints a short-lived signed token for `audience` from the session.
    ///
    /// # Errors
    ///
    /// [`PublicError::InvalidRequest`] for an audience the namespace does not list.
    pub async fn audience_token(
        &self,
        token: &SessionToken,
        audience: &str,
    ) -> Result<AudienceToken, PublicError> {
        let body = serde_json::json!({ "audience": audience });
        self.member("/token", Some(&body), token).await
    }

    /// A request the session makes, answered with a body.
    async fn member<B: Serialize + Sync, D: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        body: Option<&B>,
        token: &SessionToken,
    ) -> Result<D, PublicError> {
        parse(&self.call(Method::Post, path, body, Some(token), None).await?.answer)
    }

    /// A guarded change the session makes, answered with nothing.
    async fn change<B: Serialize + Sync>(
        &self,
        path: &str,
        body: &B,
        token: &SessionToken,
    ) -> Result<(), PublicError> {
        self.call(Method::Post, path, Some(body), Some(token), None).await.map(|_| ())
    }

    /// One request that may issue a session, for `device` when given.
    async fn sign_in<F: Serialize + Sync>(
        &self,
        path: &str,
        fields: &F,
        device: Option<DeviceDeclaration<'_>>,
        visitor: Option<IpAddr>,
    ) -> Result<Login, PublicError> {
        #[derive(Serialize)]
        struct Body<'a, F> {
            #[serde(flatten)]
            fields: &'a F,
            #[serde(skip_serializing_if = "Option::is_none")]
            device: Option<DeviceDeclaration<'a>>,
        }
        let body = Body { fields, device };
        let answer = self.call(Method::Post, path, Some(&body), None, visitor).await?;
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

/// `/auth/oidc/<provider>/<step>`, for a provider name safe in a path.
fn managed_oidc(provider: &str, step: &str) -> Result<String, PublicError> {
    let named = !provider.is_empty()
        && provider.len() <= 255
        && provider.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'));
    if named {
        Ok(format!("/auth/oidc/{provider}/{step}"))
    } else {
        Err(PublicError::InvalidRequest { reason: None })
    }
}

fn rotated(answer: PublicResponse) -> Result<Rotated, PublicError> {
    let session = parse(&answer.answer)?;
    let token = answer.session.ok_or(PublicError::Malformed)?;
    Ok(Rotated { token, session })
}
