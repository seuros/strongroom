//! The typed service-API client: what an application's server calls on
//! Strongroom's service listener, with the namespace's service key.
//!
//! Requests and answers mirror the private JSON wire exactly (see the README,
//! "Service listener" and "Delegated grants"). Errors carry the documented
//! codes and never a secret: bearer secrets (codes, tokens, links, the key)
//! appear only in [`Secret`] values, whose `Debug` is redacted and which have
//! no `Display`.
//!
//! The transport is pluggable ([`Transport`]); [`HttpTransport`] speaks plain
//! HTTP/1.1 to the loopback service listener, which is where it belongs.
//! Strongroom has no TLS: a remote application reaches the listener through a
//! TLS tunnel or proxy of its own and points this client at its local end.

use std::fmt;
use std::time::Duration;

use serde::Serialize;
use serde::de::DeserializeOwned;
use uuid::Uuid;

#[cfg(test)]
pub(crate) mod fake;
mod transport;
mod types;

pub use transport::{
    BaseUrlError, HttpTransport, Method, Transport, TransportError, WireRequest, WireResponse,
};
pub use types::*;

/// The header a service request authenticates with.
pub const SERVICE_KEY_HEADER: &str = "x-strongroom-service-key";

/// A bearer secret Strongroom handed out: a code, a token, a link. `Debug`
/// shows only its kind; there is no `Display`, `Clone` or serialization.
#[derive(PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    /// The wire form, to hand to its one recipient. Never log it.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// The prefix naming its kind (`srd1_`, `srp1_`, ...), safe to log.
    #[must_use]
    pub fn prefix(&self) -> &str {
        self.0.split_once('_').map_or("", |(prefix, _)| prefix)
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Secret({}_<redacted>)", self.prefix())
    }
}

impl<'de> serde::Deserialize<'de> for Secret {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(Self)
    }
}

/// A namespace's service key (`srk1_` + 43 base64url characters). `Debug`
/// is redacted; the key is only ever written into the request header.
pub struct ServiceKey(String);

/// A string that is not a service key. It never echoes one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid service key: expected `srk1_` followed by 43 base64url characters")]
pub struct InvalidServiceKey;

impl ServiceKey {
    /// Checks the key's shape; Strongroom checks its value.
    ///
    /// # Errors
    ///
    /// [`InvalidServiceKey`] unless `key` is `srk1_` and 43 base64url characters.
    pub fn new(key: impl Into<String>) -> Result<Self, InvalidServiceKey> {
        let key = key.into();
        let body = key.strip_prefix("srk1_").ok_or(InvalidServiceKey)?;
        let shaped = body.len() == crate::secret::ENCODED_LEN
            && body.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        shaped.then_some(Self(key)).ok_or(InvalidServiceKey)
    }

    pub(crate) fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for ServiceKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ServiceKey(<redacted>)")
    }
}

/// Why a service call did not answer what was asked. Every variant names a
/// documented code; none carries a secret or the request.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ServiceError {
    /// `invalid_grant`: an unknown, used, expired, foreign or denied code or
    /// refresh token, or a failed proof.
    #[error("invalid_grant")]
    InvalidGrant,
    /// `invalid_target`: another, several, or an unlisted resource.
    #[error("invalid_target")]
    InvalidTarget { reason: Option<String> },
    /// `invalid_scope`: wider than approved.
    #[error("invalid_scope")]
    InvalidScope,
    /// `invalid_request` and the other `400` refusals of a malformed request
    /// (`invalid json`, `invalid query`, ...), with the reason when given.
    #[error("invalid_request")]
    InvalidRequest { reason: Option<String> },
    /// `invalid_client`: a malformed, unknown or retired client, or a redirect
    /// URI it did not register.
    #[error("invalid_client")]
    InvalidClient,
    /// `invalid_session`: the member's session is not live in the namespace.
    #[error("invalid_session")]
    InvalidSession,
    /// `not_found`.
    #[error("not_found")]
    NotFound,
    /// `operation_conflict`: the disconnect's operation ID names another
    /// member or client.
    #[error("operation_conflict")]
    OperationConflict,
    /// `personal_token_limit`: the member holds `max_personal_tokens` already.
    #[error("personal_token_limit")]
    PersonalTokenLimit,
    /// `registration_closed`: dynamic registration is off.
    #[error("registration_closed")]
    RegistrationClosed,
    /// Another `409` code (`identity_taken`, `already_verified`, ...).
    #[error("conflict: {0}")]
    Conflict(String),
    /// `422 invalid_password`, with the policy's reason.
    #[error("invalid_password: {reason}")]
    InvalidPassword { reason: String },
    /// The service key was refused, or the request looked like a browser's.
    #[error("unauthorized")]
    Unauthorized,
    /// `429`: a quota, the refresh interval or a rate limit; retry after.
    #[error("retry later: {code}")]
    RetryLater { code: String, retry_after: Duration },
    /// `503`: busy or the database unavailable; retry after.
    #[error("busy")]
    Busy { retry_after: Duration },
    /// Anything the wire does not document.
    #[error("unexpected answer {status}")]
    Unexpected { status: u16, code: Option<String> },
    /// The request never got an answer.
    #[error(transparent)]
    Transport(#[from] TransportError),
}

impl ServiceError {
    /// Whether a retry may succeed (`429`, `503`, a transport failure).
    #[must_use]
    pub const fn is_retryable(&self) -> bool {
        matches!(self, Self::RetryLater { .. } | Self::Busy { .. } | Self::Transport(_))
    }

    /// Maps a non-success answer to its documented code.
    #[must_use]
    pub fn from_answer(status: u16, body: &[u8], retry_after: Option<Duration>) -> Self {
        let ErrorBody { error, reason } = ErrorBody::parse(body);
        let wait = retry_after.unwrap_or(Duration::from_secs(1));
        match (status, error.as_deref()) {
            (400, Some("invalid_grant")) => Self::InvalidGrant,
            (400, Some("invalid_target")) => Self::InvalidTarget { reason },
            (400, Some("invalid_scope")) => Self::InvalidScope,
            (400, Some("invalid_request")) => Self::InvalidRequest { reason },
            (400, other) => Self::InvalidRequest { reason: other.map(str::to_owned) },
            (401, Some("invalid_client")) => Self::InvalidClient,
            (401, Some("invalid_session")) => Self::InvalidSession,
            (401 | 403, Some("registration_closed")) => Self::RegistrationClosed,
            (401 | 403, _) => Self::Unauthorized,
            (404, _) => Self::NotFound,
            (409, Some("operation_conflict")) => Self::OperationConflict,
            (409, Some("personal_token_limit")) => Self::PersonalTokenLimit,
            (409, Some(code)) => Self::Conflict(code.to_owned()),
            (422, _) => Self::InvalidPassword { reason: reason.unwrap_or_default() },
            (429, code) => Self::RetryLater {
                code: code.unwrap_or("rate_limited").to_owned(),
                retry_after: wait,
            },
            (503, _) => Self::Busy { retry_after: wait },
            (status, code) => Self::Unexpected { status, code: code.map(str::to_owned) },
        }
    }
}

/// A refusal's `error` code and `reason`, on both listeners; neither when the
/// body is not the documented JSON.
#[derive(Default, serde::Deserialize)]
pub(crate) struct ErrorBody {
    pub error: Option<String>,
    pub reason: Option<String>,
}

impl ErrorBody {
    pub(crate) fn parse(body: &[u8]) -> Self {
        serde_json::from_slice(body).unwrap_or_default()
    }
}

/// A namespace name as Strongroom accepts it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid namespace: expected [a-z][a-z0-9_]*, at most 32 bytes")]
pub struct InvalidNamespace;

/// One namespace's service API.
#[derive(Debug)]
pub struct ServiceClient<T = HttpTransport> {
    transport: T,
    /// `/accounts/{name}/service`.
    prefix: String,
    key: ServiceKey,
}

impl ServiceClient<HttpTransport> {
    /// A client for `namespace` at `base_url` (`http://127.0.0.1:8082`).
    ///
    /// # Errors
    ///
    /// [`ClientConfigError`] for a base URL that is not plain `http` with a
    /// host, or an invalid namespace.
    pub fn new(
        base_url: &str,
        namespace: &str,
        key: ServiceKey,
    ) -> Result<Self, ClientConfigError> {
        let transport = HttpTransport::new(base_url).map_err(ClientConfigError::BaseUrl)?;
        Self::with_transport(transport, namespace, key).map_err(ClientConfigError::Namespace)
    }
}

/// Why a client could not be built.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ClientConfigError {
    #[error(transparent)]
    BaseUrl(BaseUrlError),
    #[error(transparent)]
    Namespace(InvalidNamespace),
}

/// Fails closed: a malformed answer to a success status is unexpected.
fn decode<R: DeserializeOwned>(answer: &WireResponse) -> Result<R, ServiceError> {
    serde_json::from_slice(&answer.body)
        .map_err(|_| ServiceError::Unexpected { status: answer.status, code: None })
}

impl<T: Transport> ServiceClient<T> {
    /// A client over any transport (an embedder's own HTTP stack).
    ///
    /// # Errors
    ///
    /// [`InvalidNamespace`] unless `namespace` matches `[a-z][a-z0-9_]*`
    /// (at most 32 bytes).
    pub fn with_transport(
        transport: T,
        namespace: &str,
        key: ServiceKey,
    ) -> Result<Self, InvalidNamespace> {
        let valid = !namespace.is_empty()
            && namespace.len() <= 32
            && namespace.as_bytes()[0].is_ascii_lowercase()
            && namespace.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
        valid.then_some(()).ok_or(InvalidNamespace)?;
        Ok(Self { transport, prefix: format!("/accounts/{namespace}/service"), key })
    }

    /// The transport, for tests that inspect what was sent.
    #[cfg(test)]
    pub(crate) const fn transport(&self) -> &T {
        &self.transport
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<WireResponse, ServiceError> {
        let request = WireRequest { method, path: format!("{}{path}", self.prefix), body };
        let answer = self.transport.send(request, self.key.expose()).await?;
        if (200..300).contains(&answer.status) {
            Ok(answer)
        } else {
            Err(ServiceError::from_answer(answer.status, &answer.body, answer.retry_after))
        }
    }

    async fn post<B: Serialize + Sync + ?Sized, R: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<R, ServiceError> {
        let body = serde_json::to_vec(body)
            .map_err(|_| ServiceError::InvalidRequest { reason: Some("unserializable".into()) })?;
        decode(&self.call(Method::Post, path, Some(body)).await?)
    }

    async fn get<R: DeserializeOwned>(&self, path: &str) -> Result<R, ServiceError> {
        decode(&self.call(Method::Get, path, None).await?)
    }

    /// `GET /<name>?user_id=`: the member's list, under the key `name`.
    async fn listed<R: DeserializeOwned>(
        &self,
        name: &str,
        user_id: Uuid,
    ) -> Result<Vec<R>, ServiceError> {
        let answer = self.call(Method::Get, &format!("/{name}?user_id={user_id}"), None).await?;
        let mut listed: std::collections::HashMap<String, Vec<R>> = decode(&answer)?;
        listed.remove(name).ok_or(ServiceError::Unexpected { status: answer.status, code: None })
    }

    /// A revocation's answer: whether anything live ended.
    async fn revoked(&self, path: &str, body: &serde_json::Value) -> Result<bool, ServiceError> {
        #[derive(serde::Deserialize)]
        struct Revoked {
            revoked: bool,
        }
        let answer: Revoked = self.post(path, body).await?;
        Ok(answer.revoked)
    }

    // Accounts.

    /// `POST /registrations`: `created` tells a new account from a replay.
    /// Email registrations may omit the password; usernames require one.
    ///
    /// # Errors
    ///
    /// The documented refusals: `identity_taken`, `binding_conflict`,
    /// `invalid_password` (only when a password is given), a malformed
    /// request, `429`, `503`.
    pub async fn register(&self, request: &Registration<'_>) -> Result<Registered, ServiceError> {
        let body = serde_json::to_vec(request)
            .map_err(|_| ServiceError::InvalidRequest { reason: None })?;
        let answer = self.call(Method::Post, "/registrations", Some(body)).await?;
        let mut registered: Registered = decode(&answer)?;
        registered.created = answer.status == 201;
        Ok(registered)
    }

    /// `POST /registrations/cancel`.
    ///
    /// # Errors
    ///
    /// `not_found`, `already_verified`, `identity_disabled`, `503`.
    pub async fn cancel_registration(&self, external_id: &str) -> Result<(), ServiceError> {
        let _: serde_json::Value = self
            .post("/registrations/cancel", &serde_json::json!({ "external_id": external_id }))
            .await?;
        Ok(())
    }

    /// `POST /verifications`: a verification link's secret to mail.
    ///
    /// # Errors
    ///
    /// `not_found`, `already_verified`, `429`, `503`.
    pub async fn issue_verification(&self, user_id: Uuid) -> Result<IssuedLink, ServiceError> {
        self.post("/verifications", &UserBody { user_id }).await
    }

    /// `POST /recoveries`: a recovery link's secret to mail.
    ///
    /// # Errors
    ///
    /// `not_found` (answer your users the same either way),
    /// `identity_unverified`, `429`, `503`.
    pub async fn issue_recovery(
        &self,
        identity_kind: &str,
        identity: &str,
    ) -> Result<IssuedRecovery, ServiceError> {
        let body = serde_json::json!({ "identity_kind": identity_kind, "identity": identity });
        self.post("/recoveries", &body).await
    }

    /// `POST /suspensions`.
    ///
    /// # Errors
    ///
    /// `not_found`, `account_disabled`, `503` (a session mid-rotation: retry).
    pub async fn suspend(&self, user_id: Uuid) -> Result<Suspension, ServiceError> {
        self.post("/suspensions", &UserBody { user_id }).await
    }

    /// `POST /reinstatements`.
    ///
    /// # Errors
    ///
    /// `not_found`, `account_disabled`, `503`.
    pub async fn reinstate(&self, user_id: Uuid) -> Result<Reinstatement, ServiceError> {
        self.post("/reinstatements", &UserBody { user_id }).await
    }

    /// `POST /usernames`: give the member another username. Their sessions,
    /// grants and tokens go on working; the name left behind stays reserved
    /// for them and is refused to everyone else. `changed` is `false` when
    /// it was their name already.
    ///
    /// # Errors
    ///
    /// `invalid_request` (`invalid_username`), `not_found`,
    /// `Conflict("identity_taken")`, `Conflict("no_username")` (an email-only
    /// member), `Conflict("account_inactive")`, `429`, `503`.
    pub async fn change_username(
        &self,
        user_id: Uuid,
        username: &str,
    ) -> Result<UsernameChange, ServiceError> {
        let body = serde_json::json!({ "user_id": user_id, "username": username });
        self.post("/usernames", &body).await
    }

    /// `POST /closures`: close the member's account, for good. Their
    /// identities are disabled and stay reserved, their credentials revoked,
    /// and every session, link, delegated grant and personal token ends.
    /// Nothing reinstates a closed account.
    ///
    /// # Errors
    ///
    /// `not_found`, `429`, `503` (a session of theirs was being rotated or
    /// logged out at that moment: retry).
    pub async fn close_account(&self, user_id: Uuid) -> Result<Closure, ServiceError> {
        self.post("/closures", &UserBody { user_id }).await
    }

    /// `GET /sessions`: the member's live sessions in the namespace, newest
    /// sign-in first, at most 100. Mark the member's own by its
    /// `session_id`, which `/me` gives.
    ///
    /// # Errors
    ///
    /// `not_found`, `429`, `503`.
    pub async fn sessions(&self, user_id: Uuid) -> Result<Vec<LiveSession>, ServiceError> {
        self.listed("sessions", user_id).await
    }

    /// `POST /sessions/revocations`: end one sign-in of the member, by the
    /// `family_id` [`ServiceClient::sessions`] listed. Delegated grants and
    /// personal tokens are left alone, as a logout leaves them. Whether
    /// anything ended.
    ///
    /// # Errors
    ///
    /// `not_found` (no such member), `429`, `503` (the session was being
    /// rotated or logged out at that moment: retry).
    pub async fn revoke_session(
        &self,
        user_id: Uuid,
        family_id: Uuid,
    ) -> Result<bool, ServiceError> {
        let body = serde_json::json!({ "user_id": user_id, "family_id": family_id });
        self.revoked("/sessions/revocations", &body).await
    }

    /// `GET /devices`: the member's active devices in the namespace, most
    /// recently seen first, at most 100. A device exists once a login
    /// declared it (`"device": {"id", "label", "kind"}` on the public API).
    ///
    /// # Errors
    ///
    /// `not_found`, `429`, `503`.
    pub async fn devices(&self, user_id: Uuid) -> Result<Vec<Device>, ServiceError> {
        self.listed("devices", user_id).await
    }

    /// `GET /passkeys`: the member's active passkeys and security keys,
    /// oldest first, at most 64.
    ///
    /// # Errors
    ///
    /// `not_found`, `429`, `503`.
    pub async fn passkeys(&self, user_id: Uuid) -> Result<Vec<Passkey>, ServiceError> {
        self.listed("passkeys", user_id).await
    }

    /// `POST /devices/labels`: give a device another label. Whether it changed.
    ///
    /// # Errors
    ///
    /// `invalid_label`, `not_found` (no such member), `429`, `503`.
    pub async fn rename_device(
        &self,
        user_id: Uuid,
        device_id: Uuid,
        label: &str,
    ) -> Result<bool, ServiceError> {
        #[derive(serde::Deserialize)]
        struct Labelled {
            changed: bool,
        }
        let body =
            serde_json::json!({ "user_id": user_id, "device_id": device_id, "label": label });
        let answer: Labelled = self.post("/devices/labels", &body).await?;
        Ok(answer.changed)
    }

    /// `POST /devices/revocations`: end a device for good, with its sessions,
    /// the delegated grants issued to it and its pending codes. The same
    /// identifier is never linked again.
    ///
    /// # Errors
    ///
    /// `not_found` (no such member), `429`, `503` (one of its sessions was
    /// being rotated or logged out at that moment: retry).
    pub async fn revoke_device(
        &self,
        user_id: Uuid,
        device_id: Uuid,
    ) -> Result<DeviceRevocation, ServiceError> {
        let body = serde_json::json!({ "user_id": user_id, "device_id": device_id });
        self.post("/devices/revocations", &body).await
    }

    /// `POST /revocations`: sign the member out everywhere (which also ends
    /// their delegated grants and personal tokens). How many sessions ended.
    ///
    /// # Errors
    ///
    /// `not_found`, `503`.
    pub async fn revoke_sessions(&self, user_id: Uuid) -> Result<u64, ServiceError> {
        #[derive(serde::Deserialize)]
        struct Revoked {
            revoked_sessions: u64,
        }
        let revoked: Revoked = self.post("/revocations", &UserBody { user_id }).await?;
        Ok(revoked.revoked_sessions)
    }

    /// `GET /events`: one page of the namespace's event feed.
    ///
    /// # Errors
    ///
    /// A malformed cursor or limit, `cursor_ahead` (start over), `429`, `503`.
    pub async fn events(
        &self,
        after: Option<&str>,
        limit: Option<u16>,
    ) -> Result<EventPage, ServiceError> {
        let mut query = Vec::new();
        if let Some(after) = after {
            query.push(format!("after={after}"));
        }
        if let Some(limit) = limit {
            query.push(format!("limit={limit}"));
        }
        let path = if query.is_empty() {
            "/events".to_owned()
        } else {
            format!("/events?{}", query.join("&"))
        };
        self.get(&path).await
    }

    // Delegated grants.

    /// `POST /delegation/clients`: always a dynamic client.
    ///
    /// # Errors
    ///
    /// `invalid_request`, `registration_closed`, `429` (`client_quota_exceeded`
    /// or a rate limit), `503`.
    pub async fn register_client(
        &self,
        name: &str,
        redirect_uris: &[String],
    ) -> Result<RegisteredClient, ServiceError> {
        let body = serde_json::json!({ "name": name, "redirect_uris": redirect_uris });
        self.post("/delegation/clients", &body).await
    }

    /// `GET /delegation/clients/{client_id}`: `None` when unknown or retired.
    ///
    /// # Errors
    ///
    /// `429`, `503`.
    pub async fn client(&self, client_id: &str) -> Result<Option<ClientInfo>, ServiceError> {
        let Ok(client_id) = Uuid::try_parse(client_id) else {
            return Ok(None);
        };
        match self.get(&format!("/delegation/clients/{client_id}")).await {
            Ok(client) => Ok(Some(client)),
            Err(ServiceError::NotFound) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// `POST /delegation/authorizations/check`: an approval, or a refusal that
    /// carries the validated redirect URI only when it may be sent back there.
    ///
    /// # Errors
    ///
    /// `429`, `503` and anything undocumented.
    pub async fn check_authorization(
        &self,
        check: &AuthorizationCheck<'_>,
    ) -> Result<Result<Approval, CheckRefusal>, ServiceError> {
        let body =
            serde_json::to_vec(check).map_err(|_| ServiceError::InvalidRequest { reason: None })?;
        let request = WireRequest {
            method: Method::Post,
            path: format!("{}/delegation/authorizations/check", self.prefix),
            body: Some(body),
        };
        let answer = self.transport.send(request, self.key.expose()).await?;
        match answer.status {
            200 => decode(&answer).map(Ok),
            400 => serde_json::from_slice::<CheckRefusal>(&answer.body)
                .map_or(Err(ServiceError::Unexpected { status: 400, code: None }), |refusal| {
                    Ok(Err(refusal))
                }),
            status => Err(ServiceError::from_answer(status, &answer.body, answer.retry_after)),
        }
    }

    /// `POST /delegation/codes`: a code for the member's consent.
    ///
    /// # Errors
    ///
    /// `invalid_session`, `invalid_client`, `invalid_target`, `invalid_device`,
    /// `invalid_request`, `429`, `503`.
    pub async fn issue_code(&self, request: &CodeRequest<'_>) -> Result<IssuedCode, ServiceError> {
        self.post("/delegation/codes", request).await
    }

    /// `POST /delegation/exchanges`: redeem a code.
    ///
    /// # Errors
    ///
    /// `invalid_grant`, `invalid_target`, `invalid_client`, `503`. Never retry
    /// an exchange whose answer was lost: a second one is a replay.
    pub async fn exchange(
        &self,
        request: &ExchangeRequest<'_>,
    ) -> Result<GrantTokens, ServiceError> {
        self.post("/delegation/exchanges", request).await
    }

    /// `POST /delegation/refreshes`.
    ///
    /// # Errors
    ///
    /// `invalid_grant`, `invalid_target`, `invalid_scope`, `invalid_client`,
    /// `429 refresh_too_soon`, `503`. Never retry a refresh whose answer was
    /// lost: a spent token ends the grant.
    pub async fn refresh(&self, request: &RefreshRequest<'_>) -> Result<GrantTokens, ServiceError> {
        self.post("/delegation/refreshes", request).await
    }

    /// `POST /delegation/introspections`: is `token` live, for
    /// `expected_resource` (from the application's own configuration, never
    /// the request), and for whom?
    ///
    /// # Errors
    ///
    /// `invalid_request`, `429`, `503`. Fail closed on any error.
    pub async fn introspect(
        &self,
        token: &str,
        expected_resource: &str,
    ) -> Result<Introspection, ServiceError> {
        let body = serde_json::json!({ "access_token": token, "resource": expected_resource });
        self.post("/delegation/introspections", &body).await
    }

    /// `GET /delegation/grants`: one page of the member's live grants.
    ///
    /// # Errors
    ///
    /// `invalid query` (a tampered cursor), `429`, `503`.
    pub async fn grants(
        &self,
        user_id: Uuid,
        page: PageRequest<'_>,
    ) -> Result<GrantPage, ServiceError> {
        self.get(&format!("/delegation/grants?{}", page.query(user_id))).await
    }

    /// `POST /delegation/token-revocations`: a client ends its own grant by
    /// presenting one of the grant's tokens, access or refresh (RFC 7009).
    /// Whether a live grant ended; `false` for an unknown token, another
    /// client's, or a grant already over. Answer the client alike either way.
    ///
    /// # Errors
    ///
    /// `invalid_request`, `429`, `503`.
    pub async fn revoke_token(&self, client_id: &str, token: &str) -> Result<bool, ServiceError> {
        let body = serde_json::json!({ "client_id": client_id, "token": token });
        self.revoked("/delegation/token-revocations", &body).await
    }

    /// `POST /delegation/grants/revocations`: the member ends one grant of
    /// theirs ("sign out this device"), leaving the client's other grants.
    /// Whether a live grant ended; `false` for an unknown grant, another
    /// member's, or one already over, so a retry is harmless.
    ///
    /// # Errors
    ///
    /// `invalid_request`, `429`, `503`.
    pub async fn revoke_grant(&self, user_id: Uuid, grant_id: Uuid) -> Result<bool, ServiceError> {
        let body = serde_json::json!({ "user_id": user_id, "grant_id": grant_id });
        self.revoked("/delegation/grants/revocations", &body).await
    }

    /// `POST /delegation/revocations`: disconnect a client for a member. Mint
    /// `operation_id` with [`operation_id`] once per member click and reuse it
    /// only to retry that click. How many grants ended.
    ///
    /// # Errors
    ///
    /// `invalid_request` (a stale or non-v7 operation ID), `operation_conflict`,
    /// `503`.
    pub async fn disconnect(&self, request: &Disconnect) -> Result<u32, ServiceError> {
        #[derive(serde::Deserialize)]
        struct Revoked {
            revoked_grants: u32,
        }
        let revoked: Revoked = self.post("/delegation/revocations", request).await?;
        Ok(revoked.revoked_grants)
    }

    // Personal access tokens.

    /// `POST /delegation/personal-tokens`: the secret is shown once.
    ///
    /// # Errors
    ///
    /// `invalid_session`, `invalid_target`, `invalid_request`,
    /// `personal_token_limit`, `503`.
    pub async fn create_personal_token(
        &self,
        request: &PersonalTokenRequest<'_>,
    ) -> Result<IssuedPersonalToken, ServiceError> {
        self.post("/delegation/personal-tokens", request).await
    }

    /// `GET /delegation/personal-tokens`: one page of the member's tokens.
    ///
    /// # Errors
    ///
    /// `invalid query`, `429`, `503`.
    pub async fn personal_tokens(
        &self,
        user_id: Uuid,
        page: PageRequest<'_>,
    ) -> Result<PersonalTokenPage, ServiceError> {
        self.get(&format!("/delegation/personal-tokens?{}", page.query(user_id))).await
    }

    /// `POST /delegation/personal-tokens/renewals`: the new expiry.
    ///
    /// # Errors
    ///
    /// `invalid_session`, `not_found` (not the member's active token), `503`.
    pub async fn renew_personal_token(
        &self,
        session_token: &str,
        token_id: Uuid,
    ) -> Result<jiff::Timestamp, ServiceError> {
        #[derive(serde::Deserialize)]
        struct Renewed {
            expires_at: jiff::Timestamp,
        }
        let renewed: Renewed = self
            .post("/delegation/personal-tokens/renewals", &TokenAction { session_token, token_id })
            .await?;
        Ok(renewed.expires_at)
    }

    /// `POST /delegation/personal-tokens/rotations`: the replacement's new ID
    /// and secret; the old one stops at once.
    ///
    /// # Errors
    ///
    /// `invalid_session`, `not_found`, `503`.
    pub async fn rotate_personal_token(
        &self,
        session_token: &str,
        token_id: Uuid,
    ) -> Result<IssuedPersonalToken, ServiceError> {
        self.post("/delegation/personal-tokens/rotations", &TokenAction { session_token, token_id })
            .await
    }

    /// `POST /delegation/personal-tokens/revocations`: idempotent.
    ///
    /// # Errors
    ///
    /// `invalid_session`, `503`.
    pub async fn revoke_personal_token(
        &self,
        session_token: &str,
        token_id: Uuid,
    ) -> Result<(), ServiceError> {
        let body = serde_json::to_vec(&TokenAction { session_token, token_id })
            .map_err(|_| ServiceError::InvalidRequest { reason: None })?;
        self.call(Method::Post, "/delegation/personal-tokens/revocations", Some(body)).await?;
        Ok(())
    }
}

/// A fresh `UUIDv7` for a disconnect: mint one per member click, reuse it only
/// to retry that click. Strongroom accepts it for 60 minutes.
///
/// # Errors
///
/// The OS random source failed.
pub fn operation_id() -> Result<Uuid, getrandom::Error> {
    let millis = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_millis());
    let mut random = [0_u8; 10];
    getrandom::fill(&mut random)?;
    let mut bytes = [0_u8; 16];
    let millis = u64::try_from(millis).unwrap_or(u64::MAX) & 0xFFFF_FFFF_FFFF;
    bytes[..6].copy_from_slice(&millis.to_be_bytes()[2..]);
    bytes[6..].copy_from_slice(&random);
    bytes[6] = 0x70 | (bytes[6] & 0x0F);
    bytes[8] = 0x80 | (bytes[8] & 0x3F);
    Ok(Uuid::from_bytes(bytes))
}

#[cfg(test)]
mod tests;
