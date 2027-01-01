//! The public API: password login and the session endpoints.
//!
//! Login, explicit rotation and logout, read-only `/me`, self-service password
//! change, confirmation of the links the service API issues, and audience
//! tokens with the key set that verifies them.

use std::borrow::Cow;
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use crate::Db;
use jiff::Timestamp;
use rama::Service;
use rama::bytes::Bytes;
use rama::http::body::CollectOptions;
use rama::http::body::util::BodyExt;
use rama::http::header::{self, InvalidHeaderValue};
use rama::http::service::web::Router;
use rama::http::service::web::response::IntoResponse;
use rama::http::{HeaderValue, Method, Request, Response, StatusCode};
use serde::{Deserialize, Serialize};
use strongroom_core::auth::audience_token::TokenKeys;
use strongroom_core::auth::login::{
    LoginPolicy, LoginRequest, LoginResult, PasswordLogin, start_login,
};
use strongroom_core::auth::session::{
    Rotation, SessionInfo, load_session, revoke_session, rotate_session,
};
use strongroom_core::auth::session::{
    load_session_in_scope, revoke_session_in_scope, rotate_session_in_scope,
};
use strongroom_core::config::{Config, PasswordPolicy, SessionConfig};
use strongroom_core::domain::device::DeviceDeclaration;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use uuid::Uuid;

use crate::{Limits, ServeError, WeakScope};

mod accounts;
pub(crate) mod admission;
mod audit;
mod browser;
mod client;
mod cookie;
mod password;
mod recovery;
pub(crate) mod response;
mod token;
mod verify;

use crate::metrics::Metrics;
use accounts::Account;
use admission::{
    LoginAdmission, PasswordChangeAdmission, RecoveryAdmission, RotationAdmission, VerifyAdmission,
};
use audit::{IdentityTags, LoginAudit};
use browser::{BrowserPolicy, OriginPermit};
use client::ClientResolver;
use cookie::SessionCookie;
use response::{ApiError, json};
use token::{KeySet, Tokens};

/// Largest accepted request body; a login payload is a few hundred bytes.
pub(crate) const MAX_BODY_BYTES: usize = 16 * 1024;
/// Time a client gets to finish sending its body: 16 KiB needs no more.
const BODY_TIMEOUT: Duration = Duration::from_secs(2);

/// Immutable state shared (behind one `Arc`) by every public handler.
#[derive(Debug)]
pub struct PublicState {
    db: Db,
    sessions: SessionConfig,
    login: LoginAdmission,
    /// Explicit rotations, per client, router-wide and per presented token.
    rotation: RotationAdmission,
    /// Followed verification links, per client and router-wide.
    verify: VerifyAdmission,
    /// Followed recovery links, per client and router-wide, then a work slot.
    recovery: RecoveryAdmission,
    /// Password changes, router-wide and per user, then a work slot.
    password_change: PasswordChangeAdmission,
    /// What a new password must satisfy, at recovery and change alike.
    passwords: PasswordPolicy,
    /// `/me`, rotation and logout share this bound; they never queue.
    session_slots: Semaphore,
    clients: ClientResolver,
    browser: BrowserPolicy,
    /// Route sets: the unscoped compatibility routes, or one per named account.
    accounts: Box<[Account]>,
    identity_tags: IdentityTags,
    metrics: Arc<Metrics>,
    /// Audience tokens and their key set; `None` serves neither route.
    tokens: Option<Tokens>,
    mfa_key: Option<strongroom_core::auth::totp::TotpKey>,
    oidc_providers: Vec<oidc::Provider>,
    oidc_admission: LoginAdmission,
    mfa_admission: LoginAdmission,
}

impl PublicState {
    /// Builds handler state from a connected pool and a validated config.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidHeaderValue`] if the cookie settings cannot form a
    /// `Set-Cookie` header, which [`Config::validate`] rules out.
    pub fn new(db: impl Into<Db>, config: &Config) -> Result<Self, InvalidHeaderValue> {
        let db = db.into();
        Ok(Self {
            metrics: db.metrics(),
            db,
            sessions: config.sessions,
            login: LoginAdmission::new(config.login_limits),
            rotation: RotationAdmission::new(config.rotation_limits),
            verify: VerifyAdmission::new(config.verify_limits),
            recovery: RecoveryAdmission::new(config.recovery_limits),
            password_change: PasswordChangeAdmission::new(config.password_change_limits),
            passwords: config.passwords,
            session_slots: Semaphore::new(usize::from(config.server.max_session_requests.get())),
            clients: ClientResolver::new(&config.server.trusted_proxies),
            browser: BrowserPolicy::new(&config.browser),
            accounts: accounts::configure(config)?,
            identity_tags: IdentityTags::default(),
            tokens: None,
            mfa_key: config.mfa_key().cloned(),
            oidc_providers: config
                .oidc
                .providers
                .iter()
                .cloned()
                .map(oidc::Provider::new)
                .collect(),
            oidc_admission: LoginAdmission::new(config.login_limits),
            mfa_admission: LoginAdmission::new(config.login_limits),
        })
    }

    /// Mints audience tokens with `keys`, as `config.tokens` describes, and
    /// publishes the key set. Without `[tokens]` this changes nothing.
    #[must_use]
    pub fn with_token_keys(mut self, config: &Config, keys: TokenKeys) -> Self {
        self.tokens = config.tokens.as_ref().map(|tokens| Tokens::new(tokens, keys));
        self
    }

    #[must_use]
    pub fn db(&self) -> Db {
        self.db.clone()
    }

    /// Counters shared with the admin listener's `/admin/metrics`.
    #[must_use]
    pub fn metrics(&self) -> Arc<Metrics> {
        Arc::clone(&self.metrics)
    }
}

/// Public routes over `state`.
#[must_use]
pub fn router(state: PublicState) -> Router {
    shared_router(&Arc::new(state))
}

/// Registers every (account, action) route with its binding fixed up front, so the
/// router's path matching is the only path interpretation.
fn shared_router(state: &Arc<PublicState>) -> Router {
    let mut router = Router::new();
    for (account, routes) in state.accounts.iter().enumerate() {
        // Link confirmation exists only where registration does, recovery
        // where links can be issued, and password change in named namespaces.
        let actions = Action::ALL.into_iter().filter(|action| match action {
            Action::Verify => routes.registers,
            Action::Recover => routes.recovers,
            Action::ChangePassword => routes.scope.is_some(),
            Action::OidcBegin(_) | Action::OidcComplete(_) => false,
            Action::Oidc | Action::OidcLink | Action::OidcUnlink => {
                !routes.oidc_providers.is_empty()
            }
            Action::Mfa => state.mfa_key.is_some() || routes.webauthn.is_some(),
            Action::MfaBegin | Action::MfaConfirm | Action::MfaRemove => {
                state.mfa_key.is_some() && routes.scope.is_some()
            }
            Action::Passkey(_) => routes.webauthn.is_some(),
            Action::Token => {
                routes.scope.is_some()
                    && state.tokens.as_ref().is_some_and(|tokens| tokens.mints_for(routes.name()))
            }
            Action::Login | Action::Rotate | Action::Logout | Action::Me => true,
        });
        let managed = state
            .oidc_providers
            .iter()
            .enumerate()
            .filter(|(_, p)| {
                p.policy.authorization_code.is_some()
                    && routes.oidc_providers.contains(&p.policy.name)
            })
            .flat_map(|(index, _)| [Action::OidcBegin(index), Action::OidcComplete(index)]);
        for action in actions.chain(managed) {
            let path = match action {
                Action::OidcBegin(i) | Action::OidcComplete(i) => format!(
                    "{}/auth/oidc/{}{}",
                    routes.prefix(),
                    state.oidc_providers[i].policy.name,
                    action.path()
                ),
                _ => format!("{}{}", routes.prefix(), action.path()),
            };
            let endpoint = Endpoint { state: Arc::clone(state), account, action };
            router = match action {
                Action::Login
                | Action::Rotate
                | Action::Verify
                | Action::Recover
                | Action::ChangePassword
                | Action::Mfa
                | Action::MfaBegin
                | Action::MfaConfirm
                | Action::MfaRemove
                | Action::Oidc
                | Action::OidcBegin(_)
                | Action::OidcComplete(_)
                | Action::OidcLink
                | Action::OidcUnlink
                | Action::Passkey(_)
                | Action::Token => router.with_post(&path, endpoint.clone()),
                Action::Logout => router.with_delete(&path, endpoint.clone()),
                Action::Me => router.with_get(&path, endpoint.clone()),
            }
            .with_options(path, endpoint);
        }
    }
    match &state.tokens {
        Some(tokens) => router.with_get(token::JWKS_PATH, KeySet::new(tokens)),
        None => router,
    }
}

#[derive(Clone, Copy, Debug)]
enum Action {
    Login,
    Rotate,
    Logout,
    Me,
    /// Only on namespaces that register.
    Verify,
    /// Only on namespaces with a service key.
    Recover,
    /// Only on named namespaces.
    ChangePassword,
    /// Only on named namespaces an audience accepts.
    Token,
    Mfa,
    MfaBegin,
    MfaConfirm,
    MfaRemove,
    Oidc,
    OidcBegin(usize),
    OidcComplete(usize),
    OidcLink,
    OidcUnlink,
    Passkey(passkey::CeremonyAction),
}

impl Action {
    const ALL: [Self; 23] = [
        Self::Login,
        Self::Logout,
        Self::Rotate,
        Self::Me,
        Self::Verify,
        Self::Recover,
        Self::ChangePassword,
        Self::Token,
        Self::Mfa,
        Self::MfaBegin,
        Self::MfaConfirm,
        Self::MfaRemove,
        Self::Oidc,
        Self::OidcLink,
        Self::OidcUnlink,
        Self::Passkey(passkey::CeremonyAction::LoginBegin),
        Self::Passkey(passkey::CeremonyAction::LoginFinish),
        Self::Passkey(passkey::CeremonyAction::FactorBegin),
        Self::Passkey(passkey::CeremonyAction::FactorFinish),
        Self::Passkey(passkey::CeremonyAction::RegisterBegin),
        Self::Passkey(passkey::CeremonyAction::RegisterFinish),
        Self::Passkey(passkey::CeremonyAction::Remove),
        Self::Passkey(passkey::CeremonyAction::StepUpBegin),
    ];

    const fn path(self) -> &'static str {
        match self {
            Self::Login => "/auth/login",
            Self::Logout => "/auth/logout",
            Self::Rotate => "/auth/rotate",
            Self::Me => "/me",
            // Exactly these paths: proxies route them by exact match.
            Self::Verify => "/verify",
            Self::Recover => "/recovery",
            Self::ChangePassword => "/auth/password",
            Self::Token => "/token",
            Self::Mfa => "/auth/mfa",
            Self::MfaBegin => "/auth/mfa/begin",
            Self::MfaConfirm => "/auth/mfa/confirm",
            Self::MfaRemove => "/auth/mfa/remove",
            Self::Oidc => "/auth/oidc",
            Self::OidcBegin(_) => "/begin",
            Self::OidcComplete(_) => "/complete",
            Self::OidcLink => "/oidc/link",
            Self::OidcUnlink => "/oidc/unlink",
            Self::Passkey(action) => action.path(),
        }
    }

    const fn method(self) -> &'static str {
        match self {
            Self::Login
            | Self::Rotate
            | Self::Verify
            | Self::Recover
            | Self::ChangePassword
            | Self::Mfa
            | Self::MfaBegin
            | Self::MfaConfirm
            | Self::MfaRemove
            | Self::Oidc
            | Self::OidcBegin(_)
            | Self::OidcComplete(_)
            | Self::OidcLink
            | Self::OidcUnlink
            | Self::Passkey(_)
            | Self::Token => "POST",
            Self::Logout => "DELETE",
            Self::Me => "GET",
        }
    }

    const fn mutation(self) -> bool {
        !matches!(self, Self::Me)
    }
}

/// One routed endpoint. Its account and action never come from the request path.
#[derive(Clone)]
struct Endpoint {
    state: Arc<PublicState>,
    account: usize,
    action: Action,
}

impl Service<Request> for Endpoint {
    type Output = Response;
    type Error = Infallible;

    async fn serve(&self, req: Request) -> Result<Response, Infallible> {
        Ok(self.handle(req).await)
    }
}

impl Endpoint {
    async fn handle(&self, req: Request) -> Response {
        let state = &*self.state;
        let account = &state.accounts[self.account];
        if req.method() == Method::OPTIONS {
            return state
                .browser
                .preflight(&req, self.action.method())
                .unwrap_or_else(IntoResponse::into_response);
        }
        let mut audit = LoginAudit::new(account.name(), state.clients.resolve(&req));
        let (permit, result) = self.dispatch(state, account, req, &mut audit).await;
        // Link confirmation, recovery and password change record what they
        // decide; none answers 403 itself, so a 403 is the browser policy's,
        // made before the handler ran.
        let forbidden = matches!(result, Err(ApiError::Rejected(StatusCode::FORBIDDEN, _)));
        match self.action {
            Action::Login => audit.finish(&result, &state.metrics),
            Action::Verify if forbidden => verify::refused(state, account, audit.client()),
            Action::Recover if forbidden => recovery::refused(state, account, audit.client()),
            Action::ChangePassword if forbidden => {
                password::refused(state, account, audit.client());
            }
            _ => {}
        }
        let response = result.unwrap_or_else(IntoResponse::into_response);
        match permit {
            Some(permit) => permit.decorate(response),
            None => response,
        }
    }

    /// Browser policy, then the action. A refused origin gets no CORS headers.
    async fn dispatch(
        &self,
        state: &PublicState,
        account: &Account,
        req: Request,
        audit: &mut LoginAudit<'_>,
    ) -> (Option<OriginPermit>, Result<Response, ApiError>) {
        let mutation = self.action.mutation();
        let permit = match state.browser.check(req.headers(), mutation) {
            Ok(permit) => permit,
            Err(error) => return (None, Err(error)),
        };
        if mutation && let Err(error) = BrowserPolicy::intent(req.headers()) {
            return (Some(permit), Err(error));
        }
        // Logins, links and password changes have their own admission; the
        // session endpoints share one bound.
        let session_slot = match self.action {
            Action::Login | Action::Verify | Action::Recover | Action::ChangePassword => None,
            Action::Rotate
            | Action::Logout
            | Action::Me
            | Action::Token
            | Action::Mfa
            | Action::MfaBegin
            | Action::MfaConfirm
            | Action::MfaRemove
            | Action::Oidc
            | Action::OidcBegin(_)
            | Action::OidcComplete(_)
            | Action::OidcLink
            | Action::Passkey(_)
            | Action::OidcUnlink => {
                if let Ok(slot) = state.session_slots.try_acquire() {
                    Some(slot)
                } else {
                    state.metrics.session_busy();
                    return (Some(permit), Err(ApiError::Saturated));
                }
            }
        };
        let result = match self.action {
            Action::Login => login(state, account, req, audit).await,
            Action::Rotate => rotate(state, account, audit.client(), req).await,
            Action::Logout => logout(state, account, req).await,
            Action::Me => me(state, account, req).await,
            Action::Verify => verify::confirm(state, account, audit.client(), req).await,
            Action::Recover => recovery::complete(state, account, audit.client(), req).await,
            Action::ChangePassword => password::change(state, account, audit.client(), req).await,
            Action::Token => token::mint(state, account, req).await,
            action @ (Action::Oidc
            | Action::OidcBegin(_)
            | Action::OidcComplete(_)
            | Action::OidcLink
            | Action::OidcUnlink) => {
                oidc::handle(state, account, audit.client(), action, req).await
            }
            action @ (Action::Mfa | Action::MfaBegin | Action::MfaConfirm | Action::MfaRemove) => {
                mfa::handle(state, account, audit.client(), action, req).await
            }
            Action::Passkey(action) => {
                passkey::handle(state, account, audit.client(), action, req).await
            }
        };
        drop(session_slot);
        (Some(permit), result)
    }
}

/// Serves [`router`] on `listener` until `scope` is cancelled, then drains.
///
/// # Errors
///
/// Returns [`ServeError`] when the listener fails.
pub async fn serve(
    listener: TcpListener,
    state: PublicState,
    limits: Limits,
    scope: WeakScope,
) -> Result<(), ServeError> {
    let metrics = state.metrics();
    crate::serve(listener, crate::service(router(state)), limits, scope, metrics).await
}

/// A JSON error with `Retry-After: 1`, for refusals made outside a handler.
pub(crate) fn unavailable(status: StatusCode, message: &'static str) -> Response {
    response::retryable(status, message, Duration::from_secs(1))
}

/// `POST /auth/login` payload. Strings borrow from the body unless JSON escapes force a copy.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginBody<'a> {
    org_id: Uuid,
    app_id: Uuid,
    #[serde(borrow)]
    identity_kind: Cow<'a, str>,
    #[serde(borrow)]
    identity: Cow<'a, str>,
    #[serde(borrow)]
    password: Cow<'a, str>,
    #[serde(default)]
    device: Option<device::DeviceBody>,
}

#[derive(Serialize)]
struct LoginResponse {
    session_id: Uuid,
    user_id: Uuid,
    expires_at: Timestamp,
    identity_verified: bool,
    /// Present when a device was declared; `null` when it was not linked.
    #[serde(skip_serializing_if = "device::Link::is_undeclared")]
    device_id: device::Link,
}

#[derive(Serialize)]
struct MeResponse {
    session_id: Uuid,
    org_id: Uuid,
    app_id: Uuid,
    user_id: Uuid,
    expires_at: Timestamp,
    identity_verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    device_id: Option<Uuid>,
}

async fn login(
    state: &PublicState,
    account: &Account,
    req: Request,
    audit: &mut LoginAudit<'_>,
) -> Result<Response, ApiError> {
    let reader = state.login.admit(audit.client().key())?;
    // The cookie this request carries is about to be replaced by the response.
    let replaced = account.cookie.presented_cookie(req.headers());
    let bytes = read_body(req).await?;
    drop(reader);
    let body = LoginBody::decode(&bytes, account.scope)?;
    audit.identified(&body, &state.identity_tags);
    let device = device::declared(body.device.as_ref())?;
    // Held through DB, hash waiting/work and response construction. A cancelled
    // handler drops its slot; already-running hashes remain bounded separately
    // by the core's cancellation-safe four-worker semaphore.
    let _worker = state.login.work(&body)?;
    let policy = LoginPolicy { ttl: state.sessions.ttl, unverified_grace: account.grace() };
    let login = match state.db.run(|db| start_login(db, body.request(), policy)).await? {
        PasswordLogin::Session(login) => login,
        PasswordLogin::MfaRequired(challenge) => {
            if state.mfa_key.is_none() && account.webauthn.is_none() {
                return Err(ApiError::Auth(strongroom_core::AuthError::InvalidCredentials));
            }
            return Ok(json(
                StatusCode::ACCEPTED,
                serde_json::json!({"mfa_required": true, "challenge": challenge.expose()}),
                None,
            ));
        }
    };
    complete_login(state, account, login, replaced, device).await
}

async fn complete_login(
    state: &PublicState,
    account: &Account,
    login: LoginResult,
    replaced: Option<strongroom_core::auth::session::SessionToken>,
    device: Option<DeviceDeclaration<'_>>,
) -> Result<Response, ApiError> {
    let cookie = account.cookie.issue(&login.token, login.expires_at)?;
    // Only a successful login retires it: a wrong password must never end the
    // session of whoever's cookie was presented.
    if let Some(replaced) = replaced {
        revoke(state, account, &replaced).await?;
    }
    let device_id = device::link(state, login.session_id, device).await?;
    let body = LoginResponse { device_id, ..LoginResponse::from(&login) };
    Ok(json(StatusCode::OK, body, Some(cookie)))
}

mod device;
mod mfa;
mod oidc;
mod passkey;
mod step_up;

async fn logout(
    state: &PublicState,
    account: &Account,
    req: Request,
) -> Result<Response, ApiError> {
    // Invalid/absent credentials clear the browser cookie without database access.
    // Explicit but invalid Authorization must never fall back to a valid cookie.
    let selected = account.cookie.token(req.headers());
    let ended = match &selected {
        Some(token) => revoke(state, account, token).await?,
        None => false,
    };
    // The response clears the cookie, so a bearer logout must end the cookie's
    // session too rather than leave it live with no way to present it. Only a
    // bearer that named a live session in this scope does: an invalid or
    // foreign Authorization header still decides nothing about the cookie.
    if ended
        && req.headers().contains_key(header::AUTHORIZATION)
        && let Some(cookie) = account.cookie.presented_cookie(req.headers())
        && selected.is_some_and(|bearer| bearer.digest() != cookie.digest())
    {
        revoke(state, account, &cookie).await?;
    }
    Ok((
        StatusCode::NO_CONTENT,
        [
            (header::SET_COOKIE, account.cookie.clear()),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ],
    )
        .into_response())
}

async fn me(state: &PublicState, account: &Account, req: Request) -> Result<Response, ApiError> {
    let token = account.cookie.token(req.headers()).ok_or(ApiError::INVALID_SESSION)?;
    let session = if let Some(scope) = account.scope {
        state.db.run(|db| load_session_in_scope(db, &token, scope)).await?
    } else {
        state.db.run(|db| load_session(db, &token)).await?
    };
    session.is_valid_at(Timestamp::now()).ok_or(ApiError::INVALID_SESSION)?;
    Ok(json(StatusCode::OK, MeResponse::from(&session), None))
}

async fn rotate(
    state: &PublicState,
    account: &Account,
    client: client::Client,
    req: Request,
) -> Result<Response, ApiError> {
    let token = account.cookie.token(req.headers()).ok_or(ApiError::INVALID_SESSION)?;
    // Every attempt locks its session row: bound how fast one can be held.
    if let Err(refused) = state.rotation.admit(client.key(), token.digest().as_bytes()) {
        state.metrics.rotation_rate_limited();
        return Err(refused);
    }
    let rotated = if let Some(scope) = account.scope {
        state.db.run(|db| rotate_session_in_scope(db, &token, state.sessions, scope)).await?
    } else {
        state.db.run(|db| rotate_session(db, &token, state.sessions)).await?
    };
    let rotated = match rotated {
        Rotation::Issued(rotated) => rotated,
        Rotation::TooSoon(delay) => {
            state.metrics.rotation_throttled();
            return Err(ApiError::RotationThrottled(delay));
        }
        Rotation::Denied => return Err(ApiError::INVALID_SESSION),
    };
    let cookie = account.cookie.issue(&rotated.token, rotated.session.expires_at)?;
    Ok(json(StatusCode::OK, MeResponse::from(&rotated.session), Some(cookie)))
}

/// Revokes `token`'s family, in the account's trusted scope when it has one.
async fn revoke(
    state: &PublicState,
    account: &Account,
    token: &strongroom_core::auth::session::SessionToken,
) -> Result<bool, ApiError> {
    if let Some(scope) = account.scope {
        state.db.run(|db| revoke_session_in_scope(db, token, scope)).await
    } else {
        state.db.run(|db| revoke_session(db, token)).await
    }
}

pub(crate) fn decode<'a, T: Deserialize<'a>>(bytes: &'a [u8]) -> Result<T, ApiError> {
    serde_json::from_slice(bytes).map_err(|_| ApiError::INVALID_JSON)
}

/// Buffers the request body, bounded in size and time.
pub(crate) async fn read_body(req: Request) -> Result<Bytes, ApiError> {
    let options = CollectOptions::new().with_max_size(MAX_BODY_BYTES).with_timeout(BODY_TIMEOUT);
    match req.into_body().collect_with(options).await {
        Ok(collected) => Ok(collected.to_bytes()),
        Err(err) if err.is_cap_reached() => Err(ApiError::BODY_TOO_LARGE),
        Err(_) => Err(ApiError::INVALID_BODY),
    }
}

impl LoginBody<'_> {
    /// Fixed-size, domain-separated key; never retain attacker-sized strings.
    /// Match the database's exact identity semantics, without normalization.
    /// Exclude app/password so changing them cannot reset an identity's budget.
    fn admission_key(&self) -> [u8; 32] {
        let identity = self.canonical_identity();
        admission::identity_key(
            b"strongroom:login-admission:v1:",
            self.org_id,
            &self.identity_kind,
            &identity,
        )
    }

    /// The identity value every admission budget and log tag is keyed by: the
    /// single call site for identity canonicalization.
    fn canonical_identity(&self) -> Cow<'_, str> {
        strongroom_core::domain::identity::canonical(&self.identity_kind, &self.identity)
            .map_or(Cow::Borrowed(&*self.identity), Cow::Owned)
    }

    fn request(&self) -> LoginRequest<'_> {
        LoginRequest {
            org_id: self.org_id,
            app_id: self.app_id,
            identity_kind: &self.identity_kind,
            identity: &self.identity,
            password: &self.password,
        }
    }
}

impl From<&LoginResult> for LoginResponse {
    fn from(login: &LoginResult) -> Self {
        Self {
            session_id: login.session_id,
            user_id: login.user_id,
            expires_at: login.expires_at,
            identity_verified: login.identity_verified,
            device_id: device::Link::Undeclared,
        }
    }
}

impl From<&SessionInfo> for MeResponse {
    fn from(session: &SessionInfo) -> Self {
        Self {
            session_id: session.session_id,
            org_id: session.org_id,
            app_id: session.app_id,
            user_id: session.user_id,
            expires_at: session.expires_at,
            identity_verified: session.identity_verified,
            device_id: session.device_id,
        }
    }
}

#[cfg(test)]
mod tests;
