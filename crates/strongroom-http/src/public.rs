//! Password login, explicit session rotation/logout, read-only `/me` and the
//! confirmation of the verification links registration issues.

use std::borrow::Cow;
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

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
use sqlx::PgPool;
use strongroom_core::auth::login::{LoginPolicy, LoginRequest, LoginResult, login_with_password};
use strongroom_core::auth::session::{
    Rotation, SessionInfo, load_session, revoke_session, rotate_session,
};
use strongroom_core::auth::session::{
    load_session_in_scope, revoke_session_in_scope, rotate_session_in_scope,
};
use strongroom_core::config::{Config, SessionConfig};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use uuid::Uuid;

use crate::{Limits, ServeError, ShutdownGuard};

mod accounts;
pub(crate) mod admission;
mod audit;
mod browser;
mod client;
mod cookie;
pub(crate) mod response;
mod verify;

use crate::metrics::Metrics;
use accounts::Account;
use admission::{LoginAdmission, VerifyAdmission};
use audit::{IdentityTags, LoginAudit};
use browser::{BrowserPolicy, OriginPermit};
use client::ClientResolver;
use cookie::SessionCookie;
use response::{ApiError, json};

/// Largest accepted request body; a login payload is a few hundred bytes.
pub(crate) const MAX_BODY_BYTES: usize = 16 * 1024;
/// Time a client gets to finish sending its body: 16 KiB needs no more.
const BODY_TIMEOUT: Duration = Duration::from_secs(2);

/// Immutable state shared (behind one `Arc`) by every public handler.
#[derive(Debug)]
pub struct PublicState {
    pool: PgPool,
    sessions: SessionConfig,
    login: LoginAdmission,
    /// Followed verification links, per client and router-wide.
    verify: VerifyAdmission,
    /// `/me`, rotation and logout share this bound; they never queue.
    session_slots: Semaphore,
    clients: ClientResolver,
    browser: BrowserPolicy,
    /// Route sets: the unscoped compatibility routes, or one per named account.
    accounts: Box<[Account]>,
    identity_tags: IdentityTags,
    metrics: Arc<Metrics>,
}

impl PublicState {
    /// Builds handler state from a connected pool and a validated config.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidHeaderValue`] if the cookie settings cannot form a
    /// `Set-Cookie` header, which [`Config::validate`] rules out.
    pub fn new(pool: PgPool, config: &Config) -> Result<Self, InvalidHeaderValue> {
        Ok(Self {
            pool,
            sessions: config.sessions,
            login: LoginAdmission::new(config.login_limits),
            verify: VerifyAdmission::new(config.verify_limits),
            session_slots: Semaphore::new(usize::from(config.server.max_session_requests.get())),
            clients: ClientResolver::new(&config.server.trusted_proxies),
            browser: BrowserPolicy::new(&config.browser)?,
            accounts: accounts::configure(config)?,
            identity_tags: IdentityTags::default(),
            metrics: Arc::default(),
        })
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
        // Link confirmation exists only where registration does.
        let actions = Action::ALL
            .into_iter()
            .filter(|action| !matches!(action, Action::Verify) || routes.registers);
        for action in actions {
            let path = format!("{}{}", routes.prefix(), action.path());
            let endpoint = Endpoint { state: Arc::clone(state), account, action };
            router = match action {
                Action::Login | Action::Rotate | Action::Verify => {
                    router.with_post(&path, endpoint.clone())
                }
                Action::Logout => router.with_delete(&path, endpoint.clone()),
                Action::Me => router.with_get(&path, endpoint.clone()),
            }
            .with_options(path, endpoint);
        }
    }
    router
}

#[derive(Clone, Copy, Debug)]
enum Action {
    Login,
    Rotate,
    Logout,
    Me,
    /// Only on namespaces that register.
    Verify,
}

impl Action {
    const ALL: [Self; 5] = [Self::Login, Self::Logout, Self::Rotate, Self::Me, Self::Verify];

    const fn path(self) -> &'static str {
        match self {
            Self::Login => "/auth/login",
            Self::Logout => "/auth/logout",
            Self::Rotate => "/auth/rotate",
            Self::Me => "/me",
            // Exactly this path: proxies route it by exact match.
            Self::Verify => "/verify",
        }
    }

    const fn method(self) -> &'static str {
        match self {
            Self::Login | Self::Rotate | Self::Verify => "POST",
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
        match self.action {
            Action::Login => audit.finish(&result, &state.metrics),
            // Confirmation records what it decides; it never answers 403
            // itself, so a 403 is the browser policy's, made before it ran.
            Action::Verify
                if matches!(result, Err(ApiError::Rejected(StatusCode::FORBIDDEN, _))) =>
            {
                verify::refused(state, account, audit.client());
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
        // Logins have their own admission; the session endpoints share one bound.
        let session_slot = match self.action {
            Action::Login | Action::Verify => None,
            Action::Rotate | Action::Logout | Action::Me => {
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
            Action::Rotate => rotate(state, account, req).await,
            Action::Logout => logout(state, account, req).await,
            Action::Me => me(state, account, req).await,
            Action::Verify => verify::confirm(state, account, audit.client(), req).await,
        };
        drop(session_slot);
        (Some(permit), result)
    }
}

/// Serves [`router`] on `listener` until `guard`'s shutdown, then drains.
///
/// # Errors
///
/// Returns [`ServeError`] when the listener fails.
pub async fn serve(
    listener: TcpListener,
    state: PublicState,
    limits: Limits,
    guard: ShutdownGuard,
) -> Result<(), ServeError> {
    let metrics = state.metrics();
    crate::serve(listener, crate::service(router(state)), limits, guard, metrics).await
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
}

#[derive(Serialize)]
struct LoginResponse {
    session_id: Uuid,
    user_id: Uuid,
    expires_at: Timestamp,
    identity_verified: bool,
}

#[derive(Serialize)]
struct MeResponse {
    session_id: Uuid,
    org_id: Uuid,
    app_id: Uuid,
    user_id: Uuid,
    expires_at: Timestamp,
    identity_verified: bool,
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
    // Held through DB, hash waiting/work and response construction. A cancelled
    // handler drops its slot; already-running hashes remain bounded separately
    // by the core's cancellation-safe four-worker semaphore.
    let _worker = state.login.work(&body)?;
    let policy = LoginPolicy { ttl: state.sessions.ttl, unverified_grace: account.grace() };
    let login = login_with_password(&state.pool, body.request(), policy).await?;
    let cookie = account.cookie.issue(&login.token, login.expires_at)?;
    // Only a successful login retires it: a wrong password must never end the
    // session of whoever's cookie was presented.
    if let Some(replaced) = replaced {
        revoke(state, account, &replaced).await?;
    }
    Ok(json(StatusCode::OK, LoginResponse::from(&login), Some(cookie)))
}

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
        load_session_in_scope(&state.pool, &token, scope).await?
    } else {
        load_session(&state.pool, &token).await?
    };
    session.is_valid_at(Timestamp::now()).ok_or(ApiError::INVALID_SESSION)?;
    Ok(json(StatusCode::OK, MeResponse::from(&session), None))
}

async fn rotate(
    state: &PublicState,
    account: &Account,
    req: Request,
) -> Result<Response, ApiError> {
    let token = account.cookie.token(req.headers()).ok_or(ApiError::INVALID_SESSION)?;
    let rotated = if let Some(scope) = account.scope {
        rotate_session_in_scope(&state.pool, &token, state.sessions, scope).await?
    } else {
        rotate_session(&state.pool, &token, state.sessions).await?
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
) -> Result<bool, strongroom_core::Error> {
    if let Some(scope) = account.scope {
        revoke_session_in_scope(&state.pool, token, scope).await
    } else {
        revoke_session(&state.pool, token).await
    }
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
        }
    }
}

#[cfg(test)]
mod tests;
