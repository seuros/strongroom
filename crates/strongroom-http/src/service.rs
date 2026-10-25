//! The service API, for the application's server only: registration and its
//! cancellation, verification and recovery links and the event feed of each
//! namespace with a service key.
//!
//! It is served on its own listener (`server.service_listen`), never on the
//! public one. Every request carries the namespace's key in
//! `X-Strongroom-Service-Key`; one that carries `Origin` or any `Sec-Fetch-*`
//! header came from a browser and is refused before the key is looked at.

use std::borrow::Cow;
use std::convert::Infallible;
use std::sync::Arc;

use jiff::Timestamp;
use rama::Service;
use rama::http::header;
use rama::http::service::web::Router;
use rama::http::service::web::response::IntoResponse;
use rama::http::{HeaderMap, Request, Response, StatusCode};
use rama::net::uri::QueryRef;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use strongroom_core::auth::events::{Event, EventCursor, EventLimit, FeedError, list_events};
use strongroom_core::auth::recovery::{RecoveryIssue, issue_recovery};
use strongroom_core::auth::registration::{
    RegistrationReceipt, RegistrationRequest, cancel_registration, register,
};
use strongroom_core::auth::service_key::ServiceKeyDigest;
use strongroom_core::auth::session::SessionScope;
use strongroom_core::auth::verification::{Issue, issue_verification};
use strongroom_core::config::{Config, PasswordPolicy, RecoveryTtl, ServiceKeys, VerificationTtl};
use tokio::net::TcpListener;
use uuid::Uuid;

use crate::metrics::{
    CancelOutcome, IssueOutcome, Metrics, Outcome as _, RecoveryIssueOutcome, RegistrationOutcome,
};
use crate::public::admission::{
    Breaker, IssueAdmission, RecoveryIssueAdmission, RegistrationAdmission, identity_key,
};
use crate::public::read_body;
use crate::public::response::{ApiError, json};
use crate::{Limits, ServeError, ShutdownGuard};

/// The header a service request authenticates with.
pub const SERVICE_KEY_HEADER: &str = "x-strongroom-service-key";

/// Immutable state shared by every service handler.
#[derive(Debug)]
pub struct ServiceState {
    pool: PgPool,
    accounts: Box<[ServiceAccount]>,
    passwords: PasswordPolicy,
    metrics: Arc<Metrics>,
}

/// One namespace with a service key, and budgets no other namespace spends.
#[derive(Debug)]
struct ServiceAccount {
    name: Box<str>,
    /// `/accounts/{name}/service`.
    prefix: Box<str>,
    scope: SessionScope,
    key: ServiceKeyDigest,
    register: bool,
    verification_ttl: VerificationTtl,
    recovery_ttl: RecoveryTtl,
    registration: RegistrationAdmission,
    issue: IssueAdmission,
    recovery: RecoveryIssueAdmission,
    cancel: Breaker,
    feed: Breaker,
}

/// A namespace configures `service_key_env`, but no key was supplied for it.
#[derive(Debug, thiserror::Error)]
#[error("no service key was read for namespace `{0}`")]
pub struct MissingServiceKey(Box<str>);

impl ServiceState {
    /// Builds handler state for every namespace that has a service key.
    ///
    /// `metrics` should be the public router's, so `/admin/metrics` shows both.
    ///
    /// # Errors
    ///
    /// [`MissingServiceKey`] when `keys` lacks a namespace's key, which
    /// [`AccountsConfig::service_keys`](strongroom_core::config::AccountsConfig::service_keys)
    /// rules out.
    pub fn new(
        pool: PgPool,
        config: &Config,
        keys: &ServiceKeys,
        metrics: Arc<Metrics>,
    ) -> Result<Self, MissingServiceKey> {
        let accounts = config
            .accounts
            .iter()
            .filter(|(_, account)| account.service_key_env.is_some())
            .map(|(name, account)| {
                let key = keys.get(name).cloned().ok_or_else(|| MissingServiceKey(name.into()))?;
                Ok(ServiceAccount {
                    name: name.into(),
                    prefix: format!("/accounts/{name}/service").into(),
                    scope: account.scope(),
                    key,
                    register: account.register,
                    verification_ttl: account.verification_ttl_hours,
                    recovery_ttl: account.recovery_ttl_minutes,
                    registration: RegistrationAdmission::new(config.registration_limits),
                    issue: IssueAdmission::new(config.verification_issue_limits),
                    recovery: RecoveryIssueAdmission::new(config.recovery_issue_limits),
                    cancel: Breaker::cancellations(config.registration_cancel_limits),
                    feed: Breaker::feed(config.event_feed_limits),
                })
            })
            .collect::<Result<_, _>>()?;
        Ok(Self { pool, accounts, passwords: config.passwords, metrics })
    }
}

/// Service routes over `state`: events and recovery links for every keyed
/// namespace, and registrations, their cancellation and verifications for
/// those that register.
#[must_use]
pub fn router(state: ServiceState) -> Router {
    let state = Arc::new(state);
    let mut router = Router::new();
    for (account, routes) in state.accounts.iter().enumerate() {
        let endpoint = |action| Endpoint { state: Arc::clone(&state), account, action };
        if routes.register {
            router = router
                .with_post(format!("{}/registrations", routes.prefix), endpoint(Action::Register))
                .with_post(
                    format!("{}/registrations/cancel", routes.prefix),
                    endpoint(Action::Cancel),
                )
                .with_post(format!("{}/verifications", routes.prefix), endpoint(Action::Issue));
        }
        router = router
            .with_post(format!("{}/recoveries", routes.prefix), endpoint(Action::Recover))
            .with_get(format!("{}/events", routes.prefix), endpoint(Action::Events));
    }
    router
}

/// Serves [`router`] on `listener` until `guard`'s shutdown, then drains.
///
/// # Errors
///
/// Returns [`ServeError`] when the listener fails.
pub async fn serve(
    listener: TcpListener,
    state: ServiceState,
    limits: Limits,
    guard: ShutdownGuard,
) -> Result<(), ServeError> {
    let metrics = Arc::clone(&state.metrics);
    crate::serve(listener, crate::service(router(state)), limits, guard, metrics).await
}

#[derive(Clone, Copy, Debug)]
enum Action {
    Register,
    Cancel,
    Issue,
    Recover,
    Events,
}

/// One routed endpoint. Its namespace and action never come from the path.
#[derive(Clone)]
struct Endpoint {
    state: Arc<ServiceState>,
    account: usize,
    action: Action,
}

impl Service<Request> for Endpoint {
    type Output = Response;
    type Error = Infallible;

    async fn serve(&self, req: Request) -> Result<Response, Infallible> {
        let state = &*self.state;
        let account = &state.accounts[self.account];
        let result = match authorize(req.headers(), &account.key) {
            Err(refused) => Err(refused),
            Ok(()) => match self.action {
                Action::Register => registration(state, account, req).await,
                Action::Cancel => cancellation(state, account, req).await,
                Action::Issue => verification(state, account, req).await,
                Action::Recover => recovery(state, account, req).await,
                Action::Events => events(state, account, &req).await,
            },
        };
        match self.action {
            Action::Register => record_registration(state, account, &result),
            Action::Cancel => record_cancel(state, account, &result),
            Action::Issue => record_issue(state, account, &result),
            Action::Recover => record_recovery(state, account, &result),
            Action::Events => {}
        }
        Ok(result.unwrap_or_else(IntoResponse::into_response))
    }
}

/// A browser never speaks to the service API; a server presents its key.
/// Missing, duplicate, malformed and wrong keys get one answer.
fn authorize(headers: &HeaderMap, key: &ServiceKeyDigest) -> Result<(), ApiError> {
    // Header names may keep the case they arrived in.
    let fetch_metadata = |name: &header::HeaderName| {
        name.as_str()
            .get(.."sec-fetch-".len())
            .is_some_and(|head| head.eq_ignore_ascii_case("sec-fetch-"))
    };
    let browser = headers.contains_key(header::ORIGIN) || headers.keys().any(fetch_metadata);
    (!browser).ok_or(ApiError::FORBIDDEN)?;
    let mut presented = headers.get_all(SERVICE_KEY_HEADER).iter();
    let (Some(value), None) = (presented.next(), presented.next()) else {
        return Err(ApiError::INVALID_SERVICE_KEY);
    };
    let value = value.to_str().map_err(|_| ApiError::INVALID_SERVICE_KEY)?;
    key.matches(value).ok_or(ApiError::INVALID_SERVICE_KEY)
}

/// `POST .../registrations` payload. Strings borrow unless JSON escapes force a copy.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegistrationBody<'a> {
    #[serde(borrow)]
    external_id: Cow<'a, str>,
    #[serde(borrow)]
    identity_kind: Cow<'a, str>,
    #[serde(borrow)]
    identity: Cow<'a, str>,
    #[serde(borrow)]
    password: Cow<'a, str>,
}

#[derive(Serialize)]
struct RegistrationResponse {
    user_id: Uuid,
    identity_id: Uuid,
    identity_state: &'static str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CancelBody<'a> {
    #[serde(borrow)]
    external_id: Cow<'a, str>,
}

#[derive(Serialize)]
struct Status {
    status: &'static str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerificationBody {
    user_id: Uuid,
}

#[derive(Serialize)]
struct VerificationResponse<'a> {
    token: &'a str,
    expires_at: Timestamp,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoveryBody<'a> {
    #[serde(borrow)]
    identity_kind: Cow<'a, str>,
    #[serde(borrow)]
    identity: Cow<'a, str>,
}

#[derive(Serialize)]
struct RecoveryResponse<'a> {
    token: &'a str,
    expires_at: Timestamp,
    user_id: Uuid,
}

#[derive(Serialize)]
struct EventsResponse {
    events: Vec<EventBody>,
    next: Option<String>,
    /// The oldest event the feed still holds: retention prunes from here.
    oldest_at: Option<Timestamp>,
}

#[derive(Serialize)]
struct EventBody {
    id: Uuid,
    #[serde(rename = "type")]
    event_type: String,
    user_id: Option<Uuid>,
    identity_id: Option<Uuid>,
    at: Timestamp,
    meta: serde_json::Value,
}

async fn registration(
    state: &ServiceState,
    account: &ServiceAccount,
    req: Request,
) -> Result<Response, ApiError> {
    account.registration.admit()?;
    let bytes = read_body(req).await?;
    let body: RegistrationBody<'_> =
        serde_json::from_slice(&bytes).map_err(|_| ApiError::INVALID_JSON)?;
    // Keyed by the identity the database would store, so spellings share it.
    let identity =
        strongroom_core::domain::identity::canonical(&body.identity_kind, &body.identity)
            .map_err(|_| ApiError::INVALID_REGISTRATION)?;
    let key = identity_key(
        b"strongroom:registration-admission:v1:",
        account.scope.org_id,
        &body.identity_kind,
        &identity,
    );
    let _worker = account.registration.work(&key)?;
    let request = RegistrationRequest {
        external_id: &body.external_id,
        identity_kind: &body.identity_kind,
        identity: &identity,
        password: &body.password,
    };
    let receipt = register(&state.pool, account.scope, request, &state.passwords).await?;
    let status = if receipt.created { StatusCode::CREATED } else { StatusCode::OK };
    Ok(json(status, RegistrationResponse::from(&receipt), None))
}

async fn cancellation(
    state: &ServiceState,
    account: &ServiceAccount,
    req: Request,
) -> Result<Response, ApiError> {
    account.cancel.admit()?;
    let bytes = read_body(req).await?;
    let body: CancelBody<'_> =
        serde_json::from_slice(&bytes).map_err(|_| ApiError::INVALID_JSON)?;
    cancel_registration(&state.pool, account.scope, &body.external_id).await?;
    Ok(json(StatusCode::OK, Status { status: "cancelled" }, None))
}

async fn verification(
    state: &ServiceState,
    account: &ServiceAccount,
    req: Request,
) -> Result<Response, ApiError> {
    let bytes = read_body(req).await?;
    let body: VerificationBody =
        serde_json::from_slice(&bytes).map_err(|_| ApiError::INVALID_JSON)?;
    account.issue.admit(body.user_id)?;
    match issue_verification(&state.pool, account.scope, body.user_id, account.verification_ttl)
        .await?
    {
        Issue::Issued(issued) => {
            let token = issued.token.expose();
            let body = VerificationResponse { token: &token, expires_at: issued.expires_at };
            Ok(json(StatusCode::CREATED, body, None))
        }
        Issue::NotFound => Err(ApiError::NOT_FOUND),
        Issue::AlreadyVerified => Err(ApiError::Conflict("already_verified")),
    }
}

/// A recovery link for an identity of the namespace. An unknown or unusable
/// identity answers `404`: the application must answer its own users the same
/// way either way, or this tells anyone who can ask whether an address has an
/// account.
async fn recovery(
    state: &ServiceState,
    account: &ServiceAccount,
    req: Request,
) -> Result<Response, ApiError> {
    account.recovery.admit()?;
    let bytes = read_body(req).await?;
    let body: RecoveryBody<'_> =
        serde_json::from_slice(&bytes).map_err(|_| ApiError::INVALID_JSON)?;
    // Keyed by the identity the database stores, whether or not it exists, so
    // spellings share the budget and unknown addresses spend it too.
    (body.identity_kind == strongroom_core::domain::identity::EMAIL_KIND)
        .ok_or(ApiError::INVALID_RECOVERY)?;
    let identity =
        strongroom_core::domain::identity::canonical(&body.identity_kind, &body.identity)
            .map_err(|_| ApiError::INVALID_RECOVERY)?;
    let key = identity_key(
        b"strongroom:recovery-admission:v1:",
        account.scope.org_id,
        &body.identity_kind,
        &identity,
    );
    account.recovery.identity(&key)?;
    let issued = issue_recovery(
        &state.pool,
        account.scope,
        &body.identity_kind,
        &identity,
        account.recovery_ttl,
    )
    .await?;
    match issued {
        RecoveryIssue::Issued(issued) => {
            let token = issued.token.expose();
            let body = RecoveryResponse {
                token: &token,
                expires_at: issued.expires_at,
                user_id: issued.user_id,
            };
            Ok(json(StatusCode::CREATED, body, None))
        }
        RecoveryIssue::NotFound => Err(ApiError::NOT_FOUND),
    }
}

async fn events(
    state: &ServiceState,
    account: &ServiceAccount,
    req: &Request,
) -> Result<Response, ApiError> {
    account.feed.admit()?;
    // Strict: a percent-encoded cursor or limit is refused, never decoded.
    let query = req.uri().query().map(QueryRef::as_encoded_str);
    let (after, limit) = feed_query(query.as_deref())?;
    let page = match list_events(&state.pool, account.scope, after, limit).await {
        Ok(page) => page,
        // Restored, failed over or copied: the consumer must start over.
        Err(FeedError::CursorAhead) => return Err(ApiError::Conflict("cursor_ahead")),
        Err(FeedError::Core(error)) => return Err(error.into()),
    };
    let events = page.events.into_iter().map(EventBody::try_from).collect::<Result<_, _>>()?;
    let next = page.next.map(|cursor| cursor.encode());
    let body = EventsResponse { events, next, oldest_at: page.oldest_at };
    Ok(json(StatusCode::OK, body, None))
}

/// `after=<cursor>` and `limit=<1..=500>`, each at most once, nothing else.
fn feed_query(query: Option<&str>) -> Result<(Option<EventCursor>, EventLimit), ApiError> {
    const INVALID: ApiError = ApiError::Rejected(StatusCode::BAD_REQUEST, "invalid query");
    let (mut after, mut limit) = (None, None);
    for pair in query.unwrap_or_default().split('&').filter(|pair| !pair.is_empty()) {
        match pair.split_once('=').ok_or(INVALID)? {
            ("after", cursor) if after.is_none() => {
                after = Some(cursor.parse::<EventCursor>().map_err(|_| INVALID)?);
            }
            ("limit", value) if limit.is_none() => {
                let canonical =
                    value.bytes().all(|b| b.is_ascii_digit()) && !value.starts_with('0');
                let parsed = value.parse().ok().filter(|_| canonical).and_then(EventLimit::new);
                limit = Some(parsed.ok_or(INVALID)?);
            }
            _ => return Err(INVALID),
        }
    }
    Ok((after, limit.unwrap_or(EventLimit::DEFAULT)))
}

impl From<&RegistrationReceipt> for RegistrationResponse {
    fn from(receipt: &RegistrationReceipt) -> Self {
        Self {
            user_id: receipt.user_id,
            identity_id: receipt.identity_id,
            identity_state: receipt.identity_state.name(),
        }
    }
}

impl TryFrom<Event> for EventBody {
    type Error = ApiError;

    fn try_from(event: Event) -> Result<Self, ApiError> {
        let meta = serde_json::from_str(&event.meta).map_err(|_| {
            ApiError::Core(strongroom_core::Error::Db(sqlx::Error::Protocol(
                "event meta is not JSON".into(),
            )))
        })?;
        Ok(Self {
            id: event.id,
            event_type: event.event_type,
            user_id: event.user_id,
            identity_id: event.identity_id,
            at: event.at,
            meta,
        })
    }
}

/// One `info` line per registration decision: never the identity or password.
fn record_registration(
    state: &ServiceState,
    account: &ServiceAccount,
    result: &Result<Response, ApiError>,
) {
    let outcome = match result {
        Ok(response) if response.status() == StatusCode::CREATED => RegistrationOutcome::Created,
        Ok(_) => RegistrationOutcome::Replayed,
        Err(error) => match refusal(error) {
            Refusal::Unauthorized => RegistrationOutcome::Unauthorized,
            Refusal::Throttled => RegistrationOutcome::Throttled,
            Refusal::Busy => RegistrationOutcome::Busy,
            Refusal::Refused => RegistrationOutcome::Refused,
            Refusal::Error => RegistrationOutcome::Error,
        },
    };
    state.metrics.registration(outcome);
    logged(account, "registration", outcome.label(), result);
}

fn record_cancel(
    state: &ServiceState,
    account: &ServiceAccount,
    result: &Result<Response, ApiError>,
) {
    let outcome = match result {
        Ok(_) => CancelOutcome::Cancelled,
        Err(error) => match refusal(error) {
            Refusal::Unauthorized => CancelOutcome::Unauthorized,
            Refusal::Busy => CancelOutcome::Busy,
            Refusal::Refused => CancelOutcome::Refused,
            Refusal::Throttled | Refusal::Error => CancelOutcome::Error,
        },
    };
    state.metrics.cancel(outcome);
    logged(account, "cancel", outcome.label(), result);
}

fn record_issue(
    state: &ServiceState,
    account: &ServiceAccount,
    result: &Result<Response, ApiError>,
) {
    let outcome = match result {
        Ok(_) => IssueOutcome::Issued,
        Err(error) => match refusal(error) {
            Refusal::Unauthorized => IssueOutcome::Unauthorized,
            Refusal::Throttled => IssueOutcome::Throttled,
            Refusal::Refused => IssueOutcome::Refused,
            Refusal::Busy | Refusal::Error => IssueOutcome::Error,
        },
    };
    state.metrics.issue(outcome);
    logged(account, "verification", outcome.label(), result);
}

fn record_recovery(
    state: &ServiceState,
    account: &ServiceAccount,
    result: &Result<Response, ApiError>,
) {
    let outcome = match result {
        Ok(_) => RecoveryIssueOutcome::Issued,
        Err(error) => match refusal(error) {
            Refusal::Unauthorized => RecoveryIssueOutcome::Unauthorized,
            Refusal::Throttled => RecoveryIssueOutcome::Throttled,
            Refusal::Refused => RecoveryIssueOutcome::Refused,
            Refusal::Busy | Refusal::Error => RecoveryIssueOutcome::Error,
        },
    };
    state.metrics.recovery_issue(outcome);
    logged(account, "recovery", outcome.label(), result);
}

/// One `info` line per decision: the fixed reason, never the request.
fn logged(
    account: &ServiceAccount,
    action: &str,
    outcome: &str,
    result: &Result<Response, ApiError>,
) {
    tracing::info!(
        target: "strongroom::service",
        action,
        outcome,
        account = %account.name,
        reason = %reason(result),
        "service decision",
    );
}

enum Refusal {
    Unauthorized,
    Throttled,
    Busy,
    Refused,
    Error,
}

fn refusal(error: &ApiError) -> Refusal {
    match error {
        ApiError::Rejected(StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN, _) => {
            Refusal::Unauthorized
        }
        ApiError::Throttled(..) => Refusal::Throttled,
        ApiError::Busy | ApiError::Saturated | ApiError::Overloaded(_) => Refusal::Busy,
        ApiError::Rejected(..) | ApiError::Conflict(_) | ApiError::InvalidPassword(_) => {
            Refusal::Refused
        }
        _ => Refusal::Error,
    }
}

/// The fixed code or message a refusal carries; `-` otherwise.
const fn reason(result: &Result<Response, ApiError>) -> &'static str {
    match result {
        Err(ApiError::Rejected(_, message)) => message,
        Err(ApiError::Conflict(code)) => code,
        Err(ApiError::InvalidPassword(reason)) => reason.code(),
        Err(ApiError::Throttled(limiter, _)) => limiter.message(),
        _ => "-",
    }
}

#[cfg(test)]
mod tests;
