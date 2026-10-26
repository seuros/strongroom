//! The service API, for the application's server only.
//!
//! Registration and its cancellation, verification and recovery links,
//! account control (suspension, reinstatement, session revocation), imports
//! and the event feed of each namespace with a service key.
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
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use strongroom_core::auth::account_control::{
    Reinstatement, Suspension, reinstate_account, revoke_user_sessions, suspend_account,
};
use strongroom_core::auth::events::{Event, EventCursor, EventLimit, FeedError, list_events};
use strongroom_core::auth::provision::{ImportFields, ProvisionRequest, provision_password};
use strongroom_core::auth::recovery::{RecoveryIssue, issue_recovery};
use strongroom_core::auth::registration::{
    RegistrationReceipt, RegistrationRequest, cancel_registration, register,
};
use strongroom_core::auth::replacement::{
    PasswordReplacement, ReplacementFields, ReplacementOutcome, replace_password,
};
use strongroom_core::auth::service_key::ServiceKeyDigest;
use strongroom_core::auth::session::SessionScope;
use strongroom_core::auth::verification::{Issue, issue_verification};
use strongroom_core::config::{Config, PasswordPolicy, RecoveryTtl, ServiceKeys, VerificationTtl};
use tokio::net::TcpListener;
use uuid::Uuid;

use crate::metrics::{
    AccountControlOutcome, CancelOutcome, ImportOutcome, IssueOutcome, Metrics, Outcome,
    RecoveryIssueOutcome, RegistrationOutcome,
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
    import: bool,
    verification_ttl: VerificationTtl,
    recovery_ttl: RecoveryTtl,
    registration: RegistrationAdmission,
    issue: IssueAdmission,
    recovery: RecoveryIssueAdmission,
    cancel: Breaker,
    feed: Breaker,
    control: Breaker,
    imports: Breaker,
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
                    import: account.import,
                    verification_ttl: account.verification_ttl_hours,
                    recovery_ttl: account.recovery_ttl_minutes,
                    registration: RegistrationAdmission::new(config.registration_limits),
                    issue: IssueAdmission::new(config.verification_issue_limits),
                    recovery: RecoveryIssueAdmission::new(config.recovery_issue_limits),
                    cancel: Breaker::cancellations(config.registration_cancel_limits),
                    feed: Breaker::feed(config.event_feed_limits),
                    control: Breaker::account_control(config.account_control_limits),
                    imports: Breaker::imports(config.import_limits),
                })
            })
            .collect::<Result<_, _>>()?;
        Ok(Self { pool, accounts, passwords: config.passwords, metrics })
    }
}

/// Service routes over `state`, by what each namespace serves.
///
/// Events, recovery links and account control for every keyed namespace;
/// registrations, their cancellation and verifications for those that
/// register; imports for those that import.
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
        if routes.import {
            router = router
                .with_post(format!("{}/imports", routes.prefix), endpoint(Action::Import))
                .with_post(
                    format!("{}/imports/password", routes.prefix),
                    endpoint(Action::ReplacePassword),
                );
        }
        router = router
            .with_post(format!("{}/recoveries", routes.prefix), endpoint(Action::Recover))
            .with_post(format!("{}/suspensions", routes.prefix), endpoint(Action::Suspend))
            .with_post(format!("{}/reinstatements", routes.prefix), endpoint(Action::Reinstate))
            .with_post(format!("{}/revocations", routes.prefix), endpoint(Action::Revoke))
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
    Suspend,
    Reinstate,
    Revoke,
    Import,
    ReplacePassword,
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
        let authorized = authorize(req.headers(), &account.key);
        let response = match self.action {
            Action::Register => {
                let result = after(authorized, registration(state, account, req)).await;
                record_registration(state, account, &result);
                result.unwrap_or_else(IntoResponse::into_response)
            }
            Action::Cancel => {
                let result = after(authorized, cancellation(state, account, req)).await;
                record_cancel(state, account, &result);
                result.unwrap_or_else(IntoResponse::into_response)
            }
            Action::Issue => {
                let result = after(authorized, verification(state, account, req)).await;
                record_issue(state, account, &result);
                result.unwrap_or_else(IntoResponse::into_response)
            }
            Action::Recover => {
                let result = after(authorized, recovery(state, account, req)).await;
                record_recovery(state, account, &result);
                result.unwrap_or_else(IntoResponse::into_response)
            }
            Action::Events => after(authorized, events(state, account, &req))
                .await
                .unwrap_or_else(IntoResponse::into_response),
            Action::Suspend => {
                let result = after(authorized, suspension(state, account, req)).await;
                record_control(state, account, "suspension", result)
            }
            Action::Reinstate => {
                let result = after(authorized, reinstatement(state, account, req)).await;
                record_control(state, account, "reinstatement", result)
            }
            Action::Revoke => {
                let result = after(authorized, revocation(state, account, req)).await;
                record_control(state, account, "revocation", result)
            }
            Action::Import => {
                let result = after(authorized, import(state, account, req)).await;
                record_import(state, account, "import", result)
            }
            Action::ReplacePassword => {
                let result = after(authorized, replacement(state, account, req)).await;
                record_import(state, account, "password_replacement", result)
            }
        };
        Ok(response)
    }
}

/// Runs `work` only once the key was accepted.
async fn after<T>(
    authorized: Result<(), ApiError>,
    work: impl Future<Output = Result<T, ApiError>>,
) -> Result<T, ApiError> {
    authorized?;
    work.await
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

/// `{"user_id"}`: verification links and account control.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UserBody {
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
struct SuspensionResponse {
    state: &'static str,
    changed: bool,
    revoked_sessions: u64,
}

#[derive(Serialize)]
struct ReinstatementResponse {
    state: &'static str,
    changed: bool,
}

#[derive(Serialize)]
struct RevocationResponse {
    revoked_sessions: u64,
}

#[derive(Serialize)]
struct ImportResponse {
    #[serde(rename = "user_id")]
    user: Uuid,
    #[serde(rename = "identity_id")]
    identity: Uuid,
    #[serde(rename = "credential_id")]
    credential: Uuid,
}

#[derive(Serialize)]
struct ReplacementResponse {
    status: &'static str,
    user_id: Uuid,
    identity_id: Uuid,
    credential_id: Uuid,
    revoked_credential_id: Option<Uuid>,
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
    let body: UserBody = parsed(req).await?;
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
        // Recovering it would hand the mailbox's owner whatever its registrant
        // prepared: the application cancels the registration instead.
        RecoveryIssue::Unverified => Err(ApiError::IDENTITY_UNVERIFIED),
    }
}

/// Suspends a user's account in the namespace's org, ending its sessions and links.
async fn suspension(
    state: &ServiceState,
    account: &ServiceAccount,
    req: Request,
) -> Result<(Response, AccountControlOutcome), ApiError> {
    account.control.admit()?;
    let body: UserBody = parsed(req).await?;
    let (outcome, body) = match suspend_account(&state.pool, account.scope, body.user_id).await? {
        Suspension::Suspended { revoked_sessions } => (
            AccountControlOutcome::Suspended,
            SuspensionResponse { state: "Suspended", changed: true, revoked_sessions },
        ),
        Suspension::AlreadySuspended => (
            AccountControlOutcome::Unchanged,
            SuspensionResponse { state: "Suspended", changed: false, revoked_sessions: 0 },
        ),
    };
    Ok((json(StatusCode::OK, body, None), outcome))
}

async fn reinstatement(
    state: &ServiceState,
    account: &ServiceAccount,
    req: Request,
) -> Result<(Response, AccountControlOutcome), ApiError> {
    account.control.admit()?;
    let body: UserBody = parsed(req).await?;
    let (outcome, changed) =
        match reinstate_account(&state.pool, account.scope, body.user_id).await? {
            Reinstatement::Reinstated => (AccountControlOutcome::Reinstated, true),
            Reinstatement::AlreadyActive => (AccountControlOutcome::Unchanged, false),
        };
    let body = ReinstatementResponse { state: "Active", changed };
    Ok((json(StatusCode::OK, body, None), outcome))
}

/// Ends every live session of a user in the namespace's org.
async fn revocation(
    state: &ServiceState,
    account: &ServiceAccount,
    req: Request,
) -> Result<(Response, AccountControlOutcome), ApiError> {
    account.control.admit()?;
    let body: UserBody = parsed(req).await?;
    let revoked_sessions = revoke_user_sessions(&state.pool, account.scope, body.user_id).await?;
    let body = RevocationResponse { revoked_sessions };
    Ok((json(StatusCode::OK, body, None), AccountControlOutcome::Revoked))
}

/// Imports one pre-hashed principal, as `strongroom-admin provision` does.
async fn import(
    state: &ServiceState,
    account: &ServiceAccount,
    req: Request,
) -> Result<(Response, ImportOutcome), ApiError> {
    account.imports.admit()?;
    let fields: ImportFields = parsed_as(req, ApiError::INVALID_IMPORT).await?;
    let scope = account.scope;
    let request = ProvisionRequest::scoped(scope.org_id, scope.app_id, fields)?;
    let receipt = provision_password(&state.pool, &request, true).await?;
    let (status, outcome) = if receipt.created {
        (StatusCode::CREATED, ImportOutcome::Created)
    } else {
        (StatusCode::OK, ImportOutcome::Replayed)
    };
    let body = ImportResponse {
        user: receipt.user_id,
        identity: receipt.identity_id,
        credential: receipt.credential_id,
    };
    Ok((json(status, body, None), outcome))
}

/// Replaces an imported principal's password while it still holds the hash
/// the application expects.
async fn replacement(
    state: &ServiceState,
    account: &ServiceAccount,
    req: Request,
) -> Result<(Response, ImportOutcome), ApiError> {
    account.imports.admit()?;
    let fields: ReplacementFields = parsed_as(req, ApiError::INVALID_IMPORT).await?;
    let scope = account.scope;
    let request = PasswordReplacement::scoped(scope.org_id, scope.app_id, fields)?;
    let (outcome, body) = match replace_password(&state.pool, &request, true).await? {
        ReplacementOutcome::Replaced {
            user_id,
            identity_id,
            credential_id,
            revoked_credential_id,
        } => (
            ImportOutcome::Replaced,
            ReplacementResponse {
                status: "replaced",
                user_id,
                identity_id,
                credential_id,
                revoked_credential_id: Some(revoked_credential_id),
            },
        ),
        ReplacementOutcome::Unchanged { user_id, identity_id, credential_id } => (
            ImportOutcome::Unchanged,
            ReplacementResponse {
                status: "unchanged",
                user_id,
                identity_id,
                credential_id,
                revoked_credential_id: None,
            },
        ),
    };
    Ok((json(StatusCode::OK, body, None), outcome))
}

/// A bounded JSON body; anything else is `invalid json`.
async fn parsed<T: DeserializeOwned>(req: Request) -> Result<T, ApiError> {
    parsed_as(req, ApiError::INVALID_JSON).await
}

/// A bounded JSON body; anything else is `refusal`.
async fn parsed_as<T: DeserializeOwned>(req: Request, refusal: ApiError) -> Result<T, ApiError> {
    let bytes = read_body(req).await?;
    serde_json::from_slice(&bytes).map_err(|_| refusal)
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
    logged(account, "registration", outcome.label(), result.as_ref().err());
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
    logged(account, "cancel", outcome.label(), result.as_ref().err());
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
    logged(account, "verification", outcome.label(), result.as_ref().err());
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
    logged(account, "recovery", outcome.label(), result.as_ref().err());
}

/// Counts and logs an account control decision, then answers it.
fn record_control(
    state: &ServiceState,
    account: &ServiceAccount,
    action: &str,
    result: Result<(Response, AccountControlOutcome), ApiError>,
) -> Response {
    let (outcome, response) = match result {
        Ok((response, outcome)) => (outcome, Ok(response)),
        Err(error) => {
            let outcome = match refusal(&error) {
                Refusal::Unauthorized => AccountControlOutcome::Unauthorized,
                Refusal::Throttled => AccountControlOutcome::Throttled,
                Refusal::Busy => AccountControlOutcome::Busy,
                Refusal::Refused => AccountControlOutcome::Refused,
                Refusal::Error => AccountControlOutcome::Error,
            };
            (outcome, Err(error))
        }
    };
    state.metrics.account_control(outcome);
    logged(account, action, outcome.label(), response.as_ref().err());
    response.unwrap_or_else(IntoResponse::into_response)
}

/// Counts and logs an import decision, then answers it.
fn record_import(
    state: &ServiceState,
    account: &ServiceAccount,
    action: &str,
    result: Result<(Response, ImportOutcome), ApiError>,
) -> Response {
    let (outcome, response) = match result {
        Ok((response, outcome)) => (outcome, Ok(response)),
        Err(error) => {
            let outcome = match refusal(&error) {
                Refusal::Unauthorized => ImportOutcome::Unauthorized,
                Refusal::Throttled => ImportOutcome::Throttled,
                Refusal::Busy => ImportOutcome::Busy,
                Refusal::Refused => ImportOutcome::Refused,
                Refusal::Error => ImportOutcome::Error,
            };
            (outcome, Err(error))
        }
    };
    state.metrics.import(outcome);
    logged(account, action, outcome.label(), response.as_ref().err());
    response.unwrap_or_else(IntoResponse::into_response)
}

/// One `info` line per decision: the fixed reason, never the request.
fn logged(account: &ServiceAccount, action: &str, outcome: &str, refused: Option<&ApiError>) {
    tracing::info!(
        target: "strongroom::service",
        action,
        outcome,
        account = %account.name,
        reason = %reason(refused),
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
const fn reason(refused: Option<&ApiError>) -> &'static str {
    match refused {
        Some(ApiError::Rejected(_, message)) => message,
        Some(ApiError::Conflict(code)) => code,
        Some(ApiError::InvalidPassword(reason)) => reason.code(),
        Some(ApiError::Throttled(limiter, _)) => limiter.message(),
        _ => "-",
    }
}

#[cfg(test)]
mod tests;
