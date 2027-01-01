//! The service API, for the application's server only.
//!
//! Registration and its cancellation, verification and recovery links,
//! account control (suspension, reinstatement, session revocation), imports,
//! the event feed, and delegated grants (see [`delegation`]) of each namespace
//! with a service key.
//!
//! It is served on its own listener (`server.service_listen`), never on the
//! public one. Every request carries the namespace's key in
//! `X-Strongroom-Service-Key`; one that carries `Origin` or any `Sec-Fetch-*`
//! header came from a browser and is refused before the key is looked at.

use std::borrow::Cow;
use std::convert::Infallible;
use std::sync::Arc;

use crate::Db;
use jiff::Timestamp;
use rama::Service;
use rama::http::header;
use rama::http::service::web::Router;
use rama::http::service::web::response::IntoResponse;
use rama::http::{HeaderMap, Request, Response, StatusCode};
use rama::net::uri::QueryRef;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use strongroom_core::auth::account_control::{
    Closure, LiveSession, Reinstatement, Suspension, change_username, close_account, list_sessions,
    reinstate_account, revoke_session_family, revoke_user_sessions, suspend_account,
};
use strongroom_core::auth::device::{Device, list_devices, rename_device, revoke_device};
use strongroom_core::auth::events::{Event, EventCursor, EventLimit, list_events};
use strongroom_core::auth::passkey::{self, RegisteredPasskey};
use strongroom_core::auth::provision::{ImportFields, ProvisionRequest, provision_password};
use strongroom_core::auth::recovery::{RecoveryIssue, issue_recovery};
use strongroom_core::auth::registration::{
    RegistrationReceipt, RegistrationRequest, cancel_registration, register, register_username,
};
use strongroom_core::auth::replacement::{
    PasswordReplacement, ReplacementFields, ReplacementOutcome, replace_password,
};
use strongroom_core::auth::service_key::ServiceKeyDigest;
use strongroom_core::auth::session::SessionScope;
use strongroom_core::auth::verification::{Issue, issue_verification};
use strongroom_core::config::{
    Config, PasswordPolicy, RecoveryTtl, RegisterKinds, ServiceKeys, VerificationTtl,
};
use tokio::net::TcpListener;
use uuid::Uuid;

use crate::metrics::{
    AccountControlOutcome, CancelOutcome, DelegationOutcome, ImportOutcome, IssueOutcome, Metrics,
    Outcome, RecoveryIssueOutcome, RegistrationOutcome,
};
use crate::public::admission::{
    IssueAdmission, Limiter, RecoveryIssueAdmission, RegistrationAdmission, RouteBudget,
    identity_key,
};
use crate::public::response::{ApiError, json};
use crate::public::{decode, read_body};
use crate::{Limits, ServeError, WeakScope};

/// The header a service request authenticates with.
pub const SERVICE_KEY_HEADER: &str = "x-strongroom-service-key";

/// Immutable state shared by every service handler.
#[derive(Debug)]
pub struct ServiceState {
    db: Db,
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
    /// Attested authenticator models the namespace accepts, by AAGUID.
    models: std::collections::BTreeMap<Uuid, Box<str>>,
    key: ServiceKeyDigest,
    register: bool,
    register_kinds: RegisterKinds,
    import: bool,
    verification_ttl: VerificationTtl,
    recovery_ttl: RecoveryTtl,
    registration: RegistrationAdmission,
    issue: IssueAdmission,
    recovery: RecoveryIssueAdmission,
    cancel: RouteBudget,
    feed: RouteBudget,
    control: RouteBudget,
    imports: RouteBudget,
    /// `[accounts.<name>.delegation]`: the delegation routes and their budgets.
    delegation: Option<delegation::Delegation>,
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
        db: impl Into<Db>,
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
                    models: account
                        .webauthn
                        .iter()
                        .flat_map(|passkeys| &passkeys.authenticators)
                        .map(|model| (model.aaguid, model.name.as_str().into()))
                        .collect(),
                    key,
                    register: account.register,
                    register_kinds: account.register_kinds,
                    import: account.import,
                    verification_ttl: account.verification_ttl_hours,
                    recovery_ttl: account.recovery_ttl_minutes,
                    registration: RegistrationAdmission::new(config.registration_limits),
                    issue: IssueAdmission::new(config.verification_issue_limits),
                    recovery: RecoveryIssueAdmission::new(config.recovery_issue_limits),
                    cancel: RouteBudget::new(
                        Limiter::CancelGlobal,
                        config.registration_cancel_limits.global(),
                    ),
                    feed: RouteBudget::new(Limiter::FeedGlobal, config.event_feed_limits.global()),
                    control: RouteBudget::new(
                        Limiter::AccountControlGlobal,
                        config.account_control_limits.global(),
                    ),
                    imports: RouteBudget::new(Limiter::ImportGlobal, config.import_limits.global()),
                    delegation: account
                        .delegation
                        .as_ref()
                        .map(|policy| delegation::Delegation::new(policy, config)),
                })
            })
            .collect::<Result<_, _>>()?;
        Ok(Self { db: db.into(), accounts, passwords: config.passwords, metrics })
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
            .with_post(format!("{}/closures", routes.prefix), endpoint(Action::Close))
            .with_post(format!("{}/usernames", routes.prefix), endpoint(Action::Rename))
            .with_get(format!("{}/sessions", routes.prefix), endpoint(Action::Sessions))
            .with_post(
                format!("{}/sessions/revocations", routes.prefix),
                endpoint(Action::RevokeSession),
            )
            .with_get(format!("{}/devices", routes.prefix), endpoint(Action::Devices))
            .with_get(format!("{}/passkeys", routes.prefix), endpoint(Action::Passkeys))
            .with_post(format!("{}/devices/labels", routes.prefix), endpoint(Action::LabelDevice))
            .with_post(
                format!("{}/devices/revocations", routes.prefix),
                endpoint(Action::RevokeDevice),
            )
            .with_get(format!("{}/events", routes.prefix), endpoint(Action::Events));
        if routes.delegation.is_some() {
            for (get, path, route) in delegation::Route::ALL {
                let path = format!("{}/delegation{path}", routes.prefix);
                let endpoint = endpoint(Action::Delegation(route));
                router = if get {
                    router.with_get(path, endpoint)
                } else {
                    router.with_post(path, endpoint)
                };
            }
        }
    }
    router
}

/// Serves [`router`] on `listener` until `scope` is cancelled, then drains.
///
/// # Errors
///
/// Returns [`ServeError`] when the listener fails.
pub async fn serve(
    listener: TcpListener,
    state: ServiceState,
    limits: Limits,
    scope: WeakScope,
) -> Result<(), ServeError> {
    let metrics = Arc::clone(&state.metrics);
    crate::serve(listener, crate::service(router(state)), limits, scope, metrics).await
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
    Close,
    Rename,
    Sessions,
    RevokeSession,
    Devices,
    Passkeys,
    LabelDevice,
    RevokeDevice,
    Import,
    ReplacePassword,
    Delegation(delegation::Route),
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
                let created = |response: Response| {
                    let outcome = if response.status() == StatusCode::CREATED {
                        RegistrationOutcome::Created
                    } else {
                        RegistrationOutcome::Replayed
                    };
                    (response, outcome)
                };
                record(state, account, "registration", result.map(created))
            }
            Action::Cancel => {
                let result = after(authorized, cancellation(state, account, req)).await;
                record(state, account, "cancel", result.map(|r| (r, CancelOutcome::Cancelled)))
            }
            Action::Issue => {
                let result = after(authorized, verification(state, account, req)).await;
                record(state, account, "verification", result.map(|r| (r, IssueOutcome::Issued)))
            }
            Action::Recover => {
                let result = after(authorized, recovery(state, account, req)).await;
                let issued = |r| (r, RecoveryIssueOutcome::Issued);
                record(state, account, "recovery", result.map(issued))
            }
            Action::Events => after(authorized, events(state, account, &req))
                .await
                .unwrap_or_else(IntoResponse::into_response),
            Action::Suspend => {
                let result = after(authorized, suspension(state, account, req)).await;
                record(state, account, "suspension", result)
            }
            Action::Reinstate => {
                let result = after(authorized, reinstatement(state, account, req)).await;
                record(state, account, "reinstatement", result)
            }
            Action::Revoke => {
                let result = after(authorized, revocation(state, account, req)).await;
                record(state, account, "revocation", result)
            }
            Action::Close => {
                let result = after(authorized, closure(state, account, req)).await;
                record(state, account, "closure", result)
            }
            Action::Rename => {
                let result = after(authorized, rename(state, account, req)).await;
                record(state, account, "username_change", result)
            }
            Action::Sessions => after(authorized, sessions(state, account, &req))
                .await
                .unwrap_or_else(IntoResponse::into_response),
            Action::RevokeSession => {
                let result = after(authorized, session_revocation(state, account, req)).await;
                record(state, account, "session_revocation", result)
            }
            Action::Devices => after(authorized, devices(state, account, &req))
                .await
                .unwrap_or_else(IntoResponse::into_response),
            Action::Passkeys => after(authorized, passkeys(state, account, &req))
                .await
                .unwrap_or_else(IntoResponse::into_response),
            Action::LabelDevice => {
                let result = after(authorized, device_label(state, account, req)).await;
                record(state, account, "device_label", result)
            }
            Action::RevokeDevice => {
                let result = after(authorized, device_revocation(state, account, req)).await;
                record(state, account, "device_revocation", result)
            }
            Action::Import => {
                let result = after(authorized, import(state, account, req)).await;
                record(state, account, "import", result)
            }
            Action::ReplacePassword => {
                let result = after(authorized, replacement(state, account, req)).await;
                record(state, account, "password_replacement", result)
            }
            Action::Delegation(route) => {
                delegation::serve(state, account, route, authorized, req).await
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
/// `password` may be omitted or `null`: the principal then has no password
/// credential until a recovery link sets one. `""` is a password, and refused.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegistrationBody<'a> {
    #[serde(borrow)]
    external_id: Cow<'a, str>,
    #[serde(borrow)]
    identity_kind: Cow<'a, str>,
    #[serde(borrow)]
    identity: Cow<'a, str>,
    #[serde(borrow, default)]
    password: Option<RegistrationPassword<'a>>,
}

// Serde's borrowing specialization applies to a direct Cow field, not Option<Cow>.
#[derive(Deserialize)]
#[serde(transparent)]
struct RegistrationPassword<'a>(#[serde(borrow)] Cow<'a, str>);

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

/// `{"user_id", "username"}`: the name to take.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UsernameBody {
    user_id: Uuid,
    username: String,
}

#[derive(Serialize)]
struct UsernameResponse {
    identity_id: Uuid,
    changed: bool,
}

/// `{"user_id", "family_id"}`: one sign-in to end.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionBody {
    user_id: Uuid,
    family_id: Uuid,
}

#[derive(Serialize)]
struct SessionRevoked {
    revoked: bool,
}

#[derive(Serialize)]
struct SessionsResponse<'a> {
    sessions: Vec<SessionItem<'a>>,
}

#[derive(Serialize)]
struct SessionItem<'a> {
    session_id: Uuid,
    family_id: Uuid,
    signed_in_at: Timestamp,
    rotated_at: Option<Timestamp>,
    expires_at: Timestamp,
    amr: &'a [String],
    #[serde(skip_serializing_if = "Option::is_none")]
    device_id: Option<Uuid>,
}

#[derive(Serialize)]
struct DevicesResponse<'a> {
    devices: Vec<DeviceItem<'a>>,
}

#[derive(Serialize)]
struct DeviceItem<'a> {
    device_id: Uuid,
    external_id: &'a str,
    label: &'a str,
    kind: &'static str,
    created_at: Timestamp,
    last_seen_at: Timestamp,
    sessions: u64,
    grants: u64,
}

impl<'a> From<&'a Device> for DeviceItem<'a> {
    fn from(device: &'a Device) -> Self {
        Self {
            device_id: device.device_id,
            external_id: &device.external_id,
            label: &device.label,
            kind: device.kind.as_str(),
            created_at: device.created_at,
            last_seen_at: device.last_seen_at,
            sessions: device.sessions,
            grants: device.grants,
        }
    }
}

#[derive(Serialize)]
struct PasskeysResponse<'a> {
    passkeys: Vec<PasskeyItem<'a>>,
}

#[derive(Serialize)]
struct PasskeyItem<'a> {
    #[serde(flatten)]
    key: &'a RegisteredPasskey,
    /// The configured name of the attested model, when it is still listed.
    model: Option<&'a str>,
}

/// `{"user_id", "device_id", "label"}`: another label for a device.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceLabelBody {
    user_id: Uuid,
    device_id: Uuid,
    label: String,
}

#[derive(Serialize)]
struct DeviceLabelled {
    changed: bool,
}

/// `{"user_id", "device_id"}`: one device to end.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceBody {
    user_id: Uuid,
    device_id: Uuid,
}

#[derive(Serialize)]
struct DeviceRevoked {
    revoked: bool,
    revoked_sessions: u64,
    revoked_grants: u64,
}

impl<'a> From<&'a LiveSession> for SessionItem<'a> {
    fn from(live: &'a LiveSession) -> Self {
        Self {
            session_id: live.session_id,
            family_id: live.family_id,
            signed_in_at: live.signed_in_at,
            rotated_at: live.rotated_at,
            expires_at: live.expires_at,
            amr: &live.amr,
            device_id: live.device_id,
        }
    }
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
    let body: RegistrationBody<'_> = decode(&bytes)?;
    // Refuse unsupported kinds before charging the per-identity budget.
    account.register_kinds.accepts(&body.identity_kind).ok_or(ApiError::INVALID_REGISTRATION)?;
    let username = body.identity_kind == strongroom_core::domain::identity::USERNAME_KIND;
    let request = RegistrationRequest {
        external_id: &body.external_id,
        identity_kind: &body.identity_kind,
        identity: &body.identity,
        password: body.password.as_ref().map(|value| value.0.as_ref()),
    };
    let identity = request.canonical_identity()?;
    let key = identity_key(
        b"strongroom:registration-admission:v1:",
        account.scope.org_id,
        &body.identity_kind,
        &identity,
    );
    let _worker = account.registration.work(&key)?;
    let receipt = if username {
        state.db.run(|db| register_username(db, account.scope, request, &state.passwords)).await?
    } else {
        state.db.run(|db| register(db, account.scope, request, &state.passwords)).await?
    };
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
    let body: CancelBody<'_> = decode(&bytes)?;
    state.db.run(|db| cancel_registration(db, account.scope, &body.external_id)).await?;
    Ok(json(StatusCode::OK, Status { status: "cancelled" }, None))
}

async fn verification(
    state: &ServiceState,
    account: &ServiceAccount,
    req: Request,
) -> Result<Response, ApiError> {
    let body: UserBody = parsed(req).await?;
    account.issue.admit(body.user_id)?;
    match state
        .db
        .run(|db| issue_verification(db, account.scope, body.user_id, account.verification_ttl))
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
    let body: RecoveryBody<'_> = decode(&bytes)?;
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
    let issued = state
        .db
        .run(|db| {
            issue_recovery(db, account.scope, &body.identity_kind, &identity, account.recovery_ttl)
        })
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
    let (outcome, body) =
        match state.db.run(|db| suspend_account(db, account.scope, body.user_id)).await? {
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
        match state.db.run(|db| reinstate_account(db, account.scope, body.user_id)).await? {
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
    let revoked_sessions =
        state.db.run(|db| revoke_user_sessions(db, account.scope, body.user_id)).await?;
    let body = RevocationResponse { revoked_sessions };
    Ok((json(StatusCode::OK, body, None), AccountControlOutcome::Revoked))
}

/// Closes a user's account in the namespace's org, for good.
async fn closure(
    state: &ServiceState,
    account: &ServiceAccount,
    req: Request,
) -> Result<(Response, AccountControlOutcome), ApiError> {
    account.control.admit()?;
    let body: UserBody = parsed(req).await?;
    let (outcome, body) =
        match state.db.run(|db| close_account(db, account.scope, body.user_id)).await? {
            Closure::Closed { revoked_sessions } => (
                AccountControlOutcome::Closed,
                SuspensionResponse { state: "Disabled", changed: true, revoked_sessions },
            ),
            Closure::AlreadyClosed => (
                AccountControlOutcome::Unchanged,
                SuspensionResponse { state: "Disabled", changed: false, revoked_sessions: 0 },
            ),
        };
    Ok((json(StatusCode::OK, body, None), outcome))
}

/// Gives a user another username; the one left behind stays reserved for them.
async fn rename(
    state: &ServiceState,
    account: &ServiceAccount,
    req: Request,
) -> Result<(Response, AccountControlOutcome), ApiError> {
    account.control.admit()?;
    let body: UsernameBody = parsed(req).await?;
    let done =
        state.db.run(|db| change_username(db, account.scope, body.user_id, &body.username)).await?;
    let outcome = if done.changed {
        AccountControlOutcome::Renamed
    } else {
        AccountControlOutcome::Unchanged
    };
    let body = UsernameResponse { identity_id: done.identity_id, changed: done.changed };
    Ok((json(StatusCode::OK, body, None), outcome))
}

/// The `?user_id=<uuid>` a listing is for: exactly that one parameter.
fn queried_user(req: &Request) -> Result<Uuid, ApiError> {
    const INVALID: ApiError = ApiError::Rejected(StatusCode::BAD_REQUEST, "invalid query");
    let query = req.uri().query().map(QueryRef::as_encoded_str);
    match query.as_deref().unwrap_or_default().split_once('=') {
        Some(("user_id", id)) => Uuid::try_parse(id).map_err(|_| INVALID),
        _ => Err(INVALID),
    }
}

/// A user's active passkeys and security keys, for a "your keys" page.
async fn passkeys(
    state: &ServiceState,
    account: &ServiceAccount,
    req: &Request,
) -> Result<Response, ApiError> {
    account.control.admit()?;
    let user_id = queried_user(req)?;
    let found = state.db.run(|db| passkey::list(db, account.scope, user_id)).await?;
    let model = |key: &RegisteredPasskey| account.models.get(&key.aaguid?).map(AsRef::as_ref);
    let passkeys = found.iter().map(|key| PasskeyItem { key, model: model(key) }).collect();
    Ok(json(StatusCode::OK, PasskeysResponse { passkeys }, None))
}

/// A user's active devices in the namespace, for a "your devices" page.
async fn devices(
    state: &ServiceState,
    account: &ServiceAccount,
    req: &Request,
) -> Result<Response, ApiError> {
    account.control.admit()?;
    let user_id = queried_user(req)?;
    let found = state.db.run(|db| list_devices(db, account.scope, user_id)).await?;
    let body = DevicesResponse { devices: found.iter().map(DeviceItem::from).collect() };
    Ok(json(StatusCode::OK, body, None))
}

/// Gives one of a user's devices another label.
async fn device_label(
    state: &ServiceState,
    account: &ServiceAccount,
    req: Request,
) -> Result<(Response, AccountControlOutcome), ApiError> {
    account.control.admit()?;
    let body: DeviceLabelBody = parsed(req).await?;
    let changed = state
        .db
        .run(|db| rename_device(db, account.scope, body.user_id, body.device_id, &body.label))
        .await?;
    let outcome =
        if changed { AccountControlOutcome::Renamed } else { AccountControlOutcome::Unchanged };
    Ok((json(StatusCode::OK, DeviceLabelled { changed }, None), outcome))
}

/// Ends one device of a user: its sessions and the grants issued to it.
async fn device_revocation(
    state: &ServiceState,
    account: &ServiceAccount,
    req: Request,
) -> Result<(Response, AccountControlOutcome), ApiError> {
    account.control.admit()?;
    let body: DeviceBody = parsed(req).await?;
    let done =
        state.db.run(|db| revoke_device(db, account.scope, body.user_id, body.device_id)).await?;
    let outcome = if done.revoked {
        AccountControlOutcome::Revoked
    } else {
        AccountControlOutcome::Unchanged
    };
    let body = DeviceRevoked {
        revoked: done.revoked,
        revoked_sessions: done.revoked_sessions,
        revoked_grants: done.revoked_grants,
    };
    Ok((json(StatusCode::OK, body, None), outcome))
}

/// A user's live sessions in the namespace, for a "where am I signed in" page.
async fn sessions(
    state: &ServiceState,
    account: &ServiceAccount,
    req: &Request,
) -> Result<Response, ApiError> {
    account.control.admit()?;
    let user_id = queried_user(req)?;
    let live = state.db.run(|db| list_sessions(db, account.scope, user_id)).await?;
    let body = SessionsResponse { sessions: live.iter().map(SessionItem::from).collect() };
    Ok(json(StatusCode::OK, body, None))
}

/// Ends one sign-in of a user in the namespace.
async fn session_revocation(
    state: &ServiceState,
    account: &ServiceAccount,
    req: Request,
) -> Result<(Response, AccountControlOutcome), ApiError> {
    account.control.admit()?;
    let body: SessionBody = parsed(req).await?;
    let revoked = state
        .db
        .run(|db| revoke_session_family(db, account.scope, body.user_id, body.family_id))
        .await?;
    let outcome =
        if revoked { AccountControlOutcome::Revoked } else { AccountControlOutcome::Unchanged };
    Ok((json(StatusCode::OK, SessionRevoked { revoked }, None), outcome))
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
    let receipt = state.db.run(|db| provision_password(db, &request, true)).await?;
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
    let (outcome, body) = match state.db.run(|db| replace_password(db, &request, true)).await? {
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
    let page = state.db.run(|db| list_events(db, account.scope, after, limit)).await?;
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
                limit = Some(page_size(value).and_then(EventLimit::new).ok_or(INVALID)?);
            }
            _ => return Err(INVALID),
        }
    }
    Ok((after, limit.unwrap_or(EventLimit::DEFAULT)))
}

/// A page size as the query spells it: decimal digits, no sign, no leading zero.
fn page_size(value: &str) -> Option<u16> {
    let canonical = value.bytes().all(|b| b.is_ascii_digit()) && !value.starts_with('0');
    value.parse().ok().filter(|_| canonical)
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

trait ServiceOutcome: Outcome {
    const UNAUTHORIZED: Self;
    const REFUSED: Self;
    const ERROR: Self;
    const THROTTLED: Self = Self::ERROR;
    const BUSY: Self = Self::ERROR;

    fn count(self, metrics: &Metrics);
}

macro_rules! service_outcomes {
    ($($ty:ident => $count:ident { $($kind:ident = $variant:ident),+ })*) => {$(
        impl ServiceOutcome for $ty {
            $(const $kind: Self = Self::$variant;)+

            fn count(self, metrics: &Metrics) {
                metrics.$count(self);
            }
        }
    )*};
}

service_outcomes! {
    RegistrationOutcome => registration {
        UNAUTHORIZED = Unauthorized, REFUSED = Refused, ERROR = Error, THROTTLED = Throttled,
        BUSY = Busy
    }
    CancelOutcome => cancel {
        UNAUTHORIZED = Unauthorized, REFUSED = Refused, ERROR = Error, BUSY = Busy
    }
    IssueOutcome => issue {
        UNAUTHORIZED = Unauthorized, REFUSED = Refused, ERROR = Error, THROTTLED = Throttled
    }
    RecoveryIssueOutcome => recovery_issue {
        UNAUTHORIZED = Unauthorized, REFUSED = Refused, ERROR = Error, THROTTLED = Throttled
    }
    AccountControlOutcome => account_control {
        UNAUTHORIZED = Unauthorized, REFUSED = Refused, ERROR = Error, THROTTLED = Throttled,
        BUSY = Busy
    }
    ImportOutcome => import {
        UNAUTHORIZED = Unauthorized, REFUSED = Refused, ERROR = Error, THROTTLED = Throttled,
        BUSY = Busy
    }
    DelegationOutcome => delegation {
        UNAUTHORIZED = Unauthorized, REFUSED = Refused, ERROR = Error, THROTTLED = Throttled,
        BUSY = Busy
    }
}

/// Counts and logs a service decision, then answers it.
fn record<O: ServiceOutcome>(
    state: &ServiceState,
    account: &ServiceAccount,
    action: &str,
    result: Result<(Response, O), ApiError>,
) -> Response {
    let (outcome, response) = match result {
        Ok((response, outcome)) => (outcome, Ok(response)),
        Err(error) => (refusal(&error).outcome(), Err(error)),
    };
    outcome.count(&state.metrics);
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

impl Refusal {
    const fn outcome<O: ServiceOutcome>(self) -> O {
        match self {
            Self::Unauthorized => O::UNAUTHORIZED,
            Self::Throttled => O::THROTTLED,
            Self::Busy => O::BUSY,
            Self::Refused => O::REFUSED,
            Self::Error => O::ERROR,
        }
    }
}

fn refusal(error: &ApiError) -> Refusal {
    match error {
        ApiError::Rejected(StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN, _) => {
            Refusal::Unauthorized
        }
        ApiError::Throttled(..) | ApiError::RetryLater(..) => Refusal::Throttled,
        ApiError::Busy | ApiError::Saturated | ApiError::Overloaded(_) | ApiError::DbDown(_) => {
            Refusal::Busy
        }
        ApiError::Rejected(..)
        | ApiError::Reasoned(..)
        | ApiError::Redirectable(..)
        | ApiError::Conflict(_)
        | ApiError::InvalidPassword(_) => Refusal::Refused,
        _ => Refusal::Error,
    }
}

/// The fixed code or message a refusal carries; `-` otherwise.
const fn reason(refused: Option<&ApiError>) -> &'static str {
    match refused {
        Some(ApiError::Rejected(_, message)) => message,
        Some(ApiError::Conflict(code) | ApiError::RetryLater(code, _)) => code,
        Some(ApiError::InvalidPassword(reason)) => reason.code(),
        Some(ApiError::Throttled(limiter, _)) => limiter.message(),
        Some(ApiError::Reasoned(_, _, reason) | ApiError::Redirectable(_, reason, _)) => reason,
        _ => "-",
    }
}

mod delegation;
mod documents;

#[cfg(test)]
mod tests;
