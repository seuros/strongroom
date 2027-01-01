//! Delegated grants on the service API: the private RPC an application's OAuth
//! adapter calls. Strongroom is the grant custodian; the application serves
//! OAuth on the wire and maps these answers to its public errors.
//!
//! Routes live under `/accounts/{name}/service/delegation` and exist only for
//! a namespace with `[accounts.<name>.delegation]`. The answers are private
//! JSON, not an RFC wire format: `invalid_grant`, `invalid_target`,
//! `invalid_scope` and `invalid_request` are `400`, `invalid_client` is `401`,
//! a quota or the refresh interval `429`, a busy store `503`. Error bodies are
//! fixed codes: never a token, a secret, or whether an account exists.

use std::time::Duration;

use jiff::Timestamp;
use rama::extensions::ExtensionsRef as _;
use rama::http::header;
use rama::http::matcher::UriParams;
use rama::http::service::web::response::IntoResponse;
use rama::http::{Request, Response, StatusCode};
use rama::net::uri::QueryRef;
use serde::{Deserialize, Serialize};
use strongroom::client_id::validate_client_id_url;
use strongroom_core::auth::delegation::{
    Admission, AuthorizationRefusal, AuthorizationRefused, AuthorizationRequest, Client,
    ClientOrigin, CodeIssue, CodeRequest, DisconnectRequest, Disconnection, Exchange,
    ExchangeRequest, GrantSummary, Introspection, IssuedGrant, ListCursor, ListLimit, Refresh,
    RefreshRequest, Registration, admit_metadata_client, check_authorization, client, disconnect,
    exchange_code, introspect, issue_code, list_grants, metadata_client, refresh_grant,
    register_client, revoke_grant, revoke_token,
};
use strongroom_core::auth::personal_token::{
    IssuedPersonalToken, PersonalTokenExtension, PersonalTokenIssue, PersonalTokenRequest,
    PersonalTokenRevocation, PersonalTokenSummary, create_personal_token, list_personal_tokens,
    renew_personal_token, revoke_personal_token, rotate_personal_token,
};
use strongroom_core::auth::session::{SessionScope, SessionToken};
use strongroom_core::config::{Config, DelegationConfig};
use uuid::Uuid;

use super::documents::{Documents, Refusal};
use super::{ServiceAccount, ServiceState, page_size, parsed_as};
use crate::fetch::Fetcher;
use crate::metrics::DelegationOutcome;
use crate::public::admission::{Limiter, RouteBudget};
use crate::public::response::{ApiError, json, private};

/// A namespace's delegation policy and its two budgets.
#[derive(Debug)]
pub(super) struct Delegation {
    policy: DelegationConfig,
    /// `POST /clients`: what the open registration endpoint forwards.
    clients: RouteBudget,
    /// Every other delegation route, together.
    requests: RouteBudget,
    /// Client metadata documents already resolved. A new one is fetched
    /// under `clients`: it admits a client, as a registration does.
    documents: Documents,
}

impl Delegation {
    pub(super) fn new(policy: &DelegationConfig, config: &Config) -> Self {
        Self {
            policy: policy.clone(),
            clients: RouteBudget::new(
                Limiter::DelegationClientGlobal,
                config.delegation_client_limits.global(),
            ),
            requests: RouteBudget::new(
                Limiter::DelegationGlobal,
                config.delegation_limits.global(),
            ),
            documents: Documents::new(Fetcher::for_service()),
        }
    }
}

/// The delegation routes, relative to `/accounts/{name}/service/delegation`.
#[derive(Clone, Copy, Debug)]
pub(super) enum Route {
    RegisterClient,
    GetClient,
    CheckAuthorization,
    IssueCode,
    Exchange,
    Refresh,
    Introspect,
    ListGrants,
    Disconnect,
    RevokeGrant,
    RevokeToken,
    CreatePersonalToken,
    ListPersonalTokens,
    RenewPersonalToken,
    RotatePersonalToken,
    RevokePersonalToken,
}

impl Route {
    /// `(method is GET, path suffix, route)` for every route.
    pub(super) const ALL: [(bool, &'static str, Self); 16] = [
        (false, "/clients", Self::RegisterClient),
        (true, "/clients/{client_id}", Self::GetClient),
        (false, "/authorizations/check", Self::CheckAuthorization),
        (false, "/codes", Self::IssueCode),
        (false, "/exchanges", Self::Exchange),
        (false, "/refreshes", Self::Refresh),
        (false, "/introspections", Self::Introspect),
        (true, "/grants", Self::ListGrants),
        (false, "/revocations", Self::Disconnect),
        (false, "/grants/revocations", Self::RevokeGrant),
        (false, "/token-revocations", Self::RevokeToken),
        (false, "/personal-tokens", Self::CreatePersonalToken),
        (true, "/personal-tokens", Self::ListPersonalTokens),
        (false, "/personal-tokens/renewals", Self::RenewPersonalToken),
        (false, "/personal-tokens/rotations", Self::RotatePersonalToken),
        (false, "/personal-tokens/revocations", Self::RevokePersonalToken),
    ];

    const fn action(self) -> &'static str {
        match self {
            Self::RegisterClient => "delegation_client_registration",
            Self::GetClient => "delegation_client",
            Self::CheckAuthorization => "delegation_authorization_check",
            Self::IssueCode => "delegation_code",
            Self::Exchange => "delegation_exchange",
            Self::Refresh => "delegation_refresh",
            Self::Introspect => "delegation_introspection",
            Self::ListGrants => "delegation_grants",
            Self::Disconnect => "delegation_disconnect",
            Self::RevokeGrant => "delegation_grant_revocation",
            Self::RevokeToken => "delegation_token_revocation",
            Self::CreatePersonalToken => "personal_token_creation",
            Self::ListPersonalTokens => "personal_tokens",
            Self::RenewPersonalToken => "personal_token_renewal",
            Self::RotatePersonalToken => "personal_token_rotation",
            Self::RevokePersonalToken => "personal_token_revocation",
        }
    }
}

const INVALID_REQUEST: ApiError = ApiError::Rejected(StatusCode::BAD_REQUEST, "invalid_request");
const INVALID_GRANT: ApiError = ApiError::Rejected(StatusCode::BAD_REQUEST, "invalid_grant");
const INVALID_TARGET: ApiError = ApiError::Rejected(StatusCode::BAD_REQUEST, "invalid_target");
const INVALID_DEVICE: ApiError = ApiError::Rejected(StatusCode::BAD_REQUEST, "invalid_device");
const INVALID_SCOPE: ApiError = ApiError::Rejected(StatusCode::BAD_REQUEST, "invalid_scope");
const INVALID_CLIENT: ApiError = ApiError::Rejected(StatusCode::UNAUTHORIZED, "invalid_client");
const UNKNOWN_CLIENT: ApiError =
    ApiError::Reasoned(StatusCode::BAD_REQUEST, "invalid_request", "unknown_client");
/// A client metadata document could not be fetched, or does not describe the
/// client. Never redirectable: an adapter shows a local error page.
const METADATA_UNAVAILABLE: ApiError =
    ApiError::Reasoned(StatusCode::BAD_REQUEST, "invalid_request", "client_metadata_unavailable");
const METADATA_INVALID: ApiError =
    ApiError::Reasoned(StatusCode::BAD_REQUEST, "invalid_request", "client_metadata_invalid");
const INVALID_SESSION: ApiError = ApiError::Rejected(StatusCode::UNAUTHORIZED, "invalid_session");
const NOT_FOUND: ApiError = ApiError::Rejected(StatusCode::NOT_FOUND, "not_found");
const REGISTRATION_CLOSED: ApiError =
    ApiError::Rejected(StatusCode::FORBIDDEN, "registration_closed");
/// The app's provisional or total client budget is full; existing clients
/// keep working. A minute is a hint, not a promise.
const CLIENT_QUOTA: ApiError =
    ApiError::RetryLater("client_quota_exceeded", Duration::from_secs(60));

/// Answers one delegation route: the key first, then the namespace's budget,
/// then the work; counted and logged like every service decision.
pub(super) async fn serve(
    state: &ServiceState,
    account: &ServiceAccount,
    route: Route,
    authorized: Result<(), ApiError>,
    req: Request,
) -> Response {
    let result = async {
        authorized?;
        let delegation = account.delegation.as_ref().ok_or(NOT_FOUND)?;
        let budget = if matches!(route, Route::RegisterClient) {
            &delegation.clients
        } else {
            &delegation.requests
        };
        budget.admit()?;
        answer(state, account, delegation, route, req).await
    }
    .await;
    super::record(state, account, route.action(), result.map(|r| (r, DelegationOutcome::Answered)))
}

/// What every delegation handler works with.
#[derive(Clone, Copy)]
struct Context<'a> {
    db: &'a crate::Db,
    scope: SessionScope,
    policy: &'a DelegationConfig,
    delegation: &'a Delegation,
}

async fn answer(
    state: &ServiceState,
    account: &ServiceAccount,
    delegation: &Delegation,
    route: Route,
    req: Request,
) -> Result<Response, ApiError> {
    let ctx =
        Context { db: &state.db, scope: account.scope, policy: &delegation.policy, delegation };
    match route {
        Route::RegisterClient | Route::GetClient | Route::CheckAuthorization => {
            clients(ctx, route, req).await
        }
        Route::IssueCode | Route::Exchange | Route::Refresh | Route::RevokeToken => {
            tokens(ctx, route, req).await
        }
        Route::Introspect | Route::ListGrants | Route::Disconnect | Route::RevokeGrant => {
            members(ctx, route, req).await
        }
        Route::CreatePersonalToken
        | Route::ListPersonalTokens
        | Route::RenewPersonalToken
        | Route::RotatePersonalToken
        | Route::RevokePersonalToken => personal(ctx, route, req).await,
    }
}

/// Client registration, lookup and the authorization check.
async fn clients(ctx: Context<'_>, route: Route, req: Request) -> Result<Response, ApiError> {
    let Context { db, scope, policy, .. } = ctx;
    match route {
        Route::RegisterClient => {
            // Any `origin` (or other RFC 7591 metadata) in the body is ignored:
            // this route only ever registers a dynamic client.
            let body: ClientBody = parsed_as(req, INVALID_REQUEST).await?;
            let registered = db
                .run(|pool| {
                    register_client(
                        pool,
                        scope,
                        policy,
                        ClientOrigin::Dynamic,
                        &body.name,
                        &body.redirect_uris,
                    )
                })
                .await?;
            match registered {
                Registration::Registered(client) => {
                    let body = ClientResponse::from(&client);
                    Ok(json(StatusCode::CREATED, RegisteredClient::from(body), None))
                }
                Registration::QuotaExceeded => Err(CLIENT_QUOTA),
                Registration::Closed => Err(REGISTRATION_CLOSED),
            }
        }
        Route::GetClient => {
            let client_id = req
                .extensions()
                .get_ref::<UriParams>()
                .and_then(|params| params.get("client_id"))
                .and_then(|id| Uuid::try_parse(id).ok())
                .ok_or(NOT_FOUND)?;
            let found = db.run(|pool| client(pool, scope, client_id)).await?.ok_or(NOT_FOUND)?;
            Ok(json(StatusCode::OK, ClientResponse::from(&found), None))
        }
        Route::CheckAuthorization => {
            let body: CheckBody = parsed_as(req, INVALID_REQUEST).await?;
            // A malformed client ID is an unknown client: never redirectable.
            let client_id = match client_id(&body.client_id) {
                Some(client_id) => client_id,
                None => document_client(ctx, &body.client_id).await?,
            };
            // Every resource given goes to the check, which validates the
            // client and its redirect URI before it counts them.
            let resources = body.resource.as_slice();
            let request = AuthorizationRequest {
                client_id,
                response_type: &body.response_type,
                redirect_uri: &body.redirect_uri,
                resources: &resources,
                code_challenge: &body.code_challenge,
                code_challenge_method: &body.code_challenge_method,
                scope: &body.scope,
            };
            match db.run(|pool| check_authorization(pool, scope, policy, request)).await? {
                Ok(approval) => Ok(json(
                    StatusCode::OK,
                    Approval {
                        redirect_uri: &approval.redirect_uri,
                        client_name: &approval.client_name,
                        client_origin: approval.client_origin.as_str(),
                    },
                    None,
                )),
                Err(refused) => {
                    // The document's client is gone (pruned, or retired since):
                    // what was remembered about its URL is stale.
                    if refused.refusal == AuthorizationRefusal::UnknownClient {
                        ctx.delegation.documents.forget(&body.client_id);
                    }
                    Err(authorization_refusal(refused))
                }
            }
        }
        _ => Err(NOT_FOUND),
    }
}

/// The client a URL-form identifier names at the authorization endpoint,
/// fetching and admitting its metadata document when it is not fresh.
///
/// Every refusal is local, never redirectable: nothing about the client is
/// established yet. The namespace must accept documents and the identifier
/// must be one under the shared rules, or the client is simply unknown.
async fn document_client(ctx: Context<'_>, raw: &str) -> Result<Uuid, ApiError> {
    let Context { db, scope, policy, delegation } = ctx;
    if !policy.client_id_metadata_documents || validate_client_id_url(raw).is_err() {
        return Err(UNKNOWN_CLIENT);
    }
    if let Some(client) = delegation.documents.known(raw) {
        return Ok(client);
    }
    // A fetch admits a client, as a registration does: the same budget.
    delegation.clients.admit()?;
    let (metadata, fresh) = delegation.documents.fetch(raw).await.map_err(|refusal| {
        let (reason, code) = match refusal {
            Refusal::Unavailable(error) => (METADATA_UNAVAILABLE, error.to_string()),
            Refusal::Invalid(error) => (METADATA_INVALID, error.code().to_owned()),
        };
        tracing::info!(reason = code, "client metadata document refused");
        reason
    })?;
    let admitted = db
        .run(|pool| {
            admit_metadata_client(
                pool,
                scope,
                policy,
                raw,
                &metadata.client_name,
                &metadata.redirect_uris,
            )
        })
        .await?;
    match admitted {
        Admission::Admitted(client) => {
            delegation.documents.remember(raw, client, fresh);
            Ok(client)
        }
        Admission::QuotaExceeded => Err(CLIENT_QUOTA),
        Admission::Retired | Admission::Closed => Err(UNKNOWN_CLIENT),
    }
}

/// The client a wire `client_id` names where nothing may be fetched: a
/// registered client's UUID, or the client a URL was admitted as.
async fn known_client(ctx: Context<'_>, raw: &str) -> Result<Option<Uuid>, ApiError> {
    if let Some(client) = client_id(raw) {
        return Ok(Some(client));
    }
    if !ctx.policy.client_id_metadata_documents || validate_client_id_url(raw).is_err() {
        return Ok(None);
    }
    let scope = ctx.scope;
    ctx.db.run(|pool| metadata_client(pool, scope, raw)).await
}

/// Codes, and the grants they and refresh tokens issue.
async fn tokens(ctx: Context<'_>, route: Route, req: Request) -> Result<Response, ApiError> {
    let Context { db, scope, policy, .. } = ctx;
    match route {
        Route::IssueCode => {
            let body: CodeBody = parsed_as(req, INVALID_REQUEST).await?;
            let session = session(&body.session_token)?;
            let client_id = known_client(ctx, &body.client_id).await?.ok_or(INVALID_CLIENT)?;
            let request = CodeRequest {
                session: &session,
                client_id,
                redirect_uri: &body.redirect_uri,
                resource: body.resource.one()?,
                code_challenge: &body.code_challenge,
                approved_scope: &body.approved_scope,
                client_device_id: body.client_device_id,
            };
            match db.run(|pool| issue_code(pool, scope, policy, request)).await? {
                CodeIssue::Issued(issued) => {
                    let code = issued.code.expose();
                    let body = CodeResponse { code: &code, expires_at: issued.expires_at };
                    Ok(json(StatusCode::CREATED, body, None))
                }
                CodeIssue::InvalidSession => Err(INVALID_SESSION),
                CodeIssue::InvalidClient => Err(INVALID_CLIENT),
                CodeIssue::InvalidTarget => Err(INVALID_TARGET),
                CodeIssue::InvalidDevice => Err(INVALID_DEVICE),
            }
        }
        Route::Exchange => {
            let body: ExchangeBody = parsed_as(req, INVALID_REQUEST).await?;
            let resources = body.resource.as_slice();
            let request = ExchangeRequest {
                client_id: known_client(ctx, &body.client_id).await?.ok_or(INVALID_CLIENT)?,
                code: &body.code,
                code_verifier: &body.code_verifier,
                redirect_uri: body.redirect_uri.as_deref(),
                resources: &resources,
            };
            match db.run(|pool| exchange_code(pool, scope, policy, request)).await? {
                Exchange::Issued(grant) => Ok(granted(&grant)),
                Exchange::InvalidGrant => Err(INVALID_GRANT),
                Exchange::InvalidTarget => Err(INVALID_TARGET),
            }
        }
        Route::Refresh => {
            let body: RefreshBody = parsed_as(req, INVALID_REQUEST).await?;
            let resources = body.resource.as_slice();
            let request = RefreshRequest {
                client_id: known_client(ctx, &body.client_id).await?.ok_or(INVALID_CLIENT)?,
                refresh_token: &body.refresh_token,
                scope: body.scope.as_deref(),
                resources: &resources,
            };
            match db.run(|pool| refresh_grant(pool, scope, policy, request)).await? {
                Refresh::Issued(grant) => Ok(granted(&grant)),
                Refresh::InvalidGrant => Err(INVALID_GRANT),
                Refresh::InvalidTarget => Err(INVALID_TARGET),
                Refresh::InvalidScope => Err(INVALID_SCOPE),
                Refresh::TooSoon(wait) => Err(ApiError::RetryLater("refresh_too_soon", wait)),
            }
        }
        Route::RevokeToken => {
            let body: TokenRevocationBody = parsed_as(req, INVALID_REQUEST).await?;
            // An unknown client is answered as an unknown token is: nothing
            // ended, and nothing is disclosed.
            let revoked = match known_client(ctx, &body.client_id).await? {
                Some(client) => {
                    db.run(|pool| revoke_token(pool, scope, client, &body.token)).await?
                }
                None => false,
            };
            Ok(json(StatusCode::OK, TokenRevoked { revoked }, None))
        }
        _ => Err(NOT_FOUND),
    }
}

/// Introspection, a member's grants, and disconnects.
async fn members(ctx: Context<'_>, route: Route, req: Request) -> Result<Response, ApiError> {
    let Context { db, scope, policy, .. } = ctx;
    match route {
        Route::Introspect => {
            let body: IntrospectionBody = parsed_as(req, INVALID_REQUEST).await?;
            let resource = body.resource.one()?;
            let found = db
                .run(|pool| introspect(pool, scope, policy, &body.access_token, resource))
                .await?;
            Ok(json(StatusCode::OK, IntrospectionResponse::from(found), None))
        }
        Route::ListGrants => {
            let (user_id, after, limit) = list_query(&req)?;
            let page = db.run(|pool| list_grants(pool, scope, user_id, after, limit)).await?;
            let body = Listed {
                grants: Some(page.items.iter().map(GrantItem::from).collect()),
                personal_tokens: None,
                next_cursor: page.next.map(|cursor| cursor.encode()),
            };
            Ok(json(StatusCode::OK, body, None))
        }
        Route::Disconnect => {
            let body: DisconnectBody = parsed_as(req, INVALID_REQUEST).await?;
            let request = DisconnectRequest {
                operation_id: body.operation,
                user_id: body.user,
                client_id: body.client,
            };
            match db.run(|pool| disconnect(pool, scope, request)).await? {
                Disconnection::Done { revoked_grants, .. } => {
                    Ok(json(StatusCode::OK, Disconnected { revoked_grants }, None))
                }
                Disconnection::Conflict => Err(ApiError::Conflict("operation_conflict")),
            }
        }
        Route::RevokeGrant => {
            let body: GrantRevocationBody = parsed_as(req, INVALID_REQUEST).await?;
            let revoked =
                db.run(|pool| revoke_grant(pool, scope, body.user_id, body.grant_id)).await?;
            Ok(json(StatusCode::OK, TokenRevoked { revoked }, None))
        }
        _ => Err(NOT_FOUND),
    }
}

/// Personal access tokens.
async fn personal(ctx: Context<'_>, route: Route, req: Request) -> Result<Response, ApiError> {
    let Context { db, scope, policy, .. } = ctx;
    match route {
        Route::CreatePersonalToken => {
            let body: PersonalTokenBody = parsed_as(req, INVALID_REQUEST).await?;
            let session = session(&body.session_token)?;
            let request = PersonalTokenRequest {
                session: &session,
                name: &body.name,
                resource: body.resource.one()?,
                scope: &body.scope,
            };
            match db.run(|pool| create_personal_token(pool, scope, policy, request)).await? {
                PersonalTokenIssue::Issued(issued) => {
                    Ok(personal_token(StatusCode::CREATED, &issued))
                }
                PersonalTokenIssue::InvalidSession => Err(INVALID_SESSION),
                PersonalTokenIssue::InvalidTarget => Err(INVALID_TARGET),
                PersonalTokenIssue::LimitReached => Err(ApiError::Conflict("personal_token_limit")),
            }
        }
        Route::ListPersonalTokens => {
            let (user_id, after, limit) = list_query(&req)?;
            let page =
                db.run(|pool| list_personal_tokens(pool, scope, user_id, after, limit)).await?;
            let body = Listed {
                grants: None,
                personal_tokens: Some(page.items.iter().map(PersonalTokenItem::from).collect()),
                next_cursor: page.next.map(|cursor| cursor.encode()),
            };
            Ok(json(StatusCode::OK, body, None))
        }
        Route::RenewPersonalToken | Route::RotatePersonalToken => {
            let body: TokenActionBody = parsed_as(req, INVALID_REQUEST).await?;
            let session = session(&body.session_token)?;
            let extended = if matches!(route, Route::RenewPersonalToken) {
                db.run(|pool| renew_personal_token(pool, scope, policy, &session, body.token_id))
                    .await?
            } else {
                db.run(|pool| rotate_personal_token(pool, scope, policy, &session, body.token_id))
                    .await?
            };
            match extended {
                PersonalTokenExtension::Renewed { expires_at } => {
                    Ok(json(StatusCode::OK, Renewed { expires_at }, None))
                }
                PersonalTokenExtension::Rotated(issued) => {
                    Ok(personal_token(StatusCode::OK, &issued))
                }
                PersonalTokenExtension::NotFound => Err(NOT_FOUND),
                PersonalTokenExtension::InvalidSession => Err(INVALID_SESSION),
            }
        }
        Route::RevokePersonalToken => {
            let body: TokenActionBody = parsed_as(req, INVALID_REQUEST).await?;
            let session = session(&body.session_token)?;
            match db.run(|pool| revoke_personal_token(pool, scope, &session, body.token_id)).await?
            {
                PersonalTokenRevocation::Revoked | PersonalTokenRevocation::NotActive => {
                    Ok(no_content())
                }
                PersonalTokenRevocation::InvalidSession => Err(INVALID_SESSION),
            }
        }
        _ => Err(NOT_FOUND),
    }
}

/// A registered client's ID as the wire carries it: a UUID.
fn client_id(raw: &str) -> Option<Uuid> {
    Uuid::try_parse(raw).ok()
}

/// The member's session token; a malformed one is an invalid session.
fn session(raw: &str) -> Result<SessionToken, ApiError> {
    raw.parse().map_err(|_| INVALID_SESSION)
}

/// `user_id=<uuid>` once, and optionally `limit=<1..=200>` and
/// `cursor=<opaque>` once each; nothing else, nothing percent-encoded.
fn list_query(req: &Request) -> Result<(Uuid, Option<ListCursor>, ListLimit), ApiError> {
    const INVALID: ApiError = ApiError::Rejected(StatusCode::BAD_REQUEST, "invalid query");
    let query = req.uri().query().map(QueryRef::as_encoded_str);
    let (mut user, mut cursor, mut limit) = (None, None, None);
    for pair in query.as_deref().unwrap_or_default().split('&').filter(|pair| !pair.is_empty()) {
        match pair.split_once('=').ok_or(INVALID)? {
            ("user_id", id) if user.is_none() => {
                user = Some(Uuid::try_parse(id).map_err(|_| INVALID)?);
            }
            ("cursor", wire) if cursor.is_none() => {
                cursor = Some(wire.parse::<ListCursor>().map_err(|_| INVALID)?);
            }
            ("limit", value) if limit.is_none() => {
                limit = Some(page_size(value).and_then(ListLimit::new).ok_or(INVALID)?);
            }
            _ => return Err(INVALID),
        }
    }
    Ok((user.ok_or(INVALID)?, cursor, limit.unwrap_or(ListLimit::DEFAULT)))
}

/// A refusal is redirectable only with the concrete URI Strongroom matched
/// against the client's registration, which it then carries; an unknown
/// client or an unmatched redirect URI carries none.
fn authorization_refusal(refused: AuthorizationRefused) -> ApiError {
    let (error, reason) = match refused.refusal {
        AuthorizationRefusal::UnsupportedResponseType => {
            ("invalid_request", "unsupported_response_type")
        }
        AuthorizationRefusal::InvalidChallenge => ("invalid_request", "invalid_challenge"),
        AuthorizationRefusal::MissingResource => ("invalid_request", "missing_resource"),
        AuthorizationRefusal::SeveralResources => ("invalid_target", "several_resources"),
        AuthorizationRefusal::UnlistedResource => ("invalid_target", "unlisted_resource"),
        AuthorizationRefusal::InvalidScope => ("invalid_request", "invalid_scope"),
        AuthorizationRefusal::UnknownClient => ("invalid_request", "unknown_client"),
        AuthorizationRefusal::RedirectMismatch => ("invalid_request", "redirect_mismatch"),
    };
    refused.redirect_uri.map_or_else(
        || ApiError::Reasoned(StatusCode::BAD_REQUEST, error, reason),
        |redirect_uri| ApiError::Redirectable(error, reason, redirect_uri.into()),
    )
}

/// The grant's fresh secrets: `Cache-Control: no-store`, like every answer.
fn granted(grant: &IssuedGrant) -> Response {
    let access = grant.access_token.expose();
    let refresh = grant.refresh_token.expose();
    let body = GrantResponse {
        grant_id: grant.grant_id,
        access_token: &access,
        access_expires_at: grant.access_expires_at,
        refresh_token: &refresh,
        refresh_expires_at: grant.refresh_expires_at,
        resource: &grant.resource,
        scope: &grant.scope,
    };
    json(StatusCode::OK, body, None)
}

/// A personal token's secret, shown this once.
fn personal_token(status: StatusCode, issued: &IssuedPersonalToken) -> Response {
    let token = issued.token.expose();
    let body = PersonalTokenResponse {
        token_id: issued.token_id,
        token: &token,
        expires_at: issued.expires_at,
    };
    json(status, body, None)
}

fn no_content() -> Response {
    let mut response = StatusCode::NO_CONTENT.into_response();
    private(response.headers_mut());
    response.headers_mut().remove(header::CONTENT_TYPE);
    response
}

/// The `resource` field of every route: a string, or an array of strings, as
/// the adapter collected the parameter. Absent or `null` is none.
#[derive(Deserialize, Default)]
#[serde(untagged)]
enum Resources {
    #[default]
    None,
    One(String),
    Many(Vec<String>),
}

/// How a `resource` field that must name exactly one resource did not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cardinality {
    None,
    Several,
}

impl From<Cardinality> for ApiError {
    fn from(cardinality: Cardinality) -> Self {
        match cardinality {
            Cardinality::None => INVALID_REQUEST,
            Cardinality::Several => INVALID_TARGET,
        }
    }
}

impl Resources {
    /// The one resource a route needs: none is `invalid_request`, several
    /// `invalid_target`, whichever form the field took.
    fn one(&self) -> Result<&str, Cardinality> {
        match self.as_slice().as_slice() {
            [resource] => Ok(resource),
            [] => Err(Cardinality::None),
            _ => Err(Cardinality::Several),
        }
    }

    fn as_slice(&self) -> Vec<&str> {
        match self {
            Self::None => Vec::new(),
            Self::One(resource) => vec![resource.as_str()],
            Self::Many(resources) => resources.iter().map(String::as_str).collect(),
        }
    }
}

/// `POST /clients`. Unknown fields (an `origin`, RFC 7591 metadata) are
/// ignored, never stored.
#[derive(Deserialize)]
struct ClientBody {
    name: String,
    redirect_uris: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckBody {
    client_id: String,
    response_type: String,
    redirect_uri: String,
    #[serde(default)]
    resource: Resources,
    code_challenge: String,
    code_challenge_method: String,
    #[serde(default)]
    scope: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CodeBody {
    session_token: String,
    client_id: String,
    redirect_uri: String,
    #[serde(default)]
    resource: Resources,
    code_challenge: String,
    approved_scope: String,
    #[serde(default)]
    client_device_id: Option<Uuid>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExchangeBody {
    client_id: String,
    code: String,
    code_verifier: String,
    #[serde(default)]
    redirect_uri: Option<String>,
    #[serde(default)]
    resource: Resources,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RefreshBody {
    client_id: String,
    refresh_token: String,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    resource: Resources,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenRevocationBody {
    client_id: String,
    token: String,
}

/// Whether a live grant ended. The application's OAuth endpoint answers its
/// client `200` either way; this is for the application's own records.
#[derive(Serialize)]
struct TokenRevoked {
    revoked: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IntrospectionBody {
    access_token: String,
    #[serde(default)]
    resource: Resources,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantRevocationBody {
    user_id: Uuid,
    grant_id: Uuid,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DisconnectBody {
    #[serde(rename = "operation_id")]
    operation: Uuid,
    #[serde(rename = "user_id")]
    user: Uuid,
    #[serde(rename = "client_id")]
    client: Uuid,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PersonalTokenBody {
    session_token: String,
    name: String,
    #[serde(default)]
    resource: Resources,
    #[serde(default)]
    scope: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenActionBody {
    session_token: String,
    token_id: Uuid,
}

#[derive(Serialize)]
struct ClientResponse<'a> {
    client_id: Uuid,
    name: &'a str,
    redirect_uris: &'a [String],
    origin: &'static str,
}

impl<'a> From<&'a Client> for ClientResponse<'a> {
    fn from(client: &'a Client) -> Self {
        Self {
            client_id: client.client_id,
            name: &client.name,
            redirect_uris: &client.redirect_uris,
            origin: client.origin.as_str(),
        }
    }
}

/// The registration answer, which the spec states without `origin`.
#[derive(Serialize)]
struct RegisteredClient<'a> {
    client_id: Uuid,
    name: &'a str,
    redirect_uris: &'a [String],
}

impl<'a> From<ClientResponse<'a>> for RegisteredClient<'a> {
    fn from(client: ClientResponse<'a>) -> Self {
        Self { client_id: client.client_id, name: client.name, redirect_uris: client.redirect_uris }
    }
}

#[derive(Serialize)]
struct Approval<'a> {
    redirect_uri: &'a str,
    client_name: &'a str,
    client_origin: &'static str,
}

#[derive(Serialize)]
struct CodeResponse<'a> {
    code: &'a str,
    expires_at: Timestamp,
}

#[derive(Serialize)]
struct GrantResponse<'a> {
    grant_id: Uuid,
    access_token: &'a str,
    access_expires_at: Timestamp,
    refresh_token: &'a str,
    refresh_expires_at: Timestamp,
    resource: &'a str,
    scope: &'a str,
}

#[derive(Serialize)]
#[serde(untagged)]
enum IntrospectionResponse {
    Grant {
        active: bool,
        kind: &'static str,
        grant_id: Uuid,
        client_id: Uuid,
        user_id: Uuid,
        scope: String,
        expires_at: Timestamp,
        identity_verified: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        device_id: Option<Uuid>,
    },
    Personal {
        active: bool,
        kind: &'static str,
        token_id: Uuid,
        user_id: Uuid,
        scope: String,
        expires_at: Timestamp,
        identity_verified: bool,
    },
    Inactive {
        active: bool,
    },
}

impl From<Introspection> for IntrospectionResponse {
    fn from(found: Introspection) -> Self {
        match found {
            Introspection::Grant(grant) => Self::Grant {
                active: true,
                kind: "grant",
                grant_id: grant.grant_id,
                client_id: grant.client_id,
                user_id: grant.user_id,
                scope: grant.scope,
                expires_at: grant.expires_at,
                identity_verified: grant.identity_verified,
                device_id: grant.device_id,
            },
            Introspection::Personal(token) => Self::Personal {
                active: true,
                kind: "personal",
                token_id: token.token_id,
                user_id: token.user_id,
                scope: token.scope,
                expires_at: token.expires_at,
                identity_verified: token.identity_verified,
            },
            Introspection::Inactive => Self::Inactive { active: false },
        }
    }
}

#[derive(Serialize)]
struct GrantItem<'a> {
    grant_id: Uuid,
    client_id: Uuid,
    client_name: &'a str,
    client_origin: &'static str,
    resource: &'a str,
    approved_scope: &'a str,
    created_at: Timestamp,
    last_used_at: Option<Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    device_id: Option<Uuid>,
}

impl<'a> From<&'a GrantSummary> for GrantItem<'a> {
    fn from(grant: &'a GrantSummary) -> Self {
        Self {
            grant_id: grant.grant_id,
            client_id: grant.client_id,
            client_name: &grant.client_name,
            client_origin: grant.client_origin.as_str(),
            resource: &grant.resource,
            approved_scope: &grant.approved_scope,
            created_at: grant.created_at,
            last_used_at: grant.last_used_at,
            device_id: grant.device_id,
        }
    }
}

/// One page of a member's list: `grants` or `personal_tokens`, and the
/// cursor of the next page, `null` when nothing more remains.
#[derive(Serialize)]
struct Listed<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    grants: Option<Vec<GrantItem<'a>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    personal_tokens: Option<Vec<PersonalTokenItem<'a>>>,
    next_cursor: Option<String>,
}

#[derive(Serialize)]
struct Disconnected {
    revoked_grants: u32,
}

#[derive(Serialize)]
struct PersonalTokenResponse<'a> {
    token_id: Uuid,
    token: &'a str,
    expires_at: Timestamp,
}

#[derive(Serialize)]
struct Renewed {
    expires_at: Timestamp,
}

#[derive(Serialize)]
struct PersonalTokenItem<'a> {
    token_id: Uuid,
    name: &'a str,
    resource: &'a str,
    scope: &'a str,
    created_at: Timestamp,
    expires_at: Timestamp,
    last_used_at: Option<Timestamp>,
}

impl<'a> From<&'a PersonalTokenSummary> for PersonalTokenItem<'a> {
    fn from(token: &'a PersonalTokenSummary) -> Self {
        Self {
            token_id: token.token_id,
            name: &token.name,
            resource: &token.resource,
            scope: &token.scope,
            created_at: token.created_at,
            expires_at: token.expires_at,
            last_used_at: token.last_used_at,
        }
    }
}
