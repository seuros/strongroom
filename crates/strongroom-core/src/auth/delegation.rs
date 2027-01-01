//! Delegated grants: OAuth custody for the application.
//!
//! The application is the authorization server on the wire (discovery,
//! registration, the consent page, the token endpoint). Strongroom keeps what
//! it holds: registered clients, authorization codes, grants with their access
//! and refresh tokens (digests only), the binding of each to an account,
//! credential, identity, client and resource, PKCE verification, rotation,
//! replay and reuse detection, expiry and terminal revocation, and answers "is
//! this access token live, for this resource, and for whom?".
//!
//! Every mutation is a SQL function in the schema; this module generates the
//! secrets, applies the shared rules of the `strongroom` crate, and runs each
//! call in a `READ COMMITTED` transaction with a two-second lock timeout: a
//! lock wait past it, or a link that changed twice under a request, is
//! [`DelegationError::Busy`] (503), and the client retries the OAuth request.
//! A commit whose outcome is unknown is never retried here: retrying an
//! exchange or a refresh that did commit would trip replay or reuse detection
//! by design.

use std::time::Duration;

use jiff::Timestamp;
use sqlx::{FromRow, PgConnection, PgPool, Postgres, Transaction};
use strongroom::client_id::validate_client_id_url;
use strongroom::pkce;
use strongroom::redirect::{find_redirect_uri, validate_redirect_uri};
use strongroom::scope::validate_scope;
use strongroom::secret::{
    ACCESS_TOKEN_PREFIX, AUTHORIZATION_CODE_PREFIX, BearerKind, REFRESH_TOKEN_PREFIX, bearer_kind,
};
use thiserror::Error;
use uuid::Uuid;

use super::personal_token::{PersonalAccessToken, PersonalIntrospection, introspect_personal};
use super::secret::{Kind, link_token};
use super::session::{SessionScope, SessionToken};
use super::verification::unexpected;
use crate::config::DelegationConfig;

const CODE: Kind =
    Kind { prefix: AUTHORIZATION_CODE_PREFIX, domain: b"strongroom:delegation-code:v1:" };
const ACCESS: Kind =
    Kind { prefix: ACCESS_TOKEN_PREFIX, domain: b"strongroom:delegation-access:v1:" };
const REFRESH: Kind =
    Kind { prefix: REFRESH_TOKEN_PREFIX, domain: b"strongroom:delegation-refresh:v1:" };

/// The lock wait every delegation transaction allows before it gives up (503).
pub const LOCK_TIMEOUT: &str = "2s";

/// A client's redirect URIs, at most.
pub const MAX_REDIRECT_URIS: usize = 5;

/// A client's or personal token's name, in characters, at most.
pub const MAX_NAME_CHARS: usize = 80;

link_token! {
    /// An authorization code: redeemable once, for five minutes by default.
    /// No `Display`, `Clone` or serialization.
    pub struct AuthorizationCode;
    /// A presented string that is not an authorization code. It never echoes one.
    pub struct InvalidAuthorizationCode = "invalid authorization code";
    kind: CODE,
    generation: crate::Error::DelegationTokenGeneration,
}

link_token! {
    /// A grant's access token, checked by introspection on every request.
    /// No `Display`, `Clone` or serialization.
    pub struct AccessToken;
    /// A presented string that is not an access token. It never echoes one.
    pub struct InvalidAccessToken = "invalid access token";
    kind: ACCESS,
    generation: crate::Error::DelegationTokenGeneration,
}

link_token! {
    /// A grant's refresh token, replaced on each use. No `Display`, `Clone`
    /// or serialization.
    pub struct RefreshToken;
    /// A presented string that is not a refresh token. It never echoes one.
    pub struct InvalidRefreshToken = "invalid refresh token";
    kind: REFRESH,
    generation: crate::Error::DelegationTokenGeneration,
}

/// Why a delegation request could not be answered. Nothing was written.
#[derive(Debug, Error)]
pub enum DelegationError {
    /// A malformed field: a name, redirect URI, challenge, scope or
    /// operation ID that breaks the rules (400 `invalid_request`).
    #[error("invalid delegation request")]
    InvalidRequest,
    /// A lock wait past [`LOCK_TIMEOUT`], or a link that changed twice under
    /// the request: retry later (503).
    #[error("delegation store busy; retry")]
    Busy,
    #[error(transparent)]
    Core(#[from] crate::Error),
}

/// Lock waits, deadlocks and serialization failures: the store is busy.
fn is_busy(error: &sqlx::Error) -> bool {
    error
        .as_database_error()
        .and_then(sqlx::error::DatabaseError::code)
        .is_some_and(|code| matches!(&*code, "55P03" | "40P01" | "40001"))
}

/// Maps a query failure: busy is [`DelegationError::Busy`].
pub(super) fn db(error: sqlx::Error) -> DelegationError {
    if is_busy(&error) { DelegationError::Busy } else { DelegationError::Core(error.into()) }
}

/// A delegation transaction: `READ COMMITTED`, with the lock timeout set at
/// its outer level.
pub(super) async fn begin(pool: &PgPool) -> Result<Transaction<'_, Postgres>, DelegationError> {
    let mut tx = pool.begin_with("BEGIN ISOLATION LEVEL READ COMMITTED").await.map_err(db)?;
    sqlx::query(LOCK_TIMEOUT_SQL).execute(&mut *tx).await.map_err(db)?;
    Ok(tx)
}

const LOCK_TIMEOUT_SQL: &str = "SET LOCAL lock_timeout = '2s'";

/// A name for a client or personal token: 1 to 80 characters, none a control.
pub(super) fn valid_name(name: &str) -> bool {
    let chars = name.chars().count();
    (1..=MAX_NAME_CHARS).contains(&chars) && !name.chars().any(char::is_control)
}

/// How a client came to exist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientOrigin {
    /// RFC 7591 registration through the service API: its name is an
    /// unverified label.
    Dynamic,
    /// Added by the operator.
    Preregistered,
    /// Described by the metadata document its identifier is the URL of: its
    /// name is the document's own claim, its host is what the fetch proved.
    MetadataDocument,
}

impl ClientOrigin {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dynamic => "dynamic",
            Self::Preregistered => "preregistered",
            Self::MetadataDocument => "metadata_document",
        }
    }

    fn parse(origin: &str) -> Result<Self, DelegationError> {
        match origin {
            "dynamic" => Ok(Self::Dynamic),
            "preregistered" => Ok(Self::Preregistered),
            "metadata_document" => Ok(Self::MetadataDocument),
            other => Err(unexpected("delegated client origin", other).into()),
        }
    }
}

/// A registered client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Client {
    pub client_id: Uuid,
    pub name: String,
    pub redirect_uris: Vec<String>,
    pub origin: ClientOrigin,
    /// When the operator retired it; a retired client is denied everywhere.
    pub retired_at: Option<Timestamp>,
}

/// What a registration did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Registration {
    Registered(Client),
    /// The app's provisional or total dynamic budget is full (429). Existing
    /// clients keep working.
    QuotaExceeded,
    /// Dynamic registration is off for the namespace.
    Closed,
}

#[derive(FromRow)]
struct ClientRow {
    id: Uuid,
    name: String,
    redirect_uris: Vec<String>,
    origin: String,
    retired_at: Option<jiff_sqlx::Timestamp>,
}

impl TryFrom<ClientRow> for Client {
    type Error = DelegationError;

    fn try_from(row: ClientRow) -> Result<Self, Self::Error> {
        Ok(Self {
            client_id: row.id,
            name: row.name,
            redirect_uris: row.redirect_uris,
            origin: ClientOrigin::parse(&row.origin)?,
            retired_at: row.retired_at.map(jiff_sqlx::Timestamp::to_jiff),
        })
    }
}

const REGISTER_SQL: &str =
    "SELECT outcome, client_id FROM register_delegated_client($1, $2, $3, $4, $5, $6, $7)";

const CLIENT_SQL: &str = "\
SELECT id, name, redirect_uris, origin, retired_at FROM delegated_clients
WHERE id = $1 AND org_id = $2 AND app_id = $3";

const CLIENTS_SQL: &str = "\
SELECT id, name, redirect_uris, origin, retired_at FROM delegated_clients
WHERE org_id = $1 AND app_id = $2 ORDER BY created_at, id";

/// Registers a client in `scope`'s namespace with these redirect URIs.
///
/// A dynamic registration counts against the namespace's budgets under the
/// per-app quota lock and is [`Registration::Closed`] when
/// `dynamic_registration` is off; a preregistered one (the operator's) counts
/// against neither. One `DelegationClientRegister` event.
///
/// # Errors
///
/// [`DelegationError::InvalidRequest`] for a name of 1 to 80 characters with
/// a control character, or none, or more than five, a repeated, or a
/// rule-breaking redirect URI; [`DelegationError::Busy`] or
/// [`DelegationError::Core`] otherwise.
pub async fn register_client(
    pool: &PgPool,
    scope: SessionScope,
    policy: &DelegationConfig,
    origin: ClientOrigin,
    name: &str,
    redirect_uris: &[String],
) -> Result<Registration, DelegationError> {
    let distinct =
        redirect_uris.iter().enumerate().all(|(index, uri)| !redirect_uris[..index].contains(uri));
    (valid_name(name)
        && (1..=MAX_REDIRECT_URIS).contains(&redirect_uris.len())
        && distinct
        && redirect_uris.iter().all(|uri| validate_redirect_uri(uri).is_ok()))
    .ok_or(DelegationError::InvalidRequest)?;
    if origin == ClientOrigin::Dynamic && !policy.dynamic_registration {
        return Ok(Registration::Closed);
    }
    let max_provisional = i32::try_from(policy.max_provisional_clients).unwrap_or(i32::MAX);
    let max_dynamic = i32::try_from(policy.max_dynamic_clients).unwrap_or(i32::MAX);
    let mut tx = begin(pool).await?;
    let (outcome, client_id): (String, Option<Uuid>) = sqlx::query_as(REGISTER_SQL)
        .bind(scope.org_id)
        .bind(scope.app_id)
        .bind(origin.as_str())
        .bind(name)
        .bind(redirect_uris)
        .bind(max_provisional)
        .bind(max_dynamic)
        .fetch_one(&mut *tx)
        .await
        .map_err(db)?;
    tx.commit().await.map_err(db)?;
    match (outcome.as_str(), client_id) {
        ("registered", Some(client_id)) => Ok(Registration::Registered(Client {
            client_id,
            name: name.to_owned(),
            redirect_uris: redirect_uris.to_vec(),
            origin,
            retired_at: None,
        })),
        ("provisional_full" | "dynamic_full", _) => Ok(Registration::QuotaExceeded),
        (other, _) => Err(unexpected("register_delegated_client", other).into()),
    }
}

/// What admitting a metadata document's client did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    /// The client the URL names, new or known, described as the document
    /// describes it now.
    Admitted(Uuid),
    /// The app's budget for metadata-document clients is full (429).
    QuotaExceeded,
    /// The operator retired this URL's client.
    Retired,
    /// `client_id_metadata_documents` is off for the namespace.
    Closed,
}

const ADMIT_SQL: &str =
    "SELECT outcome, client_id FROM admit_metadata_client($1, $2, $3, $4, $5, $6, $7)";

const METADATA_CLIENT_SQL: &str = "\
SELECT id FROM delegated_clients WHERE metadata_url = $1 AND org_id = $2 AND app_id = $3";

/// Admits the client a fetched metadata document describes.
///
/// `client_id` is the document's URL and `name` and `redirect_uris` what the
/// validated document says. A URL seen before keeps its client, brought up to
/// date; a new one becomes a client under the namespace's budgets, with one
/// `DelegationClientRegister` event. The caller fetched and validated the
/// document: nothing here reaches the network.
///
/// # Errors
///
/// [`DelegationError::InvalidRequest`] for an identifier, a name or redirect
/// URIs the shared rules refuse; [`DelegationError::Busy`] or
/// [`DelegationError::Core`] otherwise.
pub async fn admit_metadata_client(
    pool: &PgPool,
    scope: SessionScope,
    policy: &DelegationConfig,
    client_id: &str,
    name: &str,
    redirect_uris: &[String],
) -> Result<Admission, DelegationError> {
    let distinct =
        redirect_uris.iter().enumerate().all(|(index, uri)| !redirect_uris[..index].contains(uri));
    (validate_client_id_url(client_id).is_ok()
        && valid_name(name)
        && (1..=MAX_REDIRECT_URIS).contains(&redirect_uris.len())
        && distinct
        && redirect_uris.iter().all(|uri| validate_redirect_uri(uri).is_ok()))
    .ok_or(DelegationError::InvalidRequest)?;
    if !policy.client_id_metadata_documents {
        return Ok(Admission::Closed);
    }
    let max_provisional = i32::try_from(policy.max_provisional_clients).unwrap_or(i32::MAX);
    let max_dynamic = i32::try_from(policy.max_dynamic_clients).unwrap_or(i32::MAX);
    let mut tx = begin(pool).await?;
    let (outcome, admitted): (String, Option<Uuid>) = sqlx::query_as(ADMIT_SQL)
        .bind(scope.org_id)
        .bind(scope.app_id)
        .bind(client_id)
        .bind(name)
        .bind(redirect_uris)
        .bind(max_provisional)
        .bind(max_dynamic)
        .fetch_one(&mut *tx)
        .await
        .map_err(db)?;
    tx.commit().await.map_err(db)?;
    match (outcome.as_str(), admitted) {
        ("admitted", Some(client)) => Ok(Admission::Admitted(client)),
        ("retired", _) => Ok(Admission::Retired),
        ("provisional_full" | "dynamic_full", _) => Ok(Admission::QuotaExceeded),
        (other, _) => Err(unexpected("admit_metadata_client", other).into()),
    }
}

/// The client a URL-form identifier names in `scope`'s namespace.
///
/// `None` unless a document was admitted under the URL. This is where a token
/// request, which fetches nothing, finds its client. Retired ones are
/// included; every use of the client refuses those itself.
///
/// # Errors
///
/// [`DelegationError::Core`] on query failure.
pub async fn metadata_client(
    pool: &PgPool,
    scope: SessionScope,
    client_id: &str,
) -> Result<Option<Uuid>, DelegationError> {
    sqlx::query_scalar(METADATA_CLIENT_SQL)
        .bind(client_id)
        .bind(scope.org_id)
        .bind(scope.app_id)
        .fetch_optional(pool)
        .await
        .map_err(db)
}

/// The client `client_id` of `scope`'s namespace, unless unknown, foreign or
/// retired. A plain read.
///
/// # Errors
///
/// [`DelegationError::Core`] on query failure.
pub async fn client(
    pool: &PgPool,
    scope: SessionScope,
    client_id: Uuid,
) -> Result<Option<Client>, DelegationError> {
    let row: Option<ClientRow> = sqlx::query_as(CLIENT_SQL)
        .bind(client_id)
        .bind(scope.org_id)
        .bind(scope.app_id)
        .fetch_optional(pool)
        .await
        .map_err(db)?;
    let client = row.map(Client::try_from).transpose()?;
    Ok(client.filter(|client| client.retired_at.is_none()))
}

/// Every client of `scope`'s namespace still retained, retired ones included,
/// oldest first: the operator's list.
///
/// # Errors
///
/// [`DelegationError::Core`] on query failure.
pub async fn list_clients(
    pool: &PgPool,
    scope: SessionScope,
) -> Result<Vec<Client>, DelegationError> {
    let rows: Vec<ClientRow> = sqlx::query_as(CLIENTS_SQL)
        .bind(scope.org_id)
        .bind(scope.app_id)
        .fetch_all(pool)
        .await
        .map_err(db)?;
    rows.into_iter().map(Client::try_from).collect()
}

/// An authorization request, as the application parsed it.
#[derive(Debug, Clone, Copy)]
pub struct AuthorizationRequest<'a> {
    pub client_id: Uuid,
    pub response_type: &'a str,
    pub redirect_uri: &'a str,
    /// Every `resource` parameter the request carried; exactly one is valid.
    pub resources: &'a [&'a str],
    pub code_challenge: &'a str,
    pub code_challenge_method: &'a str,
    pub scope: &'a str,
}

/// What an authorization request may proceed with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationApproval {
    /// The concrete redirect URI to store and send the member back to.
    pub redirect_uri: String,
    pub client_name: String,
    pub client_origin: ClientOrigin,
}

/// Why an authorization request cannot proceed. Nothing was written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorizationRefusal {
    /// `response_type` other than `code`.
    UnsupportedResponseType,
    /// `code_challenge_method` other than `S256`, or a challenge that is not
    /// 43 base64url characters.
    InvalidChallenge,
    /// No resource.
    MissingResource,
    /// Several resources.
    SeveralResources,
    /// A resource the namespace does not list.
    UnlistedResource,
    /// A scope that is not RFC 6749 syntax.
    InvalidScope,
    /// An unknown, foreign or retired client: show an error page, never
    /// redirect.
    UnknownClient,
    /// No registered redirect URI matches: show an error page, never redirect.
    RedirectMismatch,
}

/// A refused authorization request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationRefused {
    pub refusal: AuthorizationRefusal,
    /// The concrete redirect URI, once it was matched against the client's
    /// registration: the only place an error may be sent back to. `None` for
    /// [`AuthorizationRefusal::UnknownClient`] and
    /// [`AuthorizationRefusal::RedirectMismatch`]: show an error page.
    pub redirect_uri: Option<String>,
}

/// Checks an authorization request before anything is shown to the member.
///
/// The client and its redirect URI are always checked first, whatever else
/// the request gets wrong: no refusal is ever redirectable until both hold.
///
/// # Errors
///
/// [`DelegationError::Core`] on query failure.
pub async fn check_authorization(
    pool: &PgPool,
    scope: SessionScope,
    policy: &DelegationConfig,
    request: AuthorizationRequest<'_>,
) -> Result<Result<AuthorizationApproval, AuthorizationRefused>, DelegationError> {
    let local = |refusal| Ok(Err(AuthorizationRefused { refusal, redirect_uri: None }));
    let Some(client) = client(pool, scope, request.client_id).await? else {
        return local(AuthorizationRefusal::UnknownClient);
    };
    if find_redirect_uri(&client.redirect_uris, request.redirect_uri).is_none() {
        return local(AuthorizationRefusal::RedirectMismatch);
    }
    let refusal = if request.response_type != "code" {
        Some(AuthorizationRefusal::UnsupportedResponseType)
    } else if request.code_challenge_method != pkce::S256
        || !pkce::is_s256_challenge(request.code_challenge)
    {
        Some(AuthorizationRefusal::InvalidChallenge)
    } else {
        match request.resources {
            [] => Some(AuthorizationRefusal::MissingResource),
            [resource] if !policy.lists(resource) => Some(AuthorizationRefusal::UnlistedResource),
            [_] if validate_scope(request.scope).is_err() => {
                Some(AuthorizationRefusal::InvalidScope)
            }
            [_] => None,
            _ => Some(AuthorizationRefusal::SeveralResources),
        }
    };
    let redirect_uri = request.redirect_uri.to_owned();
    Ok(match refusal {
        Some(refusal) => Err(AuthorizationRefused { refusal, redirect_uri: Some(redirect_uri) }),
        None => Ok(AuthorizationApproval {
            redirect_uri,
            client_name: client.name,
            client_origin: client.origin,
        }),
    })
}

/// A consent the member gave, with the fields of the validated authorization
/// transaction.
#[derive(Debug, Clone, Copy)]
pub struct CodeRequest<'a> {
    /// The member's own session, in the namespace.
    pub session: &'a SessionToken,
    pub client_id: Uuid,
    pub redirect_uri: &'a str,
    pub resource: &'a str,
    pub code_challenge: &'a str,
    pub approved_scope: &'a str,
    /// The member's device the grant is for, when the application names one:
    /// the device that receives the tokens, not the one that consented.
    pub client_device_id: Option<Uuid>,
}

/// A committed code and its secret, to hand to the client once.
#[derive(Debug)]
pub struct IssuedCode {
    pub code: AuthorizationCode,
    pub user_id: Uuid,
    pub expires_at: Timestamp,
}

/// What a consent produced.
#[derive(Debug)]
pub enum CodeIssue {
    Issued(IssuedCode),
    /// The session is not live in the namespace, or its access is gone.
    InvalidSession,
    /// An unknown, foreign or retired client, or a redirect URI it did not
    /// register.
    InvalidClient,
    /// A resource the namespace does not list.
    InvalidTarget,
    /// Not an active device of the member in the namespace.
    InvalidDevice,
}

#[derive(FromRow)]
struct CodeRow {
    outcome: String,
    user_id: Option<Uuid>,
    expires_at: Option<jiff_sqlx::Timestamp>,
}

const ISSUE_CODE_SQL: &str = "\
SELECT outcome, user_id, expires_at
FROM issue_delegation_code($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)";

/// Issues an authorization code for the presenting member's consent.
///
/// The code is bound to the member's principal (credential, identity, session
/// family), the client, the concrete redirect URI, the resource, the `S256`
/// challenge and the approved scope. The application never supplies a user ID.
///
/// # Errors
///
/// [`DelegationError::InvalidRequest`] for a malformed challenge or scope;
/// [`DelegationError::Busy`] or [`DelegationError::Core`] otherwise.
pub async fn issue_code(
    pool: &PgPool,
    scope: SessionScope,
    policy: &DelegationConfig,
    request: CodeRequest<'_>,
) -> Result<CodeIssue, DelegationError> {
    (pkce::is_s256_challenge(request.code_challenge)
        && validate_scope(request.approved_scope).is_ok())
    .ok_or(DelegationError::InvalidRequest)?;
    if !policy.lists(request.resource) {
        return Ok(CodeIssue::InvalidTarget);
    }
    // Redirect URIs never change after registration, so this unlocked read
    // decides the match; the function re-checks the client under its lock.
    let Some(client) = client(pool, scope, request.client_id).await? else {
        return Ok(CodeIssue::InvalidClient);
    };
    if find_redirect_uri(&client.redirect_uris, request.redirect_uri).is_none() {
        return Ok(CodeIssue::InvalidClient);
    }
    let code = AuthorizationCode::generate()?;
    let mut tx = begin(pool).await?;
    let row: CodeRow = sqlx::query_as(ISSUE_CODE_SQL)
        .bind(scope.org_id)
        .bind(scope.app_id)
        .bind(&request.session.digest().as_bytes()[..])
        .bind(scope.unverified_grace.as_secs())
        .bind(request.client_id)
        .bind(request.redirect_uri)
        .bind(request.resource)
        .bind(request.code_challenge)
        .bind(request.approved_scope)
        .bind(&code.digest()[..])
        .bind(policy.code_ttl_secs())
        .bind(policy.max_lifetime_secs())
        .bind(request.client_device_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(db)?;
    tx.commit().await.map_err(db)?;
    match (row.outcome.as_str(), row.user_id, row.expires_at) {
        ("issued", Some(user_id), Some(expires_at)) => {
            Ok(CodeIssue::Issued(IssuedCode { code, user_id, expires_at: expires_at.to_jiff() }))
        }
        ("session_invalid", ..) => Ok(CodeIssue::InvalidSession),
        ("client_invalid", ..) => Ok(CodeIssue::InvalidClient),
        ("device_invalid", ..) => Ok(CodeIssue::InvalidDevice),
        (other, ..) => Err(unexpected("issue_delegation_code", other).into()),
    }
}

/// A token request redeeming a code. `Debug` never shows the code or the
/// verifier.
#[derive(Clone, Copy)]
pub struct ExchangeRequest<'a> {
    pub client_id: Uuid,
    pub code: &'a str,
    pub code_verifier: &'a str,
    /// Optional (OAuth 2.1); when given it must equal the code's concrete URI.
    pub redirect_uri: Option<&'a str>,
    /// Every `resource` parameter the request carried: none means the code's.
    pub resources: &'a [&'a str],
}

/// A grant's fresh pair of secrets, to hand to the client once, and what they
/// carry. Expiries are the stored values.
#[derive(Debug)]
pub struct IssuedGrant {
    pub grant_id: Uuid,
    pub user_id: Uuid,
    pub client_id: Uuid,
    pub access_token: AccessToken,
    pub access_expires_at: Timestamp,
    pub refresh_token: RefreshToken,
    pub refresh_expires_at: Timestamp,
    pub resource: String,
    /// The access token's scope.
    pub scope: String,
}

/// What a code redemption did.
#[derive(Debug)]
pub enum Exchange {
    Issued(IssuedGrant),
    /// Unknown, foreign, used, invalidated, expired, another client's, a
    /// failed proof, or currently denied. A replay of a used code by an
    /// otherwise valid request also ended the grant it issued.
    InvalidGrant,
    /// Another or several resources, from the code's own client with a valid
    /// proof: nothing changed.
    InvalidTarget,
}

#[derive(FromRow)]
struct GrantRow {
    outcome: String,
    grant_id: Option<Uuid>,
    user_id: Option<Uuid>,
    client_id: Option<Uuid>,
    resource: Option<String>,
    scope: Option<String>,
    access_expires_at: Option<jiff_sqlx::Timestamp>,
    refresh_expires_at: Option<jiff_sqlx::Timestamp>,
}

#[derive(FromRow)]
struct RefreshRow {
    #[sqlx(flatten)]
    grant: GrantRow,
    retry_after: Option<f64>,
}

const EXCHANGE_SQL: &str = "\
SELECT outcome, grant_id, user_id, client_id, resource, scope, access_expires_at,
       refresh_expires_at
FROM exchange_delegation_code($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)";

const REFRESH_SQL: &str = "\
SELECT outcome, grant_id, user_id, client_id, resource, scope, access_expires_at,
       refresh_expires_at, retry_after
FROM refresh_delegated_grant($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)";

/// Best effort, after the request committed: a skipped bump is harmless.
const BUMP_SQL: &str = "\
UPDATE delegated_clients SET last_activity_at = clock_timestamp()
WHERE id = (SELECT id FROM delegated_clients
            WHERE id = $1 AND last_activity_at < clock_timestamp() - interval '1 hour'
            FOR UPDATE SKIP LOCKED)";

impl GrantRow {
    fn issued(
        self,
        access_token: AccessToken,
        refresh_token: RefreshToken,
        function: &str,
    ) -> Result<IssuedGrant, DelegationError> {
        match self {
            Self {
                grant_id: Some(grant_id),
                user_id: Some(user_id),
                client_id: Some(client_id),
                resource: Some(resource),
                scope: Some(scope),
                access_expires_at: Some(access_expires_at),
                refresh_expires_at: Some(refresh_expires_at),
                ..
            } => Ok(IssuedGrant {
                grant_id,
                user_id,
                client_id,
                access_token,
                access_expires_at: access_expires_at.to_jiff(),
                refresh_token,
                refresh_expires_at: refresh_expires_at.to_jiff(),
                resource,
                scope,
            }),
            _ => Err(unexpected(function, "an incomplete issuance").into()),
        }
    }
}

/// Moves the client's activity forward at most hourly; never waits, never fails.
/// Activity bumps in flight at most; more are dropped (prune re-checks
/// references, so a missed bump only delays a client's idle clock).
const ACTIVITY_BUMPS: usize = 8;

/// Bumps the client's activity in the background, never on the response
/// path: the credentials are already committed, and waiting for another pool
/// connection could lose them to a timeout (a retry would then be a replay).
fn bump_activity(pool: &PgPool, client_id: Uuid) {
    static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(ACTIVITY_BUMPS);
    let Ok(slot) = SLOTS.try_acquire() else {
        tracing::debug!("delegated client activity bump dropped: too many in flight");
        return;
    };
    let pool = pool.clone();
    tokio::spawn(async move {
        let _slot = slot;
        if let Err(error) = sqlx::query(BUMP_SQL).bind(client_id).execute(&pool).await {
            tracing::debug!(
                error = &error as &(dyn std::error::Error + 'static),
                "delegated client activity bump skipped"
            );
        }
    });
}

/// Runs `$fetch` in fresh delegation transactions until its row's outcome
/// is something other than `retry`, at most twice: a link that changed under
/// the request is redone once; a second change is [`DelegationError::Busy`].
/// Any answer but `retry` is committed (a replay, a reuse or a failed attempt
/// writes). A macro, not an async closure, so callers' futures stay `Send`
/// for any lifetime.
macro_rules! twice {
    ($pool:expr, |$tx:ident| $fetch:expr, |$row:ident| $outcome:expr) => {{
        let mut answered = None;
        for _ in 0..2 {
            let mut $tx = begin($pool).await?;
            let $row = $fetch;
            if $outcome == "retry" {
                $tx.rollback().await.map_err(db)?;
                continue;
            }
            $tx.commit().await.map_err(db)?;
            answered = Some($row);
            break;
        }
        answered.ok_or(DelegationError::Busy)?
    }};
}

/// Redeems an authorization code for a grant (the code state machine).
///
/// # Errors
///
/// [`DelegationError::Busy`] on a lock wait past [`LOCK_TIMEOUT`] or a code
/// whose link changed twice; [`DelegationError::Core`] otherwise.
pub async fn exchange_code(
    pool: &PgPool,
    scope: SessionScope,
    policy: &DelegationConfig,
    request: ExchangeRequest<'_>,
) -> Result<Exchange, DelegationError> {
    let Ok(code) = request.code.parse::<AuthorizationCode>() else {
        return Ok(Exchange::InvalidGrant);
    };
    // A malformed verifier is a failed proof, counted like a wrong one.
    let challenge = pkce::s256_challenge(request.code_verifier);
    let requested: Vec<String> = request.resources.iter().map(|&r| r.to_owned()).collect();
    let access = AccessToken::generate()?;
    let refresh = RefreshToken::generate()?;
    let row: GrantRow = twice!(
        pool,
        |tx| sqlx::query_as::<_, GrantRow>(EXCHANGE_SQL)
            .bind(scope.org_id)
            .bind(scope.app_id)
            .bind(&code.digest()[..])
            .bind(request.client_id)
            .bind(challenge.as_deref())
            .bind(request.redirect_uri)
            .bind(&requested)
            .bind(&policy.resources)
            .bind(scope.unverified_grace.as_secs())
            .bind(&access.digest()[..])
            .bind(&refresh.digest()[..])
            .bind(policy.access_ttl_secs())
            .bind(policy.refresh_ttl_secs())
            .fetch_one(&mut *tx)
            .await
            .map_err(db)?,
        |row| row.outcome
    );
    match row.outcome.as_str() {
        "issued" => {
            let grant = row.issued(access, refresh, "exchange_delegation_code")?;
            bump_activity(pool, grant.client_id);
            Ok(Exchange::Issued(grant))
        }
        "invalid_grant" | "replay" | "failed_attempt" => Ok(Exchange::InvalidGrant),
        "invalid_target" => Ok(Exchange::InvalidTarget),
        other => Err(unexpected("exchange_delegation_code", other).into()),
    }
}

/// A token request presenting a refresh token. `Debug` never shows the token.
#[derive(Clone, Copy)]
pub struct RefreshRequest<'a> {
    pub client_id: Uuid,
    pub refresh_token: &'a str,
    /// Equal to or narrower than the approved scope; `None` means approved.
    pub scope: Option<&'a str>,
    /// Every `resource` parameter the request carried: none means the grant's.
    pub resources: &'a [&'a str],
}

/// What a refresh did.
#[derive(Debug)]
pub enum Refresh {
    Issued(IssuedGrant),
    /// Unknown (or deleted from the history), foreign, another client's,
    /// lapsed, revoked or denied. A spent token of a live grant also ended
    /// the grant (clients must serialize refreshes), unless it was a retry
    /// within `refresh_retry_grace_seconds`, which answers [`Refresh::Issued`].
    InvalidGrant,
    /// Another or several resources: nothing changed.
    InvalidTarget,
    /// Wider than the approved scope, or malformed: nothing changed.
    InvalidScope,
    /// The grant refreshed less than `min_refresh_interval_seconds` ago
    /// (429): nothing changed, the token still works after this delay.
    TooSoon(Duration),
}

/// Rotates a grant's refresh token and access token (refresh steps 1 to 8).
///
/// # Errors
///
/// [`DelegationError::Busy`] on a lock wait past [`LOCK_TIMEOUT`];
/// [`DelegationError::Core`] otherwise.
pub async fn refresh_grant(
    pool: &PgPool,
    scope: SessionScope,
    policy: &DelegationConfig,
    request: RefreshRequest<'_>,
) -> Result<Refresh, DelegationError> {
    let Ok(presented) = request.refresh_token.parse::<RefreshToken>() else {
        return Ok(Refresh::InvalidGrant);
    };
    if request.scope.is_some_and(|scope| validate_scope(scope).is_err()) {
        return Ok(Refresh::InvalidScope);
    }
    let requested: Vec<String> = request.resources.iter().map(|&r| r.to_owned()).collect();
    let access = AccessToken::generate()?;
    let successor = RefreshToken::generate()?;
    let row: RefreshRow = twice!(
        pool,
        |tx| sqlx::query_as::<_, RefreshRow>(REFRESH_SQL)
            .bind(scope.org_id)
            .bind(scope.app_id)
            .bind(&presented.digest()[..])
            .bind(request.client_id)
            .bind(request.scope)
            .bind(&requested)
            .bind(&policy.resources)
            .bind(scope.unverified_grace.as_secs())
            .bind(&access.digest()[..])
            .bind(&successor.digest()[..])
            .bind(policy.access_ttl_secs())
            .bind(policy.refresh_ttl_secs())
            .bind(policy.min_refresh_interval_secs())
            .bind(policy.refresh_retry_grace_secs())
            .fetch_one(&mut *tx)
            .await
            .map_err(db)?,
        |row| row.grant.outcome
    );
    match row.grant.outcome.as_str() {
        "refreshed" => {
            let grant = row.grant.issued(access, successor, "refresh_delegated_grant")?;
            bump_activity(pool, grant.client_id);
            Ok(Refresh::Issued(grant))
        }
        "too_soon" => {
            let wait = row.retry_after.unwrap_or(1.0).clamp(0.0, 3600.0);
            Ok(Refresh::TooSoon(Duration::from_secs_f64(wait)))
        }
        "invalid_grant" | "reuse" => Ok(Refresh::InvalidGrant),
        "invalid_target" => Ok(Refresh::InvalidTarget),
        "invalid_scope" => Ok(Refresh::InvalidScope),
        other => Err(unexpected("refresh_delegated_grant", other).into()),
    }
}

/// A live grant's access token, for the expected resource.
#[derive(Debug, Clone, PartialEq, Eq, FromRow)]
pub struct GrantIntrospection {
    pub grant_id: Uuid,
    pub client_id: Uuid,
    pub user_id: Uuid,
    /// The access token's scope, which the application enforces.
    pub scope: String,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    pub expires_at: Timestamp,
    pub identity_verified: bool,
    /// The device the grant was issued to, when its consent named one.
    pub device_id: Option<Uuid>,
}

/// What a bearer token presented to the protected resource is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Introspection {
    Grant(GrantIntrospection),
    Personal(PersonalIntrospection),
    /// Unknown, malformed, expired, revoked, denied, or for another resource.
    Inactive,
}

const INTROSPECT_SQL: &str = "\
SELECT i.grant_id, i.client_id, i.user_id, i.scope, i.expires_at, i.identity_verified,
       (SELECT g.client_device_id FROM delegated_grants g WHERE g.id = i.grant_id) AS device_id
FROM introspect_delegated_access($1, $2, $3, $4, $5, $6) i";

/// Is `token` live, for `resource`, and for whom?
///
/// `resource` comes from the application's own configuration, never from the
/// incoming request. Accepts access tokens and personal access tokens; a
/// token for another resource is [`Introspection::Inactive`] and nothing is
/// written.
///
/// # Errors
///
/// [`DelegationError::Busy`] or [`DelegationError::Core`] on query failure.
pub async fn introspect(
    pool: &PgPool,
    scope: SessionScope,
    policy: &DelegationConfig,
    token: &str,
    resource: &str,
) -> Result<Introspection, DelegationError> {
    if !policy.lists(resource) {
        return Ok(Introspection::Inactive);
    }
    match bearer_kind(token) {
        Some(BearerKind::Access) => {
            let Ok(token) = token.parse::<AccessToken>() else {
                return Ok(Introspection::Inactive);
            };
            let mut tx = begin(pool).await?;
            let live: Option<GrantIntrospection> = sqlx::query_as(INTROSPECT_SQL)
                .bind(scope.org_id)
                .bind(scope.app_id)
                .bind(&token.digest()[..])
                .bind(resource)
                .bind(&policy.resources)
                .bind(scope.unverified_grace.as_secs())
                .fetch_optional(&mut *tx)
                .await
                .map_err(db)?;
            tx.commit().await.map_err(db)?;
            Ok(live.map_or(Introspection::Inactive, Introspection::Grant))
        }
        Some(BearerKind::Personal) => {
            let Ok(token) = token.parse::<PersonalAccessToken>() else {
                return Ok(Introspection::Inactive);
            };
            let live = introspect_personal(pool, scope, policy, &token, resource).await?;
            Ok(live.map_or(Introspection::Inactive, Introspection::Personal))
        }
        None => Ok(Introspection::Inactive),
    }
}

const REVOKE_TOKEN_SQL: &str = "SELECT revoke_delegated_token($1, $2, $3, $4, $5)";

/// A client ends its own grant by presenting one of the grant's tokens
/// (RFC 7009): its access token, or any refresh token of it, spent or not.
/// The whole grant ends (reason `client`), never one token of it.
///
/// `true` only when a live grant ended. An unknown, malformed or foreign
/// token, another client's, a grant already over and a personal access token
/// (which no client was issued) are all `false`, and write nothing: answer
/// them alike, so the route tells nobody whether a token exists.
///
/// # Errors
///
/// [`DelegationError::Busy`] or [`DelegationError::Core`] on query failure.
pub async fn revoke_token(
    pool: &PgPool,
    scope: SessionScope,
    client_id: Uuid,
    token: &str,
) -> Result<bool, DelegationError> {
    let (digest, refresh) = if let Ok(token) = token.parse::<RefreshToken>() {
        (token.digest(), true)
    } else if let Ok(token) = token.parse::<AccessToken>() {
        (token.digest(), false)
    } else {
        return Ok(false);
    };
    let mut tx = begin(pool).await?;
    let revoked: bool = sqlx::query_scalar(REVOKE_TOKEN_SQL)
        .bind(scope.org_id)
        .bind(scope.app_id)
        .bind(client_id)
        .bind(&digest[..])
        .bind(refresh)
        .fetch_one(&mut *tx)
        .await
        .map_err(db)?;
    tx.commit().await.map_err(db)?;
    Ok(revoked)
}

const REVOKE_GRANT_SQL: &str = "SELECT revoke_member_grant($1, $2, $3, $4)";

/// The member ends one grant of theirs: "sign out this device". Other grants
/// of the same client, and its pending codes, are left alone.
///
/// `true` only when a live grant ended. An unknown grant, another member's,
/// another namespace's and a grant already over are all `false` and write
/// nothing, so a retry is harmless.
///
/// # Errors
///
/// [`DelegationError::Busy`] or [`DelegationError::Core`] on query failure.
pub async fn revoke_grant(
    pool: &PgPool,
    scope: SessionScope,
    user_id: Uuid,
    grant_id: Uuid,
) -> Result<bool, DelegationError> {
    let mut tx = begin(pool).await?;
    let revoked: bool = sqlx::query_scalar(REVOKE_GRANT_SQL)
        .bind(scope.org_id)
        .bind(scope.app_id)
        .bind(user_id)
        .bind(grant_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(db)?;
    tx.commit().await.map_err(db)?;
    Ok(revoked)
}

/// A member's request to disconnect a client.
#[derive(Debug, Clone, Copy)]
pub struct DisconnectRequest {
    /// The adapter's `UUIDv7` for the member's click, reused only for retries
    /// of that click.
    pub operation_id: Uuid,
    pub user_id: Uuid,
    pub client_id: Uuid,
}

/// What a disconnect did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disconnection {
    /// Every `Granted` grant of the member for the client ended (reason
    /// `member`) and its pending codes were invalidated. `replayed`: this
    /// operation ID was already recorded, its result is returned, and nothing
    /// was swept. A foreign or unknown client answers alike, with nothing
    /// revoked.
    Done { revoked_grants: u32, replayed: bool },
    /// The operation ID was recorded for another member or client (409).
    Conflict,
}

/// How long a disconnect's operation ID stays acceptable: a constant of the
/// code, not a setting, so it can never widen over receipts already pruned.
pub const DISCONNECT_RETRY_WINDOW: Duration = Duration::from_mins(60);

const DISCONNECT_SQL: &str =
    "SELECT outcome, revoked_grants FROM disconnect_delegated_client($1, $2, $3, $4, $5)";

/// Disconnects a client for a member: per member and client, not per token
/// family, under the user's exclusive lock, with a receipt for the operation.
///
/// # Errors
///
/// [`DelegationError::InvalidRequest`] for an operation ID that is not a
/// `UUIDv7`, or whose time is more than [`DISCONNECT_RETRY_WINDOW`] in the past
/// or a minute in the future; [`DelegationError::Busy`] or
/// [`DelegationError::Core`] otherwise.
pub async fn disconnect(
    pool: &PgPool,
    scope: SessionScope,
    request: DisconnectRequest,
) -> Result<Disconnection, DelegationError> {
    (request.operation_id.get_version_num() == 7).ok_or(DelegationError::InvalidRequest)?;
    let mut tx = begin(pool).await?;
    let (outcome, revoked): (String, i32) = sqlx::query_as(DISCONNECT_SQL)
        .bind(scope.org_id)
        .bind(scope.app_id)
        .bind(request.user_id)
        .bind(request.client_id)
        .bind(request.operation_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(db)?;
    tx.commit().await.map_err(db)?;
    let revoked_grants =
        u32::try_from(revoked).map_err(|_| unexpected("disconnect", "a negative count"))?;
    match outcome.as_str() {
        "disconnected" => Ok(Disconnection::Done { revoked_grants, replayed: false }),
        "recorded" => Ok(Disconnection::Done { revoked_grants, replayed: true }),
        "conflict" => Ok(Disconnection::Conflict),
        "invalid_operation" => Err(DelegationError::InvalidRequest),
        other => Err(unexpected("disconnect_delegated_client", other).into()),
    }
}

/// A member's live grant, for the application's "connected apps" page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantSummary {
    pub grant_id: Uuid,
    pub client_id: Uuid,
    pub client_name: String,
    pub client_origin: ClientOrigin,
    pub resource: String,
    pub approved_scope: String,
    pub created_at: Timestamp,
    pub last_used_at: Option<Timestamp>,
    /// The device the grant was issued to, when its consent named one.
    pub device_id: Option<Uuid>,
}

#[derive(FromRow)]
struct SummaryRow {
    id: Uuid,
    client_id: Uuid,
    name: String,
    origin: String,
    resource: String,
    approved_scope: String,
    created_at: jiff_sqlx::Timestamp,
    last_used_at: Option<jiff_sqlx::Timestamp>,
    client_device_id: Option<Uuid>,
}

/// How many rows one page of a member's grants or personal tokens holds:
/// 1 to [`ListLimit::MAX`], [`ListLimit::DEFAULT`] when unsaid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListLimit(u16);

impl ListLimit {
    pub const DEFAULT: Self = Self(50);
    pub const MAX: u16 = 200;

    /// A page size from 1 to [`Self::MAX`].
    #[must_use]
    pub const fn new(limit: u16) -> Option<Self> {
        if limit >= 1 && limit <= Self::MAX { Some(Self(limit)) } else { None }
    }

    #[must_use]
    pub const fn get(self) -> u16 {
        self.0
    }
}

/// A keyset position in a member's list: after the row created at
/// `created_at` with `id`. Opaque on the wire; it names no secret, and the
/// list it continues is still scoped by member and namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListCursor {
    created_at: Timestamp,
    id: Uuid,
}

/// A cursor string this build did not issue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("invalid list cursor")]
pub struct InvalidListCursor;

impl ListCursor {
    const VERSION: u8 = 1;
    const LEN: usize = 1 + 8 + 16;

    /// The opaque wire form: unpadded base64url.
    #[must_use]
    pub fn encode(&self) -> String {
        use base64ct::Encoding as _;

        let mut bytes = [0; Self::LEN];
        bytes[0] = Self::VERSION;
        bytes[1..9].copy_from_slice(&self.created_at.as_microsecond().to_be_bytes());
        bytes[9..].copy_from_slice(self.id.as_bytes());
        base64ct::Base64UrlUnpadded::encode_string(&bytes)
    }

    const fn after(created_at: Timestamp, id: Uuid) -> Self {
        Self { created_at, id }
    }
}

impl std::str::FromStr for ListCursor {
    type Err = InvalidListCursor;

    /// Exactly what [`ListCursor::encode`] writes, canonical, nothing trimmed.
    fn from_str(wire: &str) -> Result<Self, Self::Err> {
        use base64ct::Encoding as _;

        let mut bytes = [0; Self::LEN];
        let decoded =
            base64ct::Base64UrlUnpadded::decode(wire, &mut bytes).map_err(|_| InvalidListCursor)?;
        if decoded.len() != Self::LEN || bytes[0] != Self::VERSION {
            return Err(InvalidListCursor);
        }
        let mut micros = [0; 8];
        micros.copy_from_slice(&bytes[1..9]);
        let created_at = Timestamp::from_microsecond(i64::from_be_bytes(micros))
            .map_err(|_| InvalidListCursor)?;
        let id = Uuid::from_slice(&bytes[9..]).map_err(|_| InvalidListCursor)?;
        Ok(Self { created_at, id })
    }
}

/// One page of a member's list, oldest first, and where the next starts:
/// `None` when nothing more remains.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub next: Option<ListCursor>,
}

/// Trims the one row fetched past `limit` and points the cursor at the last kept.
pub(super) fn page<T>(
    mut items: Vec<T>,
    limit: ListLimit,
    position: impl Fn(&T) -> (Timestamp, Uuid),
) -> Page<T> {
    let more = items.len() > usize::from(limit.get());
    items.truncate(usize::from(limit.get()));
    let next = more
        .then(|| items.last().map(&position))
        .flatten()
        .map(|(created_at, id)| ListCursor::after(created_at, id));
    Page { items, next }
}

/// The keyset bounds of a page: after the cursor (when given), one row past
/// the limit so the page knows whether more remain.
pub(super) fn bounds(
    after: Option<ListCursor>,
    limit: ListLimit,
) -> (Option<jiff_sqlx::Timestamp>, Option<Uuid>, i64) {
    use jiff_sqlx::ToSqlx as _;

    (
        after.map(|cursor| cursor.created_at.to_sqlx()),
        after.map(|cursor| cursor.id),
        i64::from(limit.get()) + 1,
    )
}

const GRANTS_SQL: &str = "\
SELECT g.id, g.client_id, c.name, c.origin, g.resource, g.approved_scope, g.created_at,
       g.last_used_at, g.client_device_id
FROM delegated_grants g
JOIN delegated_clients c ON c.id = g.client_id AND c.app_id = g.app_id AND c.org_id = g.org_id
WHERE g.user_id = $1 AND g.org_id = $2 AND g.app_id = $3 AND g.state = 'Granted'
  AND c.retired_at IS NULL
  AND least(greatest(g.access_expires_at, g.refresh_expires_at), g.absolute_expires_at)
      > clock_timestamp()
  AND (g.created_at, g.id) > (coalesce($4::timestamptz, '-infinity'),
                               coalesce($5::uuid, '00000000-0000-0000-0000-000000000000'))
ORDER BY g.created_at, g.id
LIMIT $6";

/// One page of the member's `Granted`, unlapsed grants in `scope`'s
/// namespace, oldest first, after `after`. A plain read, bounded by `limit`.
///
/// # Errors
///
/// [`DelegationError::Core`] on query failure.
pub async fn list_grants(
    pool: &PgPool,
    scope: SessionScope,
    user_id: Uuid,
    after: Option<ListCursor>,
    limit: ListLimit,
) -> Result<Page<GrantSummary>, DelegationError> {
    let (created_at, id, rows) = bounds(after, limit);
    let rows: Vec<SummaryRow> = sqlx::query_as(GRANTS_SQL)
        .bind(user_id)
        .bind(scope.org_id)
        .bind(scope.app_id)
        .bind(created_at)
        .bind(id)
        .bind(rows)
        .fetch_all(pool)
        .await
        .map_err(db)?;
    let grants = rows
        .into_iter()
        .map(|row| {
            Ok(GrantSummary {
                grant_id: row.id,
                client_id: row.client_id,
                client_name: row.name,
                client_origin: ClientOrigin::parse(&row.origin)?,
                resource: row.resource,
                approved_scope: row.approved_scope,
                created_at: row.created_at.to_jiff(),
                last_used_at: row.last_used_at.map(jiff_sqlx::Timestamp::to_jiff),
                device_id: row.client_device_id,
            })
        })
        .collect::<Result<Vec<_>, DelegationError>>()?;
    Ok(page(grants, limit, |grant| (grant.created_at, grant.grant_id)))
}

/// What retiring a client did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Retirement {
    /// `retired_at` is committed: every predicate denies the client from now
    /// on. Its grants and pending codes end in the retirement sweep.
    Retired,
    AlreadyRetired,
    NotFound,
}

const RETIRE_SQL: &str = "SELECT outcome FROM retire_delegated_client($1, $2, $3)";

/// Retires a client of `scope`'s namespace, whatever its origin.
///
/// This is the marker transaction alone. Run [`sweep_retired`] (the sweeper
/// and `prune` do) to end its grants and pending codes; the sweep resumes
/// after any crash.
///
/// # Errors
///
/// [`DelegationError::Busy`] or [`DelegationError::Core`] on query failure.
pub async fn retire_client(
    pool: &PgPool,
    scope: SessionScope,
    client_id: Uuid,
) -> Result<Retirement, DelegationError> {
    let mut tx = begin(pool).await?;
    let outcome: String = sqlx::query_scalar(RETIRE_SQL)
        .bind(scope.org_id)
        .bind(scope.app_id)
        .bind(client_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(db)?;
    tx.commit().await.map_err(db)?;
    match outcome.as_str() {
        "retired" => Ok(Retirement::Retired),
        "already_retired" => Ok(Retirement::AlreadyRetired),
        "not_found" => Ok(Retirement::NotFound),
        other => Err(unexpected("retire_delegated_client", other).into()),
    }
}

/// What one pass of the retirement sweep did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RetirementSweep {
    /// Grants of retired clients revoked (`client_retired`).
    pub grants: u64,
    /// Pending codes of retired clients invalidated.
    pub codes: u64,
    /// Candidates left for a later pass: one hit the lock timeout, or a pass
    /// found more than its limit.
    pub deferred: u64,
}

const RETIRED_GRANTS_SQL: &str = "\
SELECT g.id FROM delegated_grants g
JOIN delegated_clients c ON c.id = g.client_id
WHERE c.retired_at IS NOT NULL AND g.state = 'Granted'
ORDER BY g.id LIMIT $1";

const RETIRED_CODES_SQL: &str = "\
SELECT d.digest FROM delegated_codes d
JOIN delegated_clients c ON c.id = d.client_id
WHERE c.retired_at IS NOT NULL AND d.consumed_at IS NULL AND d.invalidated_at IS NULL
ORDER BY d.digest LIMIT $1";

/// The retirement sweep, retention stage 0.
///
/// The `Granted` grants and pending codes of retired clients, found without
/// locks, each ended in its own transaction in the request-path lock order
/// with the two-second lock timeout. Idempotent and safe to run concurrently:
/// the guarded update makes a second one a no-op. Handles at most `limit` of
/// each.
///
/// # Errors
///
/// [`sqlx::Error`] on a failure other than a lock wait, which defers the row.
pub async fn sweep_retired(
    conn: &mut PgConnection,
    limit: u32,
) -> Result<RetirementSweep, sqlx::Error> {
    let mut swept = RetirementSweep::default();
    // One more than the limit tells a full batch from a drained one.
    let probe = i64::from(limit) + 1;
    let grants: Vec<Uuid> =
        sqlx::query_scalar(RETIRED_GRANTS_SQL).bind(probe).fetch_all(&mut *conn).await?;
    let codes: Vec<Vec<u8>> =
        sqlx::query_scalar(RETIRED_CODES_SQL).bind(probe).fetch_all(&mut *conn).await?;
    let limit = usize::try_from(limit).unwrap_or(usize::MAX);
    swept.deferred +=
        (grants.len().saturating_sub(limit) + codes.len().saturating_sub(limit)) as u64;
    for grant in grants.into_iter().take(limit) {
        match step(conn, "SELECT sweep_retired_grant($1)", &grant).await? {
            Some(true) => swept.grants += 1,
            Some(false) => {}
            None => swept.deferred += 1,
        }
    }
    for code in codes.into_iter().take(limit) {
        match step(conn, "SELECT sweep_retired_code($1)", &code).await? {
            Some(true) => swept.codes += 1,
            Some(false) => {}
            None => swept.deferred += 1,
        }
    }
    Ok(swept)
}

/// One sweep step in its own transaction; `None` when a lock wait timed out.
async fn step<T>(
    conn: &mut PgConnection,
    sql: &'static str,
    key: &T,
) -> Result<Option<bool>, sqlx::Error>
where
    T: for<'q> sqlx::Encode<'q, Postgres> + sqlx::Type<Postgres> + Sync,
{
    let mut tx = sqlx::Connection::begin(&mut *conn).await?;
    sqlx::query(LOCK_TIMEOUT_SQL).execute(&mut *tx).await?;
    match sqlx::query_scalar::<_, bool>(sql).bind(key).fetch_one(&mut *tx).await {
        Ok(changed) => {
            tx.commit().await?;
            Ok(Some(changed))
        }
        Err(error) if is_busy(&error) => {
            tx.rollback().await?;
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests;

impl std::fmt::Debug for ExchangeRequest<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExchangeRequest")
            .field("client_id", &self.client_id)
            .field("code", &"<redacted>")
            .field("code_verifier", &"<redacted>")
            .field("redirect_uri", &self.redirect_uri)
            .field("resources", &self.resources)
            .finish()
    }
}

impl std::fmt::Debug for RefreshRequest<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RefreshRequest")
            .field("client_id", &self.client_id)
            .field("refresh_token", &"<redacted>")
            .field("scope", &self.scope)
            .field("resources", &self.resources)
            .finish()
    }
}
