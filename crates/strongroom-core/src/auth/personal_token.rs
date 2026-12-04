//! Personal access tokens: a delegated credential without a client, for
//! clients that take a static bearer token instead of OAuth (Claude Code, CI,
//! scripts).
//!
//! The member creates one from the application's settings with their own
//! session, names it, and sees it once. It is bound to the same principal as
//! the session (credential, identity), one listed resource and a scope set,
//! and lives `personal_token_days`. Renewal keeps the secret and the ID;
//! rotation, the answer to a suspected leak, revokes it and creates a
//! replacement with a **new** ID. Revocation ends any `Active` token of the
//! member, even one currently denied. Account-wide actions revoke them all.
//!
//! Lock order: the user (`FOR UPDATE` to create, so the cap holds under
//! concurrency; `FOR SHARE` to renew, rotate or revoke), then the token row.

use jiff::Timestamp;
use sqlx::{FromRow, PgPool};
use strongroom::scope::validate_scope;
use strongroom::secret::PERSONAL_TOKEN_PREFIX;
use uuid::Uuid;

use super::delegation::{
    DelegationError, ListCursor, ListLimit, Page, begin, bounds, db, page, valid_name,
};
use super::secret::{Kind, link_token};
use super::session::{SessionScope, SessionToken};
use super::verification::unexpected;
use crate::config::DelegationConfig;

const PERSONAL: Kind =
    Kind { prefix: PERSONAL_TOKEN_PREFIX, domain: b"strongroom:personal-access:v1:" };

link_token! {
    /// A personal access token. No `Display`, `Clone` or serialization.
    pub struct PersonalAccessToken;
    /// A presented string that is not a personal access token. It never echoes one.
    pub struct InvalidPersonalAccessToken = "invalid personal access token";
    kind: PERSONAL,
    generation: crate::Error::DelegationTokenGeneration,
}

/// A member's request for a new personal access token.
#[derive(Debug, Clone, Copy)]
pub struct PersonalTokenRequest<'a> {
    /// The member's own session, in the namespace.
    pub session: &'a SessionToken,
    pub name: &'a str,
    pub resource: &'a str,
    pub scope: &'a str,
}

/// A committed personal token and its secret, to show the member once.
#[derive(Debug)]
pub struct IssuedPersonalToken {
    pub token_id: Uuid,
    pub token: PersonalAccessToken,
    pub user_id: Uuid,
    pub expires_at: Timestamp,
}

/// What a creation did.
#[derive(Debug)]
pub enum PersonalTokenIssue {
    Issued(IssuedPersonalToken),
    /// The session is not live in the namespace, or its access is gone.
    InvalidSession,
    /// A resource the namespace does not list.
    InvalidTarget,
    /// The member already holds `max_personal_tokens` active, unexpired
    /// tokens in the namespace.
    LimitReached,
}

/// What a renewal or rotation did.
#[derive(Debug)]
pub enum PersonalTokenExtension {
    /// Renewed: the same secret and ID, this new expiry.
    Renewed {
        expires_at: Timestamp,
    },
    /// Rotated: the old ID is revoked (`rotated`); this is its replacement.
    Rotated(IssuedPersonalToken),
    /// Not the member's token in the namespace, or not active, unexpired and
    /// permitted (an expired or revoked token cannot be extended).
    NotFound,
    InvalidSession,
}

/// What a revocation did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PersonalTokenRevocation {
    Revoked,
    /// Not the member's active token in the namespace: nothing changed.
    NotActive,
    InvalidSession,
}

/// A live personal token for the expected resource.
#[derive(Debug, Clone, PartialEq, Eq, FromRow)]
pub struct PersonalIntrospection {
    pub token_id: Uuid,
    pub user_id: Uuid,
    pub scope: String,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    pub expires_at: Timestamp,
    pub identity_verified: bool,
}

/// One of the member's tokens, for the application's settings page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonalTokenSummary {
    pub token_id: Uuid,
    pub name: String,
    pub resource: String,
    pub scope: String,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
    pub last_used_at: Option<Timestamp>,
}

#[derive(FromRow)]
struct IssueRow {
    outcome: String,
    token_id: Option<Uuid>,
    user_id: Option<Uuid>,
    expires_at: Option<jiff_sqlx::Timestamp>,
}

#[derive(FromRow)]
struct ExtendRow {
    outcome: String,
    token_id: Option<Uuid>,
    user_id: Option<Uuid>,
    expires_at: Option<jiff_sqlx::Timestamp>,
}

#[derive(FromRow)]
struct SummaryRow {
    id: Uuid,
    name: String,
    resource: String,
    scope: String,
    created_at: jiff_sqlx::Timestamp,
    expires_at: jiff_sqlx::Timestamp,
    last_used_at: Option<jiff_sqlx::Timestamp>,
}

const CREATE_SQL: &str = "\
SELECT outcome, token_id, user_id, expires_at
FROM create_personal_token($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)";

const EXTEND_SQL: &str = "\
SELECT outcome, token_id, user_id, expires_at
FROM extend_personal_token($1, $2, $3, $4, $5, $6, $7, $8)";

const REVOKE_SQL: &str = "SELECT outcome FROM revoke_personal_token($1, $2, $3, $4, $5)";

const INTROSPECT_SQL: &str = "\
SELECT token_id, user_id, scope, expires_at, identity_verified
FROM introspect_personal_token($1, $2, $3, $4, $5, $6)";

const LIST_SQL: &str = "\
SELECT id, name, resource, scope, created_at, expires_at, last_used_at
FROM personal_access_tokens
WHERE user_id = $1 AND org_id = $2 AND app_id = $3 AND state = 'Active'
  AND expires_at > clock_timestamp()
  AND (created_at, id) > (coalesce($4::timestamptz, '-infinity'),
                           coalesce($5::uuid, '00000000-0000-0000-0000-000000000000'))
ORDER BY created_at, id
LIMIT $6";

/// Creates a personal access token for the presenting member.
///
/// # Errors
///
/// [`DelegationError::InvalidRequest`] for a name of no or more than 80
/// characters or with a control character, or a malformed scope;
/// [`DelegationError::Busy`] or [`DelegationError::Core`] otherwise.
pub async fn create_personal_token(
    pool: &PgPool,
    scope: SessionScope,
    policy: &DelegationConfig,
    request: PersonalTokenRequest<'_>,
) -> Result<PersonalTokenIssue, DelegationError> {
    (valid_name(request.name) && validate_scope(request.scope).is_ok())
        .ok_or(DelegationError::InvalidRequest)?;
    if !policy.lists(request.resource) {
        return Ok(PersonalTokenIssue::InvalidTarget);
    }
    let token = PersonalAccessToken::generate()?;
    let mut tx = begin(pool).await?;
    let row: IssueRow = sqlx::query_as(CREATE_SQL)
        .bind(scope.org_id)
        .bind(scope.app_id)
        .bind(&request.session.digest().as_bytes()[..])
        .bind(scope.unverified_grace.as_secs())
        .bind(request.name)
        .bind(request.resource)
        .bind(request.scope)
        .bind(&token.digest()[..])
        .bind(policy.personal_token_secs())
        .bind(i32::from(policy.max_personal_tokens))
        .fetch_one(&mut *tx)
        .await
        .map_err(db)?;
    tx.commit().await.map_err(db)?;
    match (row.outcome.as_str(), row.token_id, row.user_id, row.expires_at) {
        ("issued", Some(token_id), Some(user_id), Some(expires_at)) => {
            Ok(PersonalTokenIssue::Issued(IssuedPersonalToken {
                token_id,
                token,
                user_id,
                expires_at: expires_at.to_jiff(),
            }))
        }
        ("session_invalid", ..) => Ok(PersonalTokenIssue::InvalidSession),
        ("limit", ..) => Ok(PersonalTokenIssue::LimitReached),
        (other, ..) => Err(unexpected("create_personal_token", other).into()),
    }
}

/// Pushes the member's token `token_id` to a fresh `personal_token_days`,
/// keeping its secret and ID. Renewal is a deliberate, manual act: it also
/// extends any leaked copy.
///
/// # Errors
///
/// [`DelegationError::Busy`] or [`DelegationError::Core`] on query failure.
pub async fn renew_personal_token(
    pool: &PgPool,
    scope: SessionScope,
    policy: &DelegationConfig,
    session: &SessionToken,
    token_id: Uuid,
) -> Result<PersonalTokenExtension, DelegationError> {
    extend(pool, scope, policy, session, token_id, None).await
}

/// Rotates the member's token `token_id`: the answer to a suspected leak.
///
/// In one transaction it is revoked (reason `rotated`) and replaced with a
/// new ID, the same name, resource and scope, and a fresh expiry. The old
/// secret stops working at once.
///
/// # Errors
///
/// [`DelegationError::Busy`] or [`DelegationError::Core`] on query failure,
/// or when the OS random source fails.
pub async fn rotate_personal_token(
    pool: &PgPool,
    scope: SessionScope,
    policy: &DelegationConfig,
    session: &SessionToken,
    token_id: Uuid,
) -> Result<PersonalTokenExtension, DelegationError> {
    let token = PersonalAccessToken::generate()?;
    extend(pool, scope, policy, session, token_id, Some(token)).await
}

async fn extend(
    pool: &PgPool,
    scope: SessionScope,
    policy: &DelegationConfig,
    session: &SessionToken,
    token_id: Uuid,
    replacement: Option<PersonalAccessToken>,
) -> Result<PersonalTokenExtension, DelegationError> {
    let digest = replacement.as_ref().map(PersonalAccessToken::digest);
    let mut tx = begin(pool).await?;
    let row: ExtendRow = sqlx::query_as(EXTEND_SQL)
        .bind(scope.org_id)
        .bind(scope.app_id)
        .bind(&session.digest().as_bytes()[..])
        .bind(scope.unverified_grace.as_secs())
        .bind(token_id)
        .bind(&policy.resources)
        .bind(digest.as_ref().map(|digest| &digest[..]))
        .bind(policy.personal_token_secs())
        .fetch_one(&mut *tx)
        .await
        .map_err(db)?;
    tx.commit().await.map_err(db)?;
    match (row.outcome.as_str(), row.token_id, row.user_id, row.expires_at, replacement) {
        ("renewed", _, _, Some(expires_at), None) => {
            Ok(PersonalTokenExtension::Renewed { expires_at: expires_at.to_jiff() })
        }
        ("rotated", Some(new_id), Some(user_id), Some(expires_at), Some(token)) => {
            Ok(PersonalTokenExtension::Rotated(IssuedPersonalToken {
                token_id: new_id,
                token,
                user_id,
                expires_at: expires_at.to_jiff(),
            }))
        }
        ("not_found", ..) => Ok(PersonalTokenExtension::NotFound),
        ("session_invalid", ..) => Ok(PersonalTokenExtension::InvalidSession),
        (other, ..) => Err(unexpected("extend_personal_token", other).into()),
    }
}

/// Revokes the member's active token `token_id` (reason `member`), even one
/// currently denied, so a leaked token cannot come back when the denial is
/// undone. Idempotent; names one token and never another.
///
/// # Errors
///
/// [`DelegationError::Busy`] or [`DelegationError::Core`] on query failure.
pub async fn revoke_personal_token(
    pool: &PgPool,
    scope: SessionScope,
    session: &SessionToken,
    token_id: Uuid,
) -> Result<PersonalTokenRevocation, DelegationError> {
    let mut tx = begin(pool).await?;
    let outcome: String = sqlx::query_scalar(REVOKE_SQL)
        .bind(scope.org_id)
        .bind(scope.app_id)
        .bind(&session.digest().as_bytes()[..])
        .bind(scope.unverified_grace.as_secs())
        .bind(token_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(db)?;
    tx.commit().await.map_err(db)?;
    match outcome.as_str() {
        "revoked" => Ok(PersonalTokenRevocation::Revoked),
        "not_active" => Ok(PersonalTokenRevocation::NotActive),
        "session_invalid" => Ok(PersonalTokenRevocation::InvalidSession),
        other => Err(unexpected("revoke_personal_token", other).into()),
    }
}

/// One page of the member's active, unexpired tokens in `scope`'s
/// namespace, oldest first, after `after`, bounded by `limit`.
///
/// # Errors
///
/// [`DelegationError::Core`] on query failure.
pub async fn list_personal_tokens(
    pool: &PgPool,
    scope: SessionScope,
    user_id: Uuid,
    after: Option<ListCursor>,
    limit: ListLimit,
) -> Result<Page<PersonalTokenSummary>, DelegationError> {
    let (created_at, id, rows) = bounds(after, limit);
    let rows: Vec<SummaryRow> = sqlx::query_as(LIST_SQL)
        .bind(user_id)
        .bind(scope.org_id)
        .bind(scope.app_id)
        .bind(created_at)
        .bind(id)
        .bind(rows)
        .fetch_all(pool)
        .await
        .map_err(db)?;
    let tokens = rows
        .into_iter()
        .map(|row| PersonalTokenSummary {
            token_id: row.id,
            name: row.name,
            resource: row.resource,
            scope: row.scope,
            created_at: row.created_at.to_jiff(),
            expires_at: row.expires_at.to_jiff(),
            last_used_at: row.last_used_at.map(jiff_sqlx::Timestamp::to_jiff),
        })
        .collect();
    Ok(page(tokens, limit, |token: &PersonalTokenSummary| (token.created_at, token.token_id)))
}

/// Predicate T and the expected resource, for [`super::delegation::introspect`].
pub(super) async fn introspect_personal(
    pool: &PgPool,
    scope: SessionScope,
    policy: &DelegationConfig,
    token: &PersonalAccessToken,
    resource: &str,
) -> Result<Option<PersonalIntrospection>, DelegationError> {
    let mut tx = begin(pool).await?;
    let live = sqlx::query_as(INTROSPECT_SQL)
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
    Ok(live)
}

#[cfg(test)]
mod tests;
