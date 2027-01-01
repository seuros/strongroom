//! Account control for the application's server, on the service listener.
//!
//! Suspending, reinstating and closing a user's account in a namespace's org,
//! ending every session the user holds there, listing the user's live
//! sessions in the namespace or ending one of them, and changing a username.
//!
//! A user belongs to a namespace through its account in the org and its grant
//! in the app, in any state. Each operation locks the user, then every live
//! session of the user in the org without waiting: a session another request
//! is rotating or logging out at that moment refuses the operation with
//! `lock_not_available`, so a suspension or revocation never leaves a live
//! session behind. Retry it.

use jiff::Timestamp;
use sqlx::{FromRow, PgPool};
use thiserror::Error;
use uuid::Uuid;

use super::session::SessionScope;
use super::verification::unexpected;

/// What a suspension did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Suspension {
    /// The account is suspended now; `revoked_sessions` sessions ended.
    Suspended { revoked_sessions: u64 },
    /// It was suspended already: nothing changed.
    AlreadySuspended,
}

/// What a reinstatement did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reinstatement {
    /// The account is active again. Its sessions and links stay revoked.
    Reinstated,
    /// It was active already: nothing changed.
    AlreadyActive,
}

/// What closing an account did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Closure {
    /// The account is closed now; `revoked_sessions` sessions ended.
    Closed { revoked_sessions: u64 },
    /// It was closed (or disabled by an operator) already: nothing changed.
    AlreadyClosed,
}

/// Why an account control operation was refused. Nothing was written.
#[derive(Debug, Error)]
pub enum AccountControlError {
    /// The user has no account in the namespace's org or no grant in its app.
    #[error("no such user in this namespace")]
    NotFound,
    /// The account is disabled, which is final: no suspension or
    /// reinstatement applies to it.
    #[error("the account is disabled")]
    AccountDisabled,
    /// The account is suspended or closed: its username cannot change.
    #[error("the account is not active")]
    AccountInactive,
    /// Not a username: 3 to 32 of `a-z`, `0-9`, `_` and `-`, starting with a
    /// letter or digit.
    #[error("not a valid username")]
    InvalidUsername,
    /// Another user holds the name, live or as a former name of theirs.
    #[error("the username is taken")]
    IdentityTaken,
    /// The user has no username in the org (an email-only member, say).
    #[error("the user has no username")]
    NoUsername,
    /// Not a device label: 1 to 128 bytes without control characters.
    #[error("not a valid device label")]
    InvalidLabel,
    /// Includes `lock_not_available` while one of the user's sessions is
    /// being rotated or logged out: retry.
    #[error(transparent)]
    Core(#[from] crate::Error),
}

/// Suspends `user_id`'s account in `scope`'s org.
///
/// In one transaction: the account becomes `Suspended`, every live session of
/// the user in the org (in any of its apps) is revoked with a `Revoke` event
/// each, the user's outstanding verification and recovery links in the org are
/// revoked, and an `AccountSuspend` event is recorded. No login, session
/// lookup, rotation or recovery works for the user in the org until
/// [`reinstate_account`].
///
/// # Errors
///
/// [`AccountControlError::NotFound`], [`AccountControlError::AccountDisabled`],
/// or [`AccountControlError::Core`] on database failure.
pub async fn suspend_account(
    pool: &PgPool,
    scope: SessionScope,
    user_id: Uuid,
) -> Result<Suspension, AccountControlError> {
    let (outcome, revoked) = counted(pool, SUSPEND_SQL, scope, user_id).await?;
    match outcome.as_str() {
        "suspended" => Ok(Suspension::Suspended { revoked_sessions: revoked }),
        "already_suspended" => Ok(Suspension::AlreadySuspended),
        other => Err(refusal("suspend_account", other)),
    }
}

/// Closes `user_id`'s account in `scope`'s org, for good.
///
/// In one transaction: the account becomes `Disabled`, the user's identities
/// in the org `Disabled` and the credentials bound to them `Revoked`; every
/// live session of the user in the org ends, as do their outstanding links,
/// delegated grants, pending codes and personal tokens; an `AccountClose`
/// event is recorded. Nothing undoes it: [`reinstate_account`] refuses a
/// disabled account. The identities keep their values, so a closed member's
/// username or address cannot be registered by anyone else.
///
/// # Errors
///
/// [`AccountControlError::NotFound`], or [`AccountControlError::Core`] on
/// database failure, `lock_not_available` included while one of the user's
/// sessions is being rotated or logged out: retry.
pub async fn close_account(
    pool: &PgPool,
    scope: SessionScope,
    user_id: Uuid,
) -> Result<Closure, AccountControlError> {
    let (outcome, revoked) = counted(pool, CLOSE_SQL, scope, user_id).await?;
    match outcome.as_str() {
        "closed" => Ok(Closure::Closed { revoked_sessions: revoked }),
        "already_closed" => Ok(Closure::AlreadyClosed),
        other => Err(refusal("close_account", other)),
    }
}

/// Lifts the suspension of `user_id`'s account in `scope`'s org, with an
/// `AccountReinstate` event. Every session and link the suspension revoked
/// stays revoked: the user logs in afresh.
///
/// # Errors
///
/// [`AccountControlError::NotFound`], [`AccountControlError::AccountDisabled`],
/// or [`AccountControlError::Core`] on database failure.
pub async fn reinstate_account(
    pool: &PgPool,
    scope: SessionScope,
    user_id: Uuid,
) -> Result<Reinstatement, AccountControlError> {
    let mut tx = pool
        .begin_with("BEGIN ISOLATION LEVEL READ COMMITTED")
        .await
        .map_err(crate::Error::from)?;
    let outcome: String = sqlx::query_scalar(REINSTATE_SQL)
        .bind(scope.org_id)
        .bind(scope.app_id)
        .bind(user_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(crate::Error::from)?;
    // A refusal wrote nothing, so committing it changes nothing either.
    tx.commit().await.map_err(crate::Error::from)?;
    match outcome.as_str() {
        "reinstated" => Ok(Reinstatement::Reinstated),
        "already_active" => Ok(Reinstatement::AlreadyActive),
        other => Err(refusal("reinstate_account", other)),
    }
}

/// Ends every live session of `user_id` in `scope`'s org, in any of its apps,
/// with a `Revoke` event each, whatever the account's state. Returns how many
/// ended. Verification and recovery links are left alone.
///
/// # Errors
///
/// [`AccountControlError::NotFound`], or [`AccountControlError::Core`] on
/// database failure.
pub async fn revoke_user_sessions(
    pool: &PgPool,
    scope: SessionScope,
    user_id: Uuid,
) -> Result<u64, AccountControlError> {
    let (outcome, revoked) = counted(pool, REVOKE_SQL, scope, user_id).await?;
    match outcome.as_str() {
        "revoked" => Ok(revoked),
        other => Err(refusal("revoke_user_sessions", other)),
    }
}

/// One live session of a user: a sign-in, as its current row describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveSession {
    /// The current row, which `/me` names for the session that presents it.
    pub session_id: Uuid,
    /// The sign-in: constant across rotations. What [`revoke_session_family`] ends.
    pub family_id: Uuid,
    pub signed_in_at: Timestamp,
    /// When the current row replaced its predecessor; `None` for a sign-in
    /// that never rotated.
    pub rotated_at: Option<Timestamp>,
    pub expires_at: Timestamp,
    /// How it authenticated: `pwd`, then `otp` or `recovery` when a second
    /// factor answered.
    pub amr: Vec<String>,
    /// The device the sign-in was linked to, if the application declared one.
    pub device_id: Option<Uuid>,
}

#[derive(FromRow)]
struct SessionRow {
    session_id: Uuid,
    family_id: Uuid,
    signed_in_at: jiff_sqlx::Timestamp,
    rotated_at: Option<jiff_sqlx::Timestamp>,
    expires_at: jiff_sqlx::Timestamp,
    amr: Vec<String>,
    device_id: Option<Uuid>,
}

impl From<SessionRow> for LiveSession {
    fn from(row: SessionRow) -> Self {
        Self {
            session_id: row.session_id,
            family_id: row.family_id,
            signed_in_at: row.signed_in_at.to_jiff(),
            rotated_at: row.rotated_at.map(jiff_sqlx::Timestamp::to_jiff),
            expires_at: row.expires_at.to_jiff(),
            amr: row.amr,
            device_id: row.device_id,
        }
    }
}

const MEMBER_SQL: &str = "\
SELECT EXISTS (
    SELECT 1 FROM accounts a
    JOIN apps app ON app.id = $2 AND app.org_id = a.org_id
    JOIN app_grants ag ON ag.user_id = a.user_id AND ag.app_id = app.id
    WHERE a.user_id = $3 AND a.org_id = $1)";
const SESSIONS_SQL: &str = "\
SELECT session_id, family_id, signed_in_at, rotated_at, expires_at, amr, device_id
FROM list_user_sessions($1, $2, $3, $4)";
const REVOKE_FAMILY_SQL: &str =
    "SELECT outcome, revoked_sessions FROM revoke_session_family($1, $2, $3, $4)";

/// [`AccountControlError::NotFound`] unless `user_id` has an account and a
/// grant in `scope`'s org and app.
pub(in crate::auth) async fn member(
    pool: &PgPool,
    scope: SessionScope,
    user_id: Uuid,
) -> Result<(), AccountControlError> {
    let member: bool = sqlx::query_scalar(MEMBER_SQL)
        .bind(scope.org_id)
        .bind(scope.app_id)
        .bind(user_id)
        .fetch_one(pool)
        .await
        .map_err(crate::Error::from)?;
    member.then_some(()).ok_or(AccountControlError::NotFound)
}

/// The live sessions of `user_id` in `scope`'s org and app, newest sign-in
/// first, at most 100. A session a lookup would refuse is not listed. Reads
/// only: nothing is locked or written.
///
/// # Errors
///
/// [`AccountControlError::NotFound`], or [`AccountControlError::Core`] on
/// database failure.
pub async fn list_sessions(
    pool: &PgPool,
    scope: SessionScope,
    user_id: Uuid,
) -> Result<Vec<LiveSession>, AccountControlError> {
    member(pool, scope, user_id).await?;
    let sessions: Vec<SessionRow> = sqlx::query_as(SESSIONS_SQL)
        .bind(scope.org_id)
        .bind(scope.app_id)
        .bind(user_id)
        .bind(scope.unverified_grace.as_secs())
        .fetch_all(pool)
        .await
        .map_err(crate::Error::from)?;
    Ok(sessions.into_iter().map(LiveSession::from).collect())
}

/// Ends one sign-in of `user_id` in `scope`'s org and app.
///
/// Every row of the family ends, with a `Revoke` event each. Delegated grants
/// and personal tokens are left alone, as a logout leaves them. Whether
/// anything ended: an unknown or foreign family, or one already over, is
/// `false`.
///
/// # Errors
///
/// [`AccountControlError::NotFound`] for a user outside the namespace, or
/// [`AccountControlError::Core`] on database failure, `lock_not_available`
/// included while the session is being rotated or logged out: retry.
pub async fn revoke_session_family(
    pool: &PgPool,
    scope: SessionScope,
    user_id: Uuid,
    family_id: Uuid,
) -> Result<bool, AccountControlError> {
    let mut tx = pool
        .begin_with("BEGIN ISOLATION LEVEL READ COMMITTED")
        .await
        .map_err(crate::Error::from)?;
    let (outcome, revoked): (String, i64) = sqlx::query_as(REVOKE_FAMILY_SQL)
        .bind(scope.org_id)
        .bind(scope.app_id)
        .bind(user_id)
        .bind(family_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(crate::Error::from)?;
    tx.commit().await.map_err(crate::Error::from)?;
    match outcome.as_str() {
        "revoked" => Ok(revoked > 0),
        other => Err(refusal("revoke_session_family", other)),
    }
}

/// What a username change did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsernameChange {
    /// The identity that carries the name: the same row before and after.
    pub identity_id: Uuid,
    /// `false` when it was the user's name already.
    pub changed: bool,
}

const USERNAME_SQL: &str = "SELECT outcome, identity_id FROM change_username($1, $2, $3, $4)";

/// Gives `user_id` the username `username` in `scope`'s org.
///
/// The identity keeps its ID, so the member's sessions, credentials, grants
/// and tokens go on working. The name left behind stays reserved for the
/// same user and is refused to everyone else; they can take it back. One
/// `IdentityChange` event is recorded, carrying no name.
///
/// # Errors
///
/// [`AccountControlError::InvalidUsername`], [`AccountControlError::NotFound`],
/// [`AccountControlError::AccountInactive`], [`AccountControlError::NoUsername`],
/// [`AccountControlError::IdentityTaken`], or [`AccountControlError::Core`]
/// on database failure.
pub async fn change_username(
    pool: &PgPool,
    scope: SessionScope,
    user_id: Uuid,
    username: &str,
) -> Result<UsernameChange, AccountControlError> {
    if !crate::domain::identity::registrable_username(username) {
        return Err(AccountControlError::InvalidUsername);
    }
    let mut tx = pool
        .begin_with("BEGIN ISOLATION LEVEL READ COMMITTED")
        .await
        .map_err(crate::Error::from)?;
    let (outcome, identity): (String, Option<Uuid>) = sqlx::query_as(USERNAME_SQL)
        .bind(scope.org_id)
        .bind(scope.app_id)
        .bind(user_id)
        .bind(username)
        .fetch_one(&mut *tx)
        .await
        .map_err(crate::Error::from)?;
    tx.commit().await.map_err(crate::Error::from)?;
    let changed = match outcome.as_str() {
        "changed" => true,
        "unchanged" => false,
        "account_inactive" => return Err(AccountControlError::AccountInactive),
        "invalid_username" => return Err(AccountControlError::InvalidUsername),
        "identity_taken" => return Err(AccountControlError::IdentityTaken),
        "no_username" => return Err(AccountControlError::NoUsername),
        other => return Err(refusal("change_username", other)),
    };
    let identity_id = identity.ok_or_else(|| unexpected("change_username", "no identity"))?;
    Ok(UsernameChange { identity_id, changed })
}

const CLOSE_SQL: &str = "SELECT outcome, revoked_sessions FROM close_account($1, $2, $3)";
const SUSPEND_SQL: &str = "SELECT outcome, revoked_sessions FROM suspend_account($1, $2, $3)";
const REINSTATE_SQL: &str = "SELECT outcome FROM reinstate_account($1, $2, $3)";
const REVOKE_SQL: &str = "SELECT outcome, revoked_sessions FROM revoke_user_sessions($1, $2, $3)";

/// Runs one of the counting functions in its own transaction.
async fn counted(
    pool: &PgPool,
    sql: &'static str,
    scope: SessionScope,
    user_id: Uuid,
) -> Result<(String, u64), AccountControlError> {
    let mut tx = pool
        .begin_with("BEGIN ISOLATION LEVEL READ COMMITTED")
        .await
        .map_err(crate::Error::from)?;
    let (outcome, revoked): (String, i64) = sqlx::query_as(sql)
        .bind(scope.org_id)
        .bind(scope.app_id)
        .bind(user_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(crate::Error::from)?;
    tx.commit().await.map_err(crate::Error::from)?;
    let revoked = u64::try_from(revoked).map_err(|_| unexpected(sql, "a negative count"))?;
    Ok((outcome, revoked))
}

fn refusal(function: &str, outcome: &str) -> AccountControlError {
    match outcome {
        "not_found" => AccountControlError::NotFound,
        "account_disabled" => AccountControlError::AccountDisabled,
        other => unexpected(function, other).into(),
    }
}
