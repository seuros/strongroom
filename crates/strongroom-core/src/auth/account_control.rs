//! Account control for the application's server, on the service listener:
//! suspending and reinstating a user's account in a namespace's org, and
//! ending every session the user holds there.
//!
//! A user belongs to a namespace through its account in the org and its grant
//! in the app, in any state. Each operation locks the user, then every live
//! session of the user in the org without waiting: a session another request
//! is rotating or logging out at that moment refuses the operation with
//! `lock_not_available`, so a suspension or revocation never leaves a live
//! session behind. Retry it.

use sqlx::PgPool;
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
