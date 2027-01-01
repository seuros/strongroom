//! Self-service password change: the holder of a live session proves the
//! current password and sets a new one.
//!
//! The session continues on the new password: it is rotated onto the new
//! credential within its own family, as rotation would. Every other session
//! family of the user in the org, in any of its apps, is revoked. Recovery
//! links are left alone: they reach only the mailbox's owner, while a password
//! or a session may be someone else's. An unverified identity has no proven
//! owner, so it cannot change its password this way.

use std::fmt;

use sqlx::{PgPool, Row as _};
use thiserror::Error;
use uuid::Uuid;

use super::login::refresh_refusal_cost;
use super::password::{hash_password, observe_credential_cost, verify_and_upgrade};
use super::session::{IssuedSession, SessionScope, SessionToken, successor_info};
use super::verification::unexpected;
use crate::config::{PasswordPolicy, PasswordRefusal, SessionConfig};

/// The passwords a change presents, borrowed from the request.
#[derive(Clone, Copy)]
pub struct PasswordChange<'a> {
    pub current_password: &'a str,
    pub new_password: &'a str,
}

/// Why a password change was refused. Messages never carry a password.
#[derive(Debug, Error)]
pub enum PasswordChangeError {
    /// The session is unknown, retired, expired, foreign to the scope or no
    /// longer permitted: nothing was verified or written.
    #[error("session not found")]
    InvalidSession,
    /// The current password is wrong. The session is left as it was.
    #[error("invalid credentials")]
    InvalidCredentials,
    /// The session's identity is unverified: nobody has proven they own it, so
    /// knowing its password proves nothing.
    #[error("the identity is not verified")]
    IdentityUnverified,
    /// The session was issued with a credential other than the one a login for
    /// its identity now verifies: log in again, then change it.
    #[error("the session's credential is not the identity's current one")]
    CredentialChanged,
    /// The `[passwords]` policy refused the new password.
    #[error("password refused: {0}")]
    InvalidPassword(PasswordRefusal),
    #[error(transparent)]
    Core(#[from] crate::Error),
}

/// The credential the session was issued with, whether its identity is
/// verified, and whether a login for that identity would verify the same
/// credential, read without locks.
const SNAPSHOT_SQL: &str = "\
SELECT c.id, c.secret_hash, ctx.identity_verified,
       c.id = password_credential(s.user_id, s.identity_id) AS current
FROM session_context($1, $2) ctx
JOIN sessions s ON s.id = ctx.session_id
JOIN credentials c ON c.id = s.credential_id AND c.user_id = s.user_id
WHERE ctx.org_id = $3 AND ctx.app_id = $4";

const CHANGE_SQL: &str = "\
SELECT outcome, session_id, org_id, app_id, user_id, expires_at, identity_verified,
       (SELECT d.device_id FROM sessions d WHERE d.token_digest = $1) AS device_id
FROM change_password($1, $2, $3, $4, $5, $6, $7, $8, $9)";

/// Changes the password of the identity `token`'s session was issued for and
/// rotates that session onto it, under `sessions` and `scope`'s grace.
///
/// The session is read first, without locks: it must be live in `scope`, its
/// identity verified and its credential the one a login for that identity
/// would verify. Then `new_password` must pass `passwords`, so a refused one
/// never verifies the current password. The current password is verified
/// outside any transaction, at the same cost as a login whatever the stored
/// verifier; a wrong one changes nothing. The new password is hashed outside
/// any transaction too. One transaction then re-checks all of it under locks,
/// revokes the old credential, adds the new one, rotates the session onto it,
/// revokes every other live session family of the user in the org and records
/// a `PasswordChange` event. A session another transaction is rotating or
/// ending at that moment is left to it: a rotation's successor inherits the
/// session's credential, so one issued with the revoked credential never
/// authenticates.
///
/// # Errors
///
/// [`PasswordChangeError::InvalidSession`],
/// [`PasswordChangeError::IdentityUnverified`],
/// [`PasswordChangeError::CredentialChanged`],
/// [`PasswordChangeError::InvalidPassword`] or
/// [`PasswordChangeError::InvalidCredentials`]; [`PasswordChangeError::Core`]
/// on query or hashing failure, including `lock_not_available` while the
/// presented session itself is mid-rotation or mid-logout (retry: nothing
/// changed).
pub async fn change_password(
    pool: &PgPool,
    scope: SessionScope,
    token: &SessionToken,
    change: PasswordChange<'_>,
    sessions: SessionConfig,
    passwords: &PasswordPolicy,
) -> Result<IssuedSession, PasswordChangeError> {
    let digest = token.digest();
    let snapshot: Option<(Uuid, String, bool, bool)> = sqlx::query_as(SNAPSHOT_SQL)
        .bind(&digest.as_bytes()[..])
        .bind(scope.unverified_grace.as_secs())
        .bind(scope.org_id)
        .bind(scope.app_id)
        .fetch_optional(pool)
        .await
        .map_err(crate::Error::from)?;
    let (credential, hash, verified, current) =
        snapshot.ok_or(PasswordChangeError::InvalidSession)?;
    verified.ok_or(PasswordChangeError::IdentityUnverified)?;
    current.ok_or(PasswordChangeError::CredentialChanged)?;
    passwords.check(change.new_password).map_err(PasswordChangeError::InvalidPassword)?;
    // Login's timing rule: verifying costs about the most expensive stored
    // verifier class, so the answer does not tell which one this principal has.
    refresh_refusal_cost(pool).await;
    observe_credential_cost(&hash);
    match verify_and_upgrade(hash, change.current_password.to_owned()).await {
        // The record is replaced below; an upgrade of it would be discarded.
        Ok(_) => {}
        Err(crate::Error::Auth(_)) => return Err(PasswordChangeError::InvalidCredentials),
        Err(infrastructure) => return Err(infrastructure.into()),
    }
    let new_hash = hash_password(change.new_password).await?;
    let successor = SessionToken::generate().map_err(|_| crate::Error::SessionTokenGeneration)?;
    let mut tx = pool
        .begin_with("BEGIN ISOLATION LEVEL READ COMMITTED")
        .await
        .map_err(crate::Error::from)?;
    let row = sqlx::query(CHANGE_SQL)
        .bind(&digest.as_bytes()[..])
        .bind(&successor.digest().as_bytes()[..])
        .bind(scope.org_id)
        .bind(scope.app_id)
        .bind(credential)
        .bind(&new_hash)
        .bind(sessions.ttl.as_secs())
        .bind(sessions.max_lifetime.as_secs())
        .bind(scope.unverified_grace.as_secs())
        .fetch_optional(&mut *tx)
        .await
        .map_err(crate::Error::from)?;
    let Some(row) = row else {
        tx.rollback().await.map_err(crate::Error::from)?;
        return Err(PasswordChangeError::InvalidSession);
    };
    // An unexpected outcome is a schema mismatch, not a decision.
    let refusal = match row.try_get("outcome").map_err(crate::Error::from)? {
        "changed" => {
            let session = successor_info(&row).map_err(crate::Error::from)?;
            tx.commit().await.map_err(crate::Error::from)?;
            return Ok(IssuedSession { session, token: successor });
        }
        "identity_unverified" => PasswordChangeError::IdentityUnverified,
        "credential_changed" => PasswordChangeError::CredentialChanged,
        other => unexpected("change_password", other).into(),
    };
    tx.rollback().await.map_err(crate::Error::from)?;
    Err(refusal)
}

impl fmt::Debug for PasswordChange<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordChange")
            .field("current_password", &"<redacted>")
            .field("new_password", &"<redacted>")
            .finish()
    }
}

#[cfg(test)]
mod tests;
