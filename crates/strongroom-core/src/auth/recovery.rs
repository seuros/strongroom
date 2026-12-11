//! Password recovery links: a one-time bearer token the application mails,
//! and that a browser presents once, with a new password, to replace the
//! password of the identity it was issued for.
//!
//! Only the token's digest is stored. Issuing revokes the identity's earlier
//! recovery links. Completing one replaces the identity's password credential
//! and revokes sessions across the org (see [`complete_recovery`] for concurrent
//! rotations). A principal registered without a password, which never had a
//! password credential, gets its first through the identity on its receipt;
//! no other principal without a password does (a federated one must not gain
//! a password beside its identity provider).
//!
//! Only a verified identity recovers. An unverified one may have been
//! registered by anyone: recovering it would hand the mailbox's owner whatever
//! that registrant prepared, so the application cancels the registration and
//! lets the owner register afresh instead.

use jiff::Timestamp;
use sqlx::{FromRow, PgPool};
use thiserror::Error;
use uuid::Uuid;

use super::password::hash_password;
use super::secret::{Kind, link_token};
use super::session::SessionScope;
use super::verification::unexpected;
use crate::config::{PasswordPolicy, PasswordRefusal, RecoveryTtl};
use crate::domain::identity::{EMAIL_KIND, canonical};

const RECOVERY: Kind = Kind { prefix: "srr1_", domain: b"strongroom:recovery:v1:" };

link_token! {
    /// A recovery link's secret. No `Display`, `Clone` or serialization.
    pub struct RecoveryToken;
    /// A presented string that is not a recovery token. It never echoes one.
    pub struct InvalidRecoveryToken = "invalid recovery token";
    kind: RECOVERY,
    generation: crate::Error::RecoveryTokenGeneration,
}

/// A committed recovery link and the secret to mail.
#[derive(Debug)]
pub struct IssuedRecovery {
    pub token: RecoveryToken,
    pub token_id: Uuid,
    pub user_id: Uuid,
    pub identity_id: Uuid,
    pub expires_at: Timestamp,
}

/// What a request for a recovery link found.
#[derive(Debug)]
pub enum RecoveryIssue {
    Issued(IssuedRecovery),
    /// No such identity in the namespace, or its account, grant, identity or
    /// password credential is not usable (a passwordless registrant with no
    /// password credential at all is usable; any other principal without
    /// one is not): nothing was written.
    NotFound,
    /// The identity is usable but unverified: nothing was written.
    Unverified,
}

/// What presenting a recovery link did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recover {
    /// The link was consumed and the password replaced.
    Recovered,
    /// The link is past its expiry: nothing changed.
    Expired,
    /// Unknown, used, revoked or foreign, or its principal is no longer
    /// usable or its identity not verified: nothing changed.
    Invalid,
}

/// Why a recovery request was refused. Messages never carry the request.
#[derive(Debug, Error)]
pub enum RecoveryError {
    /// An identity kind other than `email`, or a value no identity can hold.
    #[error("invalid recovery request")]
    InvalidRequest,
    /// The `[passwords]` policy refused the new password; the link is unused.
    #[error("password refused: {0}")]
    InvalidPassword(PasswordRefusal),
    #[error(transparent)]
    Core(#[from] crate::Error),
}

#[derive(FromRow)]
struct IssueRow {
    outcome: String,
    token_id: Option<Uuid>,
    user_id: Option<Uuid>,
    identity_id: Option<Uuid>,
    expires_at: Option<jiff_sqlx::Timestamp>,
}

const ISSUE_SQL: &str = "\
SELECT outcome, token_id, user_id, identity_id, expires_at
FROM issue_recovery_token($1, $2, $3, $4, $5, $6)";

/// A lock-free look at the link before any hash work: `complete_recovery`
/// checks all of it again under locks.
const PEEK_SQL: &str = "\
SELECT CASE WHEN t.state <> 'Issued' OR i.state <> 'Verified' THEN 'invalid'
            WHEN t.expires_at <= clock_timestamp() THEN 'expired'
            ELSE 'live' END
FROM tokens t JOIN identities i ON i.id = t.identity_id AND i.user_id = t.user_id
WHERE t.token_digest = $1 AND t.kind = 'recovery' AND t.org_id = $2 AND t.app_id = $3";

const COMPLETE_SQL: &str = "SELECT outcome FROM complete_recovery($1, $2, $3, $4)";

/// Issues a recovery link for the email identity `identity` in `scope`, valid
/// for `ttl`.
///
/// The identity must belong to an `Active` account with a `Granted` grant in
/// the scope's app and either an active password credential or, for a
/// principal recovering through its passwordless registration identity, none at
/// all (not even a revoked one, nor one bound to another identity), and must be
/// verified: an otherwise usable unverified one is [`RecoveryIssue::Unverified`].
/// Earlier unconsumed recovery links of that identity are revoked in the same
/// transaction, which also records a `RecoveryIssue` event.
///
/// # Errors
///
/// [`RecoveryError::InvalidRequest`] for another identity kind or a value no
/// identity can hold; [`RecoveryError::Core`] on query failure or when the OS
/// random source fails.
pub async fn issue_recovery(
    pool: &PgPool,
    scope: SessionScope,
    identity_kind: &str,
    identity: &str,
    ttl: RecoveryTtl,
) -> Result<RecoveryIssue, RecoveryError> {
    (identity_kind == EMAIL_KIND).ok_or(RecoveryError::InvalidRequest)?;
    let identity = canonical(identity_kind, identity).map_err(|_| RecoveryError::InvalidRequest)?;
    let token = RecoveryToken::generate()?;
    let mut tx = pool
        .begin_with("BEGIN ISOLATION LEVEL READ COMMITTED")
        .await
        .map_err(crate::Error::from)?;
    let row: IssueRow = sqlx::query_as(ISSUE_SQL)
        .bind(scope.org_id)
        .bind(scope.app_id)
        .bind(identity_kind)
        .bind(&identity)
        .bind(&token.digest()[..])
        .bind(ttl.as_secs())
        .fetch_one(&mut *tx)
        .await
        .map_err(crate::Error::from)?;
    tx.commit().await.map_err(crate::Error::from)?;
    match (row.outcome.as_str(), row.token_id, row.user_id, row.identity_id, row.expires_at) {
        ("issued", Some(token_id), Some(user_id), Some(identity_id), Some(expires_at)) => {
            Ok(RecoveryIssue::Issued(IssuedRecovery {
                token,
                token_id,
                user_id,
                identity_id,
                expires_at: expires_at.to_jiff(),
            }))
        }
        ("not_found", ..) => Ok(RecoveryIssue::NotFound),
        ("unverified", ..) => Ok(RecoveryIssue::Unverified),
        (other, ..) => Err(unexpected("issue_recovery_token", other).into()),
    }
}

/// Completes a recovery presented in `scope`: consumes the link once and sets
/// `password` as the identity's password.
///
/// The link is read first without locks, so an unknown, used or expired one
/// costs no hash work, then `password` must pass `passwords` (a refusal leaves
/// the link unused). The new password is hashed outside any transaction; the
/// transaction then re-checks everything under locks and, in one commit,
/// consumes the link, revokes the old password credential (a passwordless
/// registrant gets its first, bound to the identity) and adds the new one,
/// revokes every live session of the user in the org (in any of its apps,
/// whatever credential issued it) and the user's other recovery links, and
/// records a `RecoveryComplete` event. A link whose identity is not verified
/// (issued before version 12, or whose identity changed since) is
/// [`Recover::Invalid`]. A session another transaction is rotating or
/// ending at that moment is left to it: a rotation's successor inherits the
/// session's credential, so one issued with the revoked credential never
/// authenticates. A rotation using any credential recovery leaves active
/// (including another password, a passkey or a federated credential) can
/// leave a live successor. A first password skips nothing: it fails
/// with `lock_not_available` (retry; the link is unused) instead.
///
/// # Errors
///
/// [`RecoveryError::InvalidPassword`] naming the policy's reason;
/// [`RecoveryError::Core`] on query or hashing failure.
pub async fn complete_recovery(
    pool: &PgPool,
    scope: SessionScope,
    token: &RecoveryToken,
    password: &str,
    passwords: &PasswordPolicy,
) -> Result<Recover, RecoveryError> {
    let digest = token.digest();
    let peeked: Option<String> = sqlx::query_scalar(PEEK_SQL)
        .bind(&digest[..])
        .bind(scope.org_id)
        .bind(scope.app_id)
        .fetch_optional(pool)
        .await
        .map_err(crate::Error::from)?;
    match peeked.as_deref() {
        Some("live") => {}
        Some("expired") => return Ok(Recover::Expired),
        Some("invalid") | None => return Ok(Recover::Invalid),
        Some(other) => return Err(unexpected("recovery peek", other).into()),
    }
    passwords.check(password).map_err(RecoveryError::InvalidPassword)?;
    let hash = hash_password(password).await?;
    let mut tx = pool
        .begin_with("BEGIN ISOLATION LEVEL READ COMMITTED")
        .await
        .map_err(crate::Error::from)?;
    let outcome: String = sqlx::query_scalar(COMPLETE_SQL)
        .bind(scope.org_id)
        .bind(scope.app_id)
        .bind(&digest[..])
        .bind(&hash)
        .fetch_one(&mut *tx)
        .await
        .map_err(crate::Error::from)?;
    let decided = match outcome.as_str() {
        "recovered" => Recover::Recovered,
        "expired" => Recover::Expired,
        "invalid" => Recover::Invalid,
        other => return Err(unexpected("complete_recovery", other).into()),
    };
    // A refusal wrote nothing, so committing it changes nothing either.
    tx.commit().await.map_err(crate::Error::from)?;
    Ok(decided)
}

#[cfg(test)]
mod tests;
