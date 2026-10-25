//! Email verification links: a one-time bearer token the application mails,
//! and that a browser presents once to verify the identity it was issued for.
//!
//! Only the token's digest is stored. Issuing revokes the identity's earlier
//! links; following one consumes it and moves the identity from `Unverified`
//! to `Verified`.

use std::fmt;
use std::str::FromStr;

use jiff::Timestamp;
use sqlx::{FromRow, PgPool};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::secret::{Kind, Secret};
use super::session::SessionScope;
use crate::config::VerificationTtl;
use crate::error::Error;

const VERIFICATION: Kind = Kind { prefix: "srv1_", domain: b"strongroom:verification:v1:" };

/// A verification link's secret. No `Display`, `Clone` or serialization.
pub struct VerificationToken {
    secret: Secret,
}

/// A presented string that is not a verification token. It never echoes one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid verification token")]
pub struct InvalidVerificationToken;

/// A committed link and the secret to mail.
#[derive(Debug)]
pub struct IssuedVerification {
    pub token: VerificationToken,
    pub token_id: Uuid,
    pub identity_id: Uuid,
    pub expires_at: Timestamp,
}

/// What a request for a new link found.
#[derive(Debug)]
pub enum Issue {
    Issued(IssuedVerification),
    /// No account in this namespace, or no email identity that can be verified.
    NotFound,
    /// The identity is verified already; nothing was written.
    AlreadyVerified,
}

/// What following a link did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verify {
    /// The link was consumed and its identity is verified now.
    Verified,
    /// The link was consumed earlier (a mail scanner, a second click) and its
    /// identity is verified: nothing changed.
    AlreadyVerified,
    /// The link is past its expiry: nothing changed.
    Expired,
    /// Unknown, revoked or foreign, or its identity is disabled: nothing changed.
    Invalid,
}

#[derive(FromRow)]
struct IssueRow {
    outcome: String,
    token_id: Option<Uuid>,
    identity_id: Option<Uuid>,
    expires_at: Option<jiff_sqlx::Timestamp>,
}

const ISSUE_SQL: &str = "\
SELECT outcome, token_id, identity_id, expires_at
FROM issue_verification_token($1, $2, $3, $4, $5)";

const CONSUME_SQL: &str = "SELECT outcome FROM consume_verification_token($1, $2, $3)";

impl VerificationToken {
    /// Exact wire length: a five-byte prefix plus 43 base64url characters.
    pub const WIRE_LEN: usize = VERIFICATION.wire_len();

    /// Generates a fresh 256-bit secret using OS cryptographic randomness.
    ///
    /// # Errors
    ///
    /// [`Error::VerificationTokenGeneration`] when the OS random source fails.
    pub fn generate() -> Result<Self, Error> {
        Secret::generate()
            .map(|secret| Self { secret })
            .map_err(|_| Error::VerificationTokenGeneration)
    }

    /// The wire form to mail, in a buffer zeroized on drop. Never log it.
    #[must_use]
    pub fn expose(&self) -> Zeroizing<String> {
        self.secret.expose(&VERIFICATION)
    }

    fn digest(&self) -> [u8; 32] {
        self.secret.digest(&VERIFICATION)
    }
}

impl FromStr for VerificationToken {
    type Err = InvalidVerificationToken;

    fn from_str(wire: &str) -> Result<Self, Self::Err> {
        Secret::parse(&VERIFICATION, wire)
            .map(|secret| Self { secret })
            .ok_or(InvalidVerificationToken)
    }
}

impl fmt::Debug for VerificationToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VerificationToken(<redacted>)")
    }
}

/// Issues a link for `user_id`'s email identity in `scope`, valid for `ttl`.
///
/// The user must have an account in the scope's org and a grant in its app.
/// Earlier unconsumed links of that identity are revoked in the same
/// transaction, which also records a `VerificationIssue` event.
///
/// # Errors
///
/// [`Error::Db`] on query failure, [`Error::VerificationTokenGeneration`] when
/// the OS random source fails.
pub async fn issue_verification(
    pool: &PgPool,
    scope: SessionScope,
    user_id: Uuid,
    ttl: VerificationTtl,
) -> Result<Issue, Error> {
    let token = VerificationToken::generate()?;
    let mut tx = pool.begin_with("BEGIN ISOLATION LEVEL READ COMMITTED").await?;
    let row: IssueRow = sqlx::query_as(ISSUE_SQL)
        .bind(scope.org_id)
        .bind(scope.app_id)
        .bind(user_id)
        .bind(&token.digest()[..])
        .bind(ttl.as_secs())
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    match (row.outcome.as_str(), row.token_id, row.identity_id, row.expires_at) {
        ("issued", Some(token_id), Some(identity_id), Some(expires_at)) => {
            Ok(Issue::Issued(IssuedVerification {
                token,
                token_id,
                identity_id,
                expires_at: expires_at.to_jiff(),
            }))
        }
        ("not_found", ..) => Ok(Issue::NotFound),
        ("already_verified", ..) => Ok(Issue::AlreadyVerified),
        (other, ..) => Err(unexpected("issue_verification_token", other)),
    }
}

/// Follows a link presented in `scope`: consumes it once and verifies its
/// identity. Nothing but that token and that identity changes.
///
/// # Errors
///
/// [`Error::Db`] on query failure or an outcome the schema should not return.
pub async fn consume_verification(
    pool: &PgPool,
    scope: SessionScope,
    token: &VerificationToken,
) -> Result<Verify, Error> {
    let mut tx = pool.begin_with("BEGIN ISOLATION LEVEL READ COMMITTED").await?;
    let outcome: String = sqlx::query_scalar(CONSUME_SQL)
        .bind(scope.org_id)
        .bind(scope.app_id)
        .bind(&token.digest()[..])
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    match outcome.as_str() {
        "verified" => Ok(Verify::Verified),
        "already_verified" => Ok(Verify::AlreadyVerified),
        "expired" => Ok(Verify::Expired),
        "invalid" => Ok(Verify::Invalid),
        other => Err(unexpected("consume_verification_token", other)),
    }
}

/// An outcome this build does not know: a schema mismatch, not a decision.
fn unexpected(function: &str, outcome: &str) -> Error {
    Error::Db(sqlx::Error::Protocol(format!("unsupported {function} outcome `{outcome}`")))
}

#[cfg(test)]
mod tests;
