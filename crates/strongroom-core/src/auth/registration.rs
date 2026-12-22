//! Self-service registration, for the application's server on the service
//! listener.
//!
//! One new principal per external ID, with an unverified email identity and,
//! optionally, a password the kernel hashes itself.
//!
//! A namespace may also register usernames ([`register_username`]): a name the
//! registrant chose and a password, with no address. There is nothing to
//! verify, so the identity is `Verified` from the start; there is also nothing
//! to recover it by, and nothing to cancel.
//!
//! Without a password the principal has no password credential, so no password
//! logs it in; a recovery link, once the address is verified, sets the first.
//!
//! The receipt is keyed by the application's own external ID. Replaying the
//! same external ID and identity returns it and writes nothing, with or without
//! a password; the password is neither checked, hashed again nor replaced. A
//! registration whose address was never verified can be cancelled, which
//! deletes the principal it made.

use std::fmt;

use sha2::{Digest, Sha256};
use sqlx::{FromRow, PgPool};
use thiserror::Error;
use uuid::Uuid;

use super::password::hash_password;
use super::session::SessionScope;
use crate::config::{PasswordPolicy, PasswordRefusal};
use crate::domain::identity::{EMAIL_KIND, USERNAME_KIND, canonical, registrable_username};
use crate::machines::identity::IdentityState;

/// One registration, borrowed from the service request.
#[derive(Clone, Copy)]
pub struct RegistrationRequest<'a> {
    pub external_id: &'a str,
    pub identity_kind: &'a str,
    pub identity: &'a str,
    /// `None` registers the principal without a password credential. An empty
    /// password is a password, which the policy refuses.
    pub password: Option<&'a str>,
}

/// The principal a registration created, or the one an exact replay found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, FromRow)]
pub struct RegistrationReceipt {
    pub user_id: Uuid,
    pub identity_id: Uuid,
    /// The identity's current state, which a replay reports as it is now.
    pub identity_state: IdentityState,
    /// `false` for a replay: nothing was written.
    pub created: bool,
}

/// Why a registration was refused. Messages never carry the request.
#[derive(Debug, Error)]
pub enum RegistrationError {
    /// A malformed external ID, an identity kind the entry point does not
    /// register, an identity that is not a plausible mail address or a
    /// registrable username, or a username without a password.
    #[error("invalid registration request")]
    InvalidRequest,
    #[error("password refused: {0}")]
    InvalidPassword(PasswordRefusal),
    /// The external ID is already bound to a different identity.
    #[error("registration binding already exists with a different identity")]
    BindingConflict,
    /// Another principal already holds the identity.
    #[error("identity already belongs to another principal")]
    IdentityTaken,
    /// The namespace's app does not exist in its org: a deployment error.
    #[error("registration app does not belong to the namespace's org")]
    InvalidScope,
    /// Cancelling: no registration is bound to the external ID.
    #[error("no registration for this external ID")]
    NotFound,
    /// Cancelling: the address was verified, so the account is the person's.
    #[error("the registration's identity is already verified")]
    AlreadyVerified,
    /// Cancelling: the identity was disabled; it is left for an operator.
    #[error("the registration's identity is disabled")]
    IdentityDisabled,
    #[error(transparent)]
    Core(#[from] crate::Error),
}

/// A replayable receipt without the password, which a replay may not change.
#[derive(FromRow)]
struct Receipt {
    request_digest: Vec<u8>,
    user_id: Uuid,
    identity_id: Uuid,
    identity_state: IdentityState,
}

const RECEIPT_SQL: &str = "\
SELECT b.request_digest, b.user_id, b.identity_id, i.state AS identity_state
FROM registration_bindings b JOIN identities i ON i.id = b.identity_id
WHERE b.org_id = $1 AND b.app_id = $2 AND b.external_id = $3";

const IDENTITY_TAKEN_SQL: &str = "\
SELECT EXISTS (SELECT 1 FROM identities WHERE org_id = $1 AND kind = $2 AND value = $3)";

const REGISTER_SQL: &str = "\
SELECT user_id, identity_id, identity_state, created
FROM register_password_identity($1, $2, $3, $4, $5, $6, $7)";

const CANCEL_SQL: &str =
    "SELECT outcome, user_id, identity_id FROM cancel_registration($1, $2, $3)";

/// A cancelled registration: the principal that was deleted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cancellation {
    pub user_id: Uuid,
    pub identity_id: Uuid,
}

/// Registers one principal in `scope`, hashing the password, if any, with
/// Argon2id. Without one, no credential is created and nothing is hashed.
///
/// Known outcomes (a replay, a conflicting binding, a taken identity) are read
/// before the password policy and any hash work, so a retry costs a lookup and
/// a replay is answered even if the policy has since tightened. Hashing runs
/// outside any transaction; the writes and the `Register` event commit
/// together, and a concurrent registration of the same identity leaves exactly
/// one principal.
///
/// # Errors
///
/// [`RegistrationError`] naming the refusal, or [`RegistrationError::Core`]
/// for database and hashing failures.
pub async fn register(
    pool: &PgPool,
    scope: SessionScope,
    request: RegistrationRequest<'_>,
    passwords: &PasswordPolicy,
) -> Result<RegistrationReceipt, RegistrationError> {
    let identity = request.validate()?;
    create(pool, scope, request, identity, passwords).await
}

/// Registers one principal in `scope` under a username it chose, with a
/// password. Otherwise as [`register`]: the same receipt, replay and conflicts.
///
/// The identity is `Verified` on creation, because a username proves nothing
/// that a link could confirm, and an unverified identity stops logging in once
/// its grace ends. So [`cancel_registration`] refuses it, and no recovery link
/// reaches it. The operator's `replace-password` names it by its username or
/// its `external_id`.
///
/// The name must satisfy
/// [`registrable_username`],
/// and is not folded: an application that wants `Alice` to mean `alice`
/// lowercases before it registers and before it logs in.
///
/// # Errors
///
/// As [`register`]; [`RegistrationError::InvalidRequest`] also for a missing
/// password.
pub async fn register_username(
    pool: &PgPool,
    scope: SessionScope,
    request: RegistrationRequest<'_>,
    passwords: &PasswordPolicy,
) -> Result<RegistrationReceipt, RegistrationError> {
    let identity = request.validate_username()?;
    create(pool, scope, request, identity, passwords).await
}

/// The registration itself, for a request whose identity is already canonical
/// and valid for its kind.
async fn create(
    pool: &PgPool,
    scope: SessionScope,
    request: RegistrationRequest<'_>,
    identity: String,
    passwords: &PasswordPolicy,
) -> Result<RegistrationReceipt, RegistrationError> {
    let digest = request_digest(request.identity_kind, &identity);
    // Check ownership first: if a concurrent retry has made the identity
    // visible, the subsequent receipt lookup must see its binding too.
    let taken: bool = sqlx::query_scalar(IDENTITY_TAKEN_SQL)
        .bind(scope.org_id)
        .bind(request.identity_kind)
        .bind(&identity)
        .fetch_one(pool)
        .await
        .map_err(crate::Error::from)?;
    let receipt: Option<Receipt> = sqlx::query_as(RECEIPT_SQL)
        .bind(scope.org_id)
        .bind(scope.app_id)
        .bind(request.external_id)
        .fetch_optional(pool)
        .await
        .map_err(crate::Error::from)?;
    if let Some(receipt) = receipt {
        return receipt.replay(&digest);
    }
    if let Some(password) = request.password {
        passwords.check(password).map_err(RegistrationError::InvalidPassword)?;
    }
    (!taken).ok_or(RegistrationError::IdentityTaken)?;

    let hash = match request.password {
        Some(password) => Some(hash_password(password).await?),
        None => None,
    };
    let mut tx = pool
        .begin_with("BEGIN ISOLATION LEVEL READ COMMITTED")
        .await
        .map_err(crate::Error::from)?;
    let receipt = sqlx::query_as(REGISTER_SQL)
        .bind(scope.org_id)
        .bind(scope.app_id)
        .bind(request.external_id)
        .bind(request.identity_kind)
        .bind(&identity)
        .bind(&hash)
        .bind(&digest[..])
        .fetch_one(&mut *tx)
        .await
        .map_err(classify)?;
    tx.commit().await.map_err(crate::Error::from)?;
    Ok(receipt)
}

/// Withdraws the registration bound to `external_id` while its identity is unverified.
///
/// The user, account, grant, identity, credential (if any), links, sessions and receipt
/// are deleted in one transaction with a `RegistrationCancel` event; earlier
/// events are kept. The address and the external ID are free again afterwards.
///
/// # Errors
///
/// [`RegistrationError::NotFound`], [`RegistrationError::AlreadyVerified`] or
/// [`RegistrationError::IdentityDisabled`]; [`RegistrationError::Core`] for
/// database failures, including `lock_not_available` while one of the
/// principal's sessions is mid-rotation (retry).
pub async fn cancel_registration(
    pool: &PgPool,
    scope: SessionScope,
    external_id: &str,
) -> Result<Cancellation, RegistrationError> {
    valid_external_id(external_id).ok_or(RegistrationError::InvalidRequest)?;
    let mut tx = pool
        .begin_with("BEGIN ISOLATION LEVEL READ COMMITTED")
        .await
        .map_err(crate::Error::from)?;
    let (outcome, user_id, identity_id): (String, Option<Uuid>, Option<Uuid>) =
        sqlx::query_as(CANCEL_SQL)
            .bind(scope.org_id)
            .bind(scope.app_id)
            .bind(external_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(crate::Error::from)?;
    let refusal = match (outcome.as_str(), user_id, identity_id) {
        ("cancelled", Some(user_id), Some(identity_id)) => {
            tx.commit().await.map_err(crate::Error::from)?;
            return Ok(Cancellation { user_id, identity_id });
        }
        ("not_found", ..) => RegistrationError::NotFound,
        ("already_verified", ..) => RegistrationError::AlreadyVerified,
        ("identity_disabled", ..) => RegistrationError::IdentityDisabled,
        (other, ..) => RegistrationError::Core(crate::Error::Db(sqlx::Error::Protocol(format!(
            "unsupported cancel_registration outcome `{other}`"
        )))),
    };
    tx.rollback().await.map_err(crate::Error::from)?;
    Err(refusal)
}

/// 1 to 256 bytes, no surrounding whitespace, no control characters.
pub(crate) fn valid_external_id(external_id: &str) -> bool {
    !external_id.is_empty()
        && external_id.len() <= 256
        && external_id.trim() == external_id
        && !external_id.chars().any(char::is_control)
}

impl RegistrationRequest<'_> {
    /// Validate the registration fields and return the per-identity admission key's value.
    /// Namespace policy and password strength are checked separately.
    ///
    /// # Errors
    /// Returns [`RegistrationError::InvalidRequest`] for malformed registration fields.
    pub fn canonical_identity(&self) -> Result<String, RegistrationError> {
        match self.identity_kind {
            USERNAME_KIND => self.validate_username(),
            EMAIL_KIND => self.validate(),
            _ => Err(RegistrationError::InvalidRequest),
        }
    }

    /// The canonical identity, after checking every field but the password.
    fn validate(&self) -> Result<String, RegistrationError> {
        (valid_external_id(self.external_id) && self.identity_kind == EMAIL_KIND)
            .ok_or(RegistrationError::InvalidRequest)?;
        let identity = canonical(self.identity_kind, self.identity)
            .map_err(|_| RegistrationError::InvalidRequest)?;
        plausible_email(&identity).ok_or(RegistrationError::InvalidRequest)?;
        Ok(identity)
    }

    /// The username, after checking every field but the password's strength.
    /// It is compared as given: surrounding whitespace is refused, not trimmed.
    fn validate_username(&self) -> Result<String, RegistrationError> {
        (valid_external_id(self.external_id)
            && self.identity_kind == USERNAME_KIND
            && self.password.is_some()
            && registrable_username(self.identity))
        .ok_or(RegistrationError::InvalidRequest)?;
        Ok(self.identity.to_owned())
    }
}

/// One `@` splitting a non-empty local part from a dotted, non-empty domain,
/// no whitespace, at most 254 bytes (the SMTP path limit). Deliverability is the
/// application's concern: it sends the mail.
fn plausible_email(address: &str) -> bool {
    let Some((local, domain)) = address.rsplit_once('@') else {
        return false;
    };
    address.len() <= 254
        && !local.is_empty()
        && !local.contains('@')
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && !address.chars().any(char::is_whitespace)
}

/// The receipt covers the identity only: a replay may carry another password.
fn request_digest(kind: &str, identity: &str) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"strongroom:registration:request:v1:");
    super::hash_fields(&mut hash, [kind, identity]);
    hash.finalize().into()
}

impl Receipt {
    fn replay(self, digest: &[u8; 32]) -> Result<RegistrationReceipt, RegistrationError> {
        (self.request_digest == digest).ok_or(RegistrationError::BindingConflict)?;
        Ok(RegistrationReceipt {
            user_id: self.user_id,
            identity_id: self.identity_id,
            identity_state: self.identity_state,
            created: false,
        })
    }
}

fn classify(error: sqlx::Error) -> RegistrationError {
    if let Some(db) = error.as_database_error() {
        match db.code().as_deref() {
            Some("P1001") => return RegistrationError::InvalidScope,
            Some("P1005") => return RegistrationError::BindingConflict,
            Some("P1013") => return RegistrationError::InvalidRequest,
            _ if super::identity_taken(db) => return RegistrationError::IdentityTaken,
            _ => {}
        }
    }
    RegistrationError::Core(error.into())
}

impl fmt::Debug for RegistrationRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegistrationRequest")
            .field("external_id", &self.external_id)
            .field("identity_kind", &self.identity_kind)
            .field("identity", &self.identity)
            .field("password", &self.password.map(|_| "<redacted>"))
            .finish()
    }
}

#[cfg(test)]
mod tests;
