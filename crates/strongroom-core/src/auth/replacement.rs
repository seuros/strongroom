//! Replacing a principal's password, for trusted database operators.
//!
//! An imported principal is found through its provisioning binding, never by
//! identity value. One that holds a username can also be named by it: a
//! username has no address for a recovery link, and an account that registered
//! itself has no provisioning binding. So can a member found through the
//! `external_id` the application registered it under: an email-only member has
//! neither a binding nor a username. In every case the active password
//! credential is revoked and a new one holds the replacement hash; sessions bound to the old credential stop authenticating
//! because every session read requires it to be active.

use std::fmt;

use serde::Deserialize;
use sqlx::PgPool;
use thiserror::Error;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::password::validate_import_hash;
use super::provision::{MAX_DOCUMENT_BYTES, secret_hash, valid_binding};
use super::registration::valid_external_id;
use crate::domain::identity::registrable_username;

/// A new password hash for one principal.
///
/// The principal is the one an earlier import bound to `source` and
/// `external_id`, the one holding `username`, or the one registered under
/// `external_id` alone. A document names exactly one of the three.
///
/// With `expected_password_hash`, the replacement only happens while the
/// principal's active credential still holds that hash: once the kernel took
/// the password over (a login upgraded the hash, a recovery or password change
/// replaced it), an older hash from the importer must not overwrite it.
#[derive(Deserialize)]
#[serde(try_from = "Document")]
pub struct PasswordReplacement {
    org_id: Uuid,
    app_id: Uuid,
    target: Target,
    password_hash: Zeroizing<String>,
    expected_password_hash: Option<Zeroizing<String>>,
}

/// Whose password: exactly one locator.
enum Target {
    /// The provisioning binding an import recorded.
    Binding { source: String, external_id: String },
    /// The live username a member of the app signs in with.
    Username(String),
    /// The registration binding the service API recorded.
    Registration { external_id: String },
}

/// The document as written, before its locator is known to be exactly one.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    org_id: Uuid,
    app_id: Uuid,
    source: Option<String>,
    external_id: Option<String>,
    username: Option<String>,
    #[serde(deserialize_with = "secret_hash")]
    password_hash: Zeroizing<String>,
    #[serde(default, deserialize_with = "optional_secret_hash")]
    expected_password_hash: Option<Zeroizing<String>>,
}

impl TryFrom<Document> for PasswordReplacement {
    type Error = ReplacementError;

    fn try_from(document: Document) -> Result<Self, Self::Error> {
        let target = match (document.source, document.external_id, document.username) {
            (Some(source), Some(external_id), None) => Target::Binding { source, external_id },
            (None, Some(external_id), None) => Target::Registration { external_id },
            (None, None, Some(username)) => Target::Username(username),
            _ => return Err(ReplacementError::InvalidDocument),
        };
        Ok(Self {
            org_id: document.org_id,
            app_id: document.app_id,
            target,
            password_hash: document.password_hash,
            expected_password_hash: document.expected_password_hash,
        })
    }
}

/// The service API's replacement: always conditional, and without `org_id`
/// and `app_id`, which the namespace supplies. Parse it with any serde format,
/// then scope it with [`PasswordReplacement::scoped`].
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplacementFields {
    source: String,
    external_id: String,
    #[serde(deserialize_with = "secret_hash")]
    expected_password_hash: Zeroizing<String>,
    #[serde(deserialize_with = "secret_hash")]
    password_hash: Zeroizing<String>,
}

/// Safe, secret-free result. A preview's new credential ID is provisional and
/// must not be bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplacementOutcome {
    /// `revoked_credential_id` was revoked and `credential_id` holds the new hash.
    Replaced { user_id: Uuid, identity_id: Uuid, credential_id: Uuid, revoked_credential_id: Uuid },
    /// The active credential already holds this exact hash; nothing was written.
    Unchanged { user_id: Uuid, identity_id: Uuid, credential_id: Uuid },
}

/// Fixed refusal messages; never include the document, identity or hash.
#[derive(Error)]
pub enum ReplacementError {
    #[error("invalid password replacement document")]
    InvalidDocument,
    #[error(
        "no provisioning binding for this org_id/app_id/source/external_id: \
         only imported accounts can have their password replaced"
    )]
    UnknownBinding,
    #[error(
        "no member of this org_id/app_id holds this username: a former name \
         left by a rename does not name its account"
    )]
    UnknownUsername,
    #[error(
        "no registration binds this external_id in this org_id/app_id: only an account \
         the application registered can be named by it"
    )]
    UnknownRegistration,
    #[error("the account has no active password credential to replace")]
    NoActiveCredential,
    /// The active credential no longer holds `expected_password_hash`: the
    /// kernel owns this password now. Nothing was written.
    #[error("the active password credential no longer holds the expected hash")]
    CredentialChanged,
    #[error("password replacement database operation failed")]
    Database(#[source] sqlx::Error),
}

/// The replacement functions' shared row: outcome, user, identity, active
/// credential and, only when it replaced one, the credential it revoked.
type ReplacementRow = (String, Uuid, Uuid, Uuid, Option<Uuid>);

impl fmt::Debug for ReplacementError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

crate::redacted::redacted_debug!(ReplacementFields);
crate::redacted::redacted_debug!(PasswordReplacement);

impl PasswordReplacement {
    /// Parses a bounded TOML document, masking parser errors that can echo secrets.
    ///
    /// # Errors
    ///
    /// Refuses malformed/oversized input, a document naming both a binding and
    /// a username or neither, an invalid binding key, a username nobody could
    /// have registered, and any hash the importer would refuse.
    pub fn from_toml(document: &str) -> Result<Self, ReplacementError> {
        if document.len() > MAX_DOCUMENT_BYTES {
            return Err(ReplacementError::InvalidDocument);
        }
        let request: Self =
            toml::from_str(document).map_err(|_| ReplacementError::InvalidDocument)?;
        request.validate()?;
        Ok(request)
    }

    /// The conditional replacement `scoped` names, for the namespace bound to
    /// `org_id` and `app_id`.
    ///
    /// # Errors
    ///
    /// Refuses an invalid binding key, and any hash the importer would refuse.
    pub fn scoped(
        org_id: Uuid,
        app_id: Uuid,
        scoped: ReplacementFields,
    ) -> Result<Self, ReplacementError> {
        let request = Self {
            org_id,
            app_id,
            target: Target::Binding { source: scoped.source, external_id: scoped.external_id },
            password_hash: scoped.password_hash,
            expected_password_hash: Some(scoped.expected_password_hash),
        };
        request.validate()?;
        Ok(request)
    }

    fn validate(&self) -> Result<(), ReplacementError> {
        let located = match &self.target {
            Target::Binding { source, external_id } => {
                valid_binding(self.org_id, self.app_id, source, external_id)
            }
            Target::Registration { external_id } => {
                !self.org_id.is_nil() && !self.app_id.is_nil() && valid_external_id(external_id)
            }
            Target::Username(username) => {
                !self.org_id.is_nil() && !self.app_id.is_nil() && registrable_username(username)
            }
        };
        (located
            && validate_import_hash(&self.password_hash).is_ok()
            && self
                .expected_password_hash
                .as_ref()
                .is_none_or(|expected| validate_import_hash(expected).is_ok()))
        .ok_or(ReplacementError::InvalidDocument)
    }
}

fn optional_secret_hash<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Zeroizing<String>>, D::Error> {
    secret_hash(deserializer).map(Some)
}

/// Replaces the password of the principal the request names, by provisioning
/// binding, by username or by registration binding.
///
/// Caller must be a trusted database operator, or the application's server on
/// the service listener (which can only name a binding). The provisioning or
/// registration receipt is kept as is, so replaying the original import or
/// registration afterwards returns it without writing. No other state
/// changes. `commit = false` executes the same locks, constraints and audit
/// path, then rolls it back. A request for the hash already active is
/// [`ReplacementOutcome::Unchanged`], whatever it expected.
///
/// # Errors
///
/// Refuses invalid input, an unknown binding, username or registration, a principal without an active
/// password credential, a credential that no longer holds the expected hash,
/// or database errors.
pub async fn replace_password(
    pool: &PgPool,
    request: &PasswordReplacement,
    commit: bool,
) -> Result<ReplacementOutcome, ReplacementError> {
    request.validate()?;
    let mut tx = pool
        .begin_with("BEGIN ISOLATION LEVEL READ COMMITTED")
        .await
        .map_err(ReplacementError::Database)?;
    let hash = request.password_hash.as_str();
    let expected = request.expected_password_hash.as_ref().map(|expected| expected.as_str());
    let query = match &request.target {
        Target::Binding { source, external_id } => sqlx::query_as(
            "SELECT outcome, user_id, identity_id, credential_id, revoked_credential_id
             FROM replace_provisioned_password($1,$2,$3,$4,$5,$6)",
        )
        .bind(request.org_id)
        .bind(request.app_id)
        .bind(source)
        .bind(external_id),
        Target::Registration { external_id } => sqlx::query_as(
            "SELECT outcome, user_id, identity_id, credential_id, revoked_credential_id
             FROM replace_registered_password($1,$2,$3,$4,$5)",
        )
        .bind(request.org_id)
        .bind(request.app_id)
        .bind(external_id),
        Target::Username(username) => sqlx::query_as(
            "SELECT outcome, user_id, identity_id, credential_id, revoked_credential_id
             FROM replace_username_password($1,$2,$3,$4,$5)",
        )
        .bind(request.org_id)
        .bind(request.app_id)
        .bind(username),
    };
    let row: ReplacementRow =
        query.bind(hash).bind(expected).fetch_one(&mut *tx).await.map_err(classify)?;
    if commit { tx.commit().await } else { tx.rollback().await }
        .map_err(ReplacementError::Database)?;
    outcome(row)
}

fn outcome(
    (outcome, user_id, identity_id, credential_id, revoked): ReplacementRow,
) -> Result<ReplacementOutcome, ReplacementError> {
    match (outcome.as_str(), revoked) {
        ("replaced", Some(revoked_credential_id)) => Ok(ReplacementOutcome::Replaced {
            user_id,
            identity_id,
            credential_id,
            revoked_credential_id,
        }),
        ("unchanged", None) => {
            Ok(ReplacementOutcome::Unchanged { user_id, identity_id, credential_id })
        }
        ("credential_changed", None) => Err(ReplacementError::CredentialChanged),
        (other, _) => Err(ReplacementError::Database(sqlx::Error::Protocol(format!(
            "unsupported replace_provisioned_password outcome `{other}`"
        )))),
    }
}

fn classify(error: sqlx::Error) -> ReplacementError {
    if let Some(db) = error.as_database_error() {
        match db.code().as_deref() {
            Some("P1003") => return ReplacementError::UnknownBinding,
            Some("P1004") => return ReplacementError::NoActiveCredential,
            Some("P1023") => return ReplacementError::UnknownUsername,
            Some("P1024") => return ReplacementError::UnknownRegistration,
            _ => {}
        }
    }
    ReplacementError::Database(error)
}

#[cfg(test)]
mod tests;
