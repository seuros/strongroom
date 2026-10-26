//! Replacing an imported principal's password, for trusted database operators.
//!
//! The principal is found through its provisioning binding alone, never by
//! identity value. Its active password credential is revoked and a new one holds
//! the replacement hash; sessions bound to the old credential stop authenticating
//! because every session read requires it to be active.

use std::fmt;

use serde::Deserialize;
use sqlx::PgPool;
use thiserror::Error;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::password::validate_import_hash;
use super::provision::{MAX_DOCUMENT_BYTES, secret_hash, valid_binding};

/// A new password hash for the principal an earlier import bound to this key.
///
/// With `expected_password_hash`, the replacement only happens while the
/// principal's active credential still holds that hash: once the kernel took
/// the password over (a login upgraded the hash, a recovery or password change
/// replaced it), an older hash from the importer must not overwrite it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasswordReplacement {
    org_id: Uuid,
    app_id: Uuid,
    source: String,
    external_id: String,
    #[serde(deserialize_with = "secret_hash")]
    password_hash: Zeroizing<String>,
    #[serde(default, deserialize_with = "optional_secret_hash")]
    expected_password_hash: Option<Zeroizing<String>>,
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
    #[error("the provisioned identity has no active password credential to replace")]
    NoActiveCredential,
    /// The active credential no longer holds `expected_password_hash`: the
    /// kernel owns this password now. Nothing was written.
    #[error("the active password credential no longer holds the expected hash")]
    CredentialChanged,
    #[error("password replacement database operation failed")]
    Database(#[source] sqlx::Error),
}

/// `replace_provisioned_password`'s row: outcome, user, identity, active
/// credential and, only when it replaced one, the credential it revoked.
type ReplacementRow = (String, Uuid, Uuid, Uuid, Option<Uuid>);

impl fmt::Debug for ReplacementError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl fmt::Debug for ReplacementFields {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ReplacementFields(<redacted>)")
    }
}

impl fmt::Debug for PasswordReplacement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PasswordReplacement(<redacted>)")
    }
}

impl PasswordReplacement {
    /// Parses a bounded TOML document, masking parser errors that can echo secrets.
    ///
    /// # Errors
    ///
    /// Refuses malformed/oversized input, an invalid binding key, and any hash
    /// the importer would refuse.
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
            source: scoped.source,
            external_id: scoped.external_id,
            password_hash: scoped.password_hash,
            expected_password_hash: Some(scoped.expected_password_hash),
        };
        request.validate()?;
        Ok(request)
    }

    fn validate(&self) -> Result<(), ReplacementError> {
        (valid_binding(self.org_id, self.app_id, &self.source, &self.external_id)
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

/// Replaces the password of the principal provisioned under the request's binding.
///
/// Caller must be a trusted database operator, or the application's server on
/// the service listener. The provisioning receipt is kept as is, so replaying
/// the original import afterwards returns it without writing. No other state
/// changes. `commit = false` executes the same locks, constraints and audit
/// path, then rolls it back. A request for the hash already active is
/// [`ReplacementOutcome::Unchanged`], whatever it expected.
///
/// # Errors
///
/// Refuses invalid input, an unknown binding, a principal without an active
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
    let row: ReplacementRow = sqlx::query_as(
        "SELECT outcome, user_id, identity_id, credential_id, revoked_credential_id
         FROM replace_provisioned_password($1,$2,$3,$4,$5,$6)",
    )
    .bind(request.org_id)
    .bind(request.app_id)
    .bind(&request.source)
    .bind(&request.external_id)
    .bind(request.password_hash.as_str())
    .bind(request.expected_password_hash.as_ref().map(|expected| expected.as_str()))
    .fetch_one(&mut *tx)
    .await
    .map_err(classify)?;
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
            _ => {}
        }
    }
    ReplacementError::Database(error)
}

#[cfg(test)]
mod tests;
