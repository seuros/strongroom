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
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasswordReplacement {
    org_id: Uuid,
    app_id: Uuid,
    source: String,
    external_id: String,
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
    #[error("password replacement database operation failed")]
    Database(#[source] sqlx::Error),
}

/// `replace_provisioned_password`'s row: user, identity, active credential and,
/// only when it replaced one, the credential it revoked.
type ReplacementRow = (Uuid, Uuid, Uuid, Option<Uuid>);

impl fmt::Debug for ReplacementError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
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

    fn validate(&self) -> Result<(), ReplacementError> {
        (valid_binding(self.org_id, self.app_id, &self.source, &self.external_id)
            && validate_import_hash(&self.password_hash).is_ok())
        .ok_or(ReplacementError::InvalidDocument)
    }
}

/// Replaces the password of the principal provisioned under the request's binding.
///
/// Caller must be a trusted database operator. The provisioning receipt is
/// kept as is, so replaying the original import afterwards returns it without
/// writing. No other state changes. `commit = false` executes the same locks,
/// constraints and audit path, then rolls it back.
///
/// # Errors
///
/// Refuses invalid input, an unknown binding, a principal without an active
/// password credential, or database errors.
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
        "SELECT user_id, identity_id, credential_id, revoked_credential_id
         FROM replace_provisioned_password($1,$2,$3,$4,$5)",
    )
    .bind(request.org_id)
    .bind(request.app_id)
    .bind(&request.source)
    .bind(&request.external_id)
    .bind(request.password_hash.as_str())
    .fetch_one(&mut *tx)
    .await
    .map_err(classify)?;
    if commit { tx.commit().await } else { tx.rollback().await }
        .map_err(ReplacementError::Database)?;
    Ok(outcome(row))
}

fn outcome((user_id, identity_id, credential_id, revoked): ReplacementRow) -> ReplacementOutcome {
    revoked.map_or(
        ReplacementOutcome::Unchanged { user_id, identity_id, credential_id },
        |revoked_credential_id| ReplacementOutcome::Replaced {
            user_id,
            identity_id,
            credential_id,
            revoked_credential_id,
        },
    )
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
