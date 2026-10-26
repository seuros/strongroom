//! Create-only provisioning for trusted database operators, never public callers.
//!
//! A binding is scoped by org/app/source/external ID. Exact retries return its
//! receipt; changed requests conflict rather than overwriting current auth state.

use std::fmt;

use serde::Deserialize;
use sha2::{Digest, Sha256};
use sqlx::{FromRow, PgPool};
use thiserror::Error;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::password::validate_import_hash;
use crate::domain::identity::canonical;
use crate::machines::{
    account::AccountState, app_grant::AppGrantState, credential::CredentialState,
    identity::IdentityState,
};

/// Maximum encoded import document size. The operator path accepts one principal.
pub const MAX_DOCUMENT_BYTES: usize = 16 * 1024;

/// Explicit import policy. No default states, inferred confirmation or MFA bypass.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProvisionRequest {
    org_id: Uuid,
    app_id: Uuid,
    source: String,
    external_id: String,
    identity_kind: String,
    identity: String,
    account_state: String,
    grant_state: String,
    identity_state: String,
    credential_state: String,
    mfa_required: bool,
    #[serde(deserialize_with = "secret_hash")]
    password_hash: Zeroizing<String>,
}

/// A [`ProvisionRequest`] without `org_id` and `app_id`: the service API's
/// import, whose namespace supplies them. Parse it with any serde format, then
/// scope it with [`ProvisionRequest::scoped`].
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportFields {
    source: String,
    external_id: String,
    identity_kind: String,
    identity: String,
    account_state: String,
    grant_state: String,
    identity_state: String,
    credential_state: String,
    mfa_required: bool,
    #[serde(deserialize_with = "secret_hash")]
    password_hash: Zeroizing<String>,
}

/// Safe, secret-free receipt. Dry-run IDs are provisional and must not be bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq, FromRow)]
pub struct ProvisionReceipt {
    pub user_id: Uuid,
    pub identity_id: Uuid,
    pub credential_id: Uuid,
    pub created: bool,
}

/// Fixed refusal messages; never include the import document, identity or hash.
#[derive(Error)]
pub enum ProvisionError {
    #[error("invalid provisioning document")]
    InvalidDocument,
    #[error("unsupported provisioning policy (MFA or unverified identity)")]
    UnsupportedPolicy,
    #[error("provisioning app does not belong to the requested org")]
    InvalidScope,
    #[error("provisioning binding already exists with different input")]
    BindingConflict,
    #[error("identity already belongs to an existing principal; refusing to merge")]
    IdentityConflict,
    #[error("provisioning database operation failed")]
    Database(#[source] sqlx::Error),
}

impl fmt::Debug for ProvisionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl fmt::Debug for ImportFields {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ImportFields(<redacted>)")
    }
}

impl fmt::Debug for ProvisionRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProvisionRequest(<redacted>)")
    }
}

pub(super) fn secret_hash<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Zeroizing<String>, D::Error> {
    String::deserialize(deserializer).map(Zeroizing::new)
}

/// The binding key every operator document names: an org/app scope plus the
/// importer's source and external ID.
pub(super) fn valid_binding(org_id: Uuid, app_id: Uuid, source: &str, external_id: &str) -> bool {
    !org_id.is_nil() && !app_id.is_nil() && identifier(source, 64) && text(external_id, 256)
}

fn identifier(value: &str, maximum: usize) -> bool {
    !value.is_empty()
        && value.len() <= maximum
        && value.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn text(value: &str, maximum: usize) -> bool {
    !value.is_empty()
        && value.len() <= maximum
        && value.trim() == value
        && !value.chars().any(char::is_control)
}

impl ProvisionRequest {
    /// Parses a bounded TOML document, masking parser errors that can echo secrets.
    ///
    /// # Errors
    ///
    /// Refuses malformed/oversized input, unsafe hashes and unsupported policy.
    pub fn from_toml(document: &str) -> Result<Self, ProvisionError> {
        if document.len() > MAX_DOCUMENT_BYTES {
            return Err(ProvisionError::InvalidDocument);
        }
        let mut request: Self =
            toml::from_str(document).map_err(|_| ProvisionError::InvalidDocument)?;
        // Import the canonical value, so a case variant of an existing identity
        // conflicts instead of creating a second principal, and a retry with a
        // differently cased document keeps the same receipt digest.
        request.identity = canonical(&request.identity_kind, &request.identity)
            .map_err(|_| ProvisionError::InvalidDocument)?;
        request.validate()?;
        Ok(request)
    }

    /// The import `import` names, for the namespace bound to `org_id` and
    /// `app_id`, under the same rules as [`ProvisionRequest::from_toml`].
    ///
    /// # Errors
    ///
    /// Refuses invalid fields, unsafe hashes and unsupported policy.
    pub fn scoped(
        org_id: Uuid,
        app_id: Uuid,
        import: ImportFields,
    ) -> Result<Self, ProvisionError> {
        let identity = canonical(&import.identity_kind, &import.identity)
            .map_err(|_| ProvisionError::InvalidDocument)?;
        let request = Self {
            org_id,
            app_id,
            source: import.source,
            external_id: import.external_id,
            identity_kind: import.identity_kind,
            identity,
            account_state: import.account_state,
            grant_state: import.grant_state,
            identity_state: import.identity_state,
            credential_state: import.credential_state,
            mfa_required: import.mfa_required,
            password_hash: import.password_hash,
        };
        request.validate()?;
        Ok(request)
    }

    fn validate(&self) -> Result<(), ProvisionError> {
        if !valid_binding(self.org_id, self.app_id, &self.source, &self.external_id)
            || !identifier(&self.identity_kind, 64)
            || !text(&self.identity, 1024)
            || self.account_state.parse::<AccountState>().is_err()
            || self.grant_state.parse::<AppGrantState>().is_err()
            || self.credential_state.parse::<CredentialState>().is_err()
            || self.identity_state.parse::<IdentityState>().is_err()
            || validate_import_hash(&self.password_hash).is_err()
            || !self.identity_is_canonical()
        {
            return Err(ProvisionError::InvalidDocument);
        }
        // Existing login permits Unverified identities; importing them would
        // silently choose a confirmation grace policy. Keep them out for now.
        if self.mfa_required || self.identity_state == "Unverified" {
            return Err(ProvisionError::UnsupportedPolicy);
        }
        Ok(())
    }

    /// Only a canonical value may reach the database, which enforces it too.
    fn identity_is_canonical(&self) -> bool {
        canonical(&self.identity_kind, &self.identity)
            .is_ok_and(|identity| identity == self.identity)
    }

    fn digest(&self) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"strongroom:provision:request:v1:");
        hash.update(self.org_id.as_bytes());
        hash.update(self.app_id.as_bytes());
        for value in [
            &self.source,
            &self.external_id,
            &self.identity_kind,
            &self.identity,
            &self.account_state,
            &self.grant_state,
            &self.identity_state,
            &self.credential_state,
            self.password_hash.as_str(),
        ] {
            hash.update((value.len() as u64).to_be_bytes());
            hash.update(value.as_bytes());
        }
        // The sole accepted value is false; include it in the versioned receipt.
        hash.update([u8::from(self.mfa_required)]);
        hash.finalize().into()
    }
}

/// Imports one new, identity-bound password principal into an existing org/app.
///
/// Caller must be a trusted database operator. No email linking, state updates,
/// password resets, new org/app creation, MFA import or public registration; a
/// changed hash goes through [`replace_password`](super::replacement::replace_password).
/// `commit = false` executes the same constraints/audit path, then rolls it back.
/// It does not migrate the schema; dry-run must not apply DDL as a side effect.
///
/// # Errors
///
/// Refuses unsupported input, scope/binding/identity conflicts or database errors.
pub async fn provision_password(
    pool: &PgPool,
    request: &ProvisionRequest,
    commit: bool,
) -> Result<ProvisionReceipt, ProvisionError> {
    request.validate()?;
    let mut tx = pool
        .begin_with("BEGIN ISOLATION LEVEL READ COMMITTED")
        .await
        .map_err(ProvisionError::Database)?;
    let result = sqlx::query_as(
        "SELECT user_id, identity_id, credential_id, created
         FROM provision_password_identity($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)",
    )
    .bind(request.org_id)
    .bind(request.app_id)
    .bind(&request.source)
    .bind(&request.external_id)
    .bind(&request.identity_kind)
    .bind(&request.identity)
    .bind(&request.account_state)
    .bind(&request.grant_state)
    .bind(&request.identity_state)
    .bind(&request.credential_state)
    .bind(request.password_hash.as_str())
    .bind(&request.digest()[..])
    .fetch_one(&mut *tx)
    .await
    .map_err(classify)?;
    if commit { tx.commit().await } else { tx.rollback().await }
        .map_err(ProvisionError::Database)?;
    Ok(result)
}

fn classify(error: sqlx::Error) -> ProvisionError {
    if let Some(db) = error.as_database_error() {
        match db.code().as_deref() {
            Some("P1001") => return ProvisionError::InvalidScope,
            Some("P1002") => return ProvisionError::BindingConflict,
            // Either the exact-value constraint or the canonical email index.
            Some("23505")
                if matches!(
                    db.constraint(),
                    Some("identities_unique_value" | "identities_email_canonical_idx")
                ) =>
            {
                return ProvisionError::IdentityConflict;
            }
            _ => {}
        }
    }
    ProvisionError::Database(error)
}

#[cfg(test)]
mod tests;
