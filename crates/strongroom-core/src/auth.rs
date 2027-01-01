//! Authentication flows built on the schema's SQL functions.

pub mod account_control;
pub mod admin_factors;
pub mod audience_token;
pub mod delegation;
pub mod device;
pub mod events;
pub mod login;
pub mod mfa;
pub mod oidc;
pub mod passkey;
pub mod password;
pub mod password_change;
pub mod personal_token;
pub mod provision;
pub mod recovery;
pub mod registration;
pub mod replacement;
mod revocation;
mod secret;
pub mod service_key;
pub mod session;
pub mod totp;
pub mod verification;

use sha2::{Digest, Sha256};
use sqlx::error::DatabaseError;

fn hash_fields<'a>(hash: &mut Sha256, fields: impl IntoIterator<Item = &'a str>) {
    for field in fields {
        hash.update((field.len() as u64).to_be_bytes());
        hash.update(field.as_bytes());
    }
}

/// The exact-value constraint or the canonical email index.
fn identity_taken(db: &dyn DatabaseError) -> bool {
    db.code().as_deref() == Some("23505")
        && matches!(
            db.constraint(),
            Some("identities_unique_value" | "identities_email_canonical_idx")
        )
}
