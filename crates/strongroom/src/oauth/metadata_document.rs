//! Client ID Metadata Documents (draft-ietf-oauth-client-id-metadata-document):
//! what a document fetched from a URL-form client identifier must say.
//!
//! The document is client metadata as RFC 7591 defines it, under the same
//! profile as a registration request (public clients, `authorization_code`
//! and `refresh_token`, `code`, one to five redirect URIs), with two rules of
//! its own: its `client_id` is the URL it was fetched from, compared as a
//! string, and it holds no shared secret. Fetching is Strongroom's business,
//! never an adapter's: this module only judges the bytes.
//!
//! One document serves every authorization server its client meets, so it is
//! read for what it allows, not for what it prefers; the two allowances are
//! in [`registration`]. Such a client is still only ever a public client here.

use std::fmt;

use serde_json::Value;

use super::registration::{self, ClientMetadata, Source};

/// Largest document read, in bytes: the draft's recommended ceiling (§6.6).
pub const MAX_DOCUMENT_BYTES: usize = 5 * 1024;

/// Why a fetched document does not describe the client. Never echoes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DocumentError {
    /// Larger than [`MAX_DOCUMENT_BYTES`].
    TooLarge,
    /// Not a JSON object.
    NotJson,
    /// `client_id` is missing or is not, byte for byte, the URL fetched.
    ClientIdMismatch,
    /// `client_secret` or `client_secret_expires_at`: a document is public.
    SharedSecret,
    /// Outside the profile; the reason is fixed text.
    Profile(&'static str),
}

impl DocumentError {
    /// A stable word for logs, events and vectors.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::TooLarge => "too_large",
            Self::NotJson => "not_json",
            Self::ClientIdMismatch => "client_id_mismatch",
            Self::SharedSecret => "shared_secret",
            Self::Profile(_) => "profile",
        }
    }
}

impl fmt::Display for DocumentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooLarge => "the client metadata document is too large",
            Self::NotJson => "the client metadata document is not a JSON object",
            Self::ClientIdMismatch => "the document's client_id is not the URL it was fetched from",
            Self::SharedSecret => "the document holds a client secret",
            Self::Profile(reason) => reason,
        })
    }
}

impl std::error::Error for DocumentError {}

/// Validates the body fetched from `client_id`.
///
/// `client_id` is a URL-form identifier already checked by
/// [`validate_client_id_url`](crate::client_id::validate_client_id_url). A
/// client that names itself keeps that name; one that does not is labelled by
/// its identifier's host, the one thing about it the fetch proved.
///
/// # Errors
///
/// The first rule the document breaks.
pub fn validate(client_id: &str, body: &[u8]) -> Result<ClientMetadata, DocumentError> {
    if body.len() > MAX_DOCUMENT_BYTES {
        return Err(DocumentError::TooLarge);
    }
    let Ok(Value::Object(document)) = serde_json::from_slice::<Value>(body) else {
        return Err(DocumentError::NotJson);
    };
    if document.get("client_id").and_then(Value::as_str) != Some(client_id) {
        return Err(DocumentError::ClientIdMismatch);
    }
    if document.contains_key("client_secret") || document.contains_key("client_secret_expires_at") {
        return Err(DocumentError::SharedSecret);
    }
    registration::profile(&document, Source::Document, |_| host_name(client_id)).map_err(
        |refusal| {
            DocumentError::Profile(refusal.description.unwrap_or("the client metadata was refused"))
        },
    )
}

/// The identifier's host, when it can be a client name.
fn host_name(client_id: &str) -> String {
    url::Url::parse(client_id)
        .ok()
        .and_then(|url| url.host_str().map(str::to_owned))
        .filter(|host| registration::valid_name(host))
        .unwrap_or_else(|| "Unnamed client".to_owned())
}

#[cfg(test)]
mod tests;
