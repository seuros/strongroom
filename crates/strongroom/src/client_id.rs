//! Client identifiers in their URL form: OAuth Client ID Metadata Documents.
//!
//! A client Strongroom registered has a UUID. A client that publishes a
//! metadata document is identified by that document's URL instead
//! (draft-ietf-oauth-client-id-metadata-document §3): `https`, a host, a path,
//! no dot segments, no fragment and no userinfo. The profile is stricter where
//! the draft only advises: no query, at most [`MAX_CLIENT_ID_URL_BYTES`],
//! visible ASCII only, and already in the form a URL parser would write it
//! (lower-case scheme and host, no default port), because the identifier is
//! compared as a string everywhere it is used.

use std::fmt;

use url::Url;

/// Longest URL-form client identifier accepted, in bytes.
pub const MAX_CLIENT_ID_URL_BYTES: usize = 512;

/// Why a string cannot be a URL-form client identifier. Never echoes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientIdUrlError {
    /// Empty or longer than [`MAX_CLIENT_ID_URL_BYTES`].
    Length,
    /// A space, a control or a non-ASCII byte.
    NotVisibleAscii,
    /// Not an absolute `https` URL with a host.
    NotHttps,
    /// A username or a password.
    Userinfo,
    /// A fragment.
    Fragment,
    /// A query.
    Query,
    /// No path: the identifier must name a document, not only a host.
    NoPath,
    /// A `.` or `..` path segment, however it is percent-encoded.
    DotSegment,
    /// Not in normal form: an upper-case host, a default port, an empty port.
    NotNormalized,
}

impl fmt::Display for ClientIdUrlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Length => "the client identifier is empty or too long",
            Self::NotVisibleAscii => "the client identifier holds a space or a non-ASCII byte",
            Self::NotHttps => "the client identifier is not an https URL with a host",
            Self::Userinfo => "the client identifier holds a username or password",
            Self::Fragment => "the client identifier holds a fragment",
            Self::Query => "the client identifier holds a query",
            Self::NoPath => "the client identifier has no path",
            Self::DotSegment => "the client identifier holds a dot path segment",
            Self::NotNormalized => "the client identifier is not in normal form",
        })
    }
}

impl std::error::Error for ClientIdUrlError {}

/// Whether a client identifier claims the URL form at all: anything else is a
/// registered client's UUID, or nothing Strongroom knows.
#[must_use]
pub fn is_url_form(client_id: &str) -> bool {
    client_id.starts_with("https://")
}

/// Validates a URL-form client identifier.
///
/// # Errors
///
/// The first rule the identifier breaks.
pub fn validate_client_id_url(client_id: &str) -> Result<(), ClientIdUrlError> {
    if client_id.is_empty() || client_id.len() > MAX_CLIENT_ID_URL_BYTES {
        return Err(ClientIdUrlError::Length);
    }
    if !crate::visible_ascii(client_id) {
        return Err(ClientIdUrlError::NotVisibleAscii);
    }
    let url = Url::parse(client_id).map_err(|_| ClientIdUrlError::NotHttps)?;
    if url.scheme() != "https" || url.host_str().is_none_or(str::is_empty) {
        return Err(ClientIdUrlError::NotHttps);
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(ClientIdUrlError::Userinfo);
    }
    // The raw text, not the parsed URL: a parser drops an empty fragment or
    // query and resolves dot segments away.
    if client_id.contains('#') {
        return Err(ClientIdUrlError::Fragment);
    }
    if client_id.contains('?') {
        return Err(ClientIdUrlError::Query);
    }
    let after_scheme = &client_id["https://".len()..];
    let Some(path) = after_scheme.find('/').map(|at| &after_scheme[at..]) else {
        return Err(ClientIdUrlError::NoPath);
    };
    if path.split('/').any(dot_segment) {
        return Err(ClientIdUrlError::DotSegment);
    }
    if url.as_str() != client_id {
        return Err(ClientIdUrlError::NotNormalized);
    }
    Ok(())
}

/// `.` or `..`, with either dot possibly written `%2e`.
fn dot_segment(segment: &str) -> bool {
    let decoded = segment.replace("%2e", ".").replace("%2E", ".");
    decoded == "." || decoded == ".."
}

#[cfg(test)]
mod tests;
