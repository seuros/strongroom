//! Resource indicators (RFC 8707) in canonical form.
//!
//! A resource is an absolute `https` URI with a host, no fragment, no query
//! (RFC 8707 §2), no userinfo, a lower-case scheme and host, no default port,
//! and no trailing slash unless the slash is part of a path: `https://a.test`
//! and `https://a.test/mcp/` are canonical, `https://a.test/` and
//! `https://A.test:443/mcp` are not. Resources are compared as strings, so
//! only one spelling of each is ever admitted.

use std::fmt;

use url::Url;

/// Longest resource accepted, in bytes.
pub const MAX_RESOURCE_BYTES: usize = 512;

/// Why a string is not a canonical resource. Never echoes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceError {
    /// Empty or longer than [`MAX_RESOURCE_BYTES`].
    Length,
    /// Not an absolute `https` URI with a host and nothing but a path after it.
    Shape,
    /// A valid URI, but not in its one canonical spelling.
    NotCanonical,
}

impl fmt::Display for ResourceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Length => "resource is empty or longer than 512 bytes",
            Self::Shape => {
                "resource must be an absolute https URI with a host, and no userinfo, query or \
                 fragment"
            }
            Self::NotCanonical => {
                "resource must be canonical: lower-case scheme and host, no default port, no \
                 trailing slash after the host"
            }
        })
    }
}

impl std::error::Error for ResourceError {}

/// Checks that `resource` is a canonical resource URI.
///
/// # Errors
///
/// The first rule `resource` breaks.
pub fn validate_resource(resource: &str) -> Result<(), ResourceError> {
    if resource.is_empty() || resource.len() > MAX_RESOURCE_BYTES {
        return Err(ResourceError::Length);
    }
    if !crate::visible_ascii(resource) || !resource.starts_with("https://") {
        return Err(ResourceError::Shape);
    }
    let parsed = Url::parse(resource).map_err(|_| ResourceError::Shape)?;
    if parsed.host().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || resource.contains(['?', '#', '@'])
    {
        return Err(ResourceError::Shape);
    }
    // The parser's serialization is the canonical spelling, except that it
    // always writes the root path's slash, which the canonical form omits.
    let serialized = parsed.as_str();
    let canonical = if parsed.path() == "/" {
        serialized.strip_suffix('/').is_some_and(|bare| bare == resource)
    } else {
        serialized == resource
    };
    canonical.then_some(()).ok_or(ResourceError::NotCanonical)
}

/// Whether `resource` is a canonical resource URI.
#[must_use]
pub fn is_canonical_resource(resource: &str) -> bool {
    validate_resource(resource).is_ok()
}

#[cfg(test)]
mod tests;
