//! OAuth scope syntax (RFC 6749 §3.3): space-delimited tokens of `NQCHAR`
//! (`%x21 / %x23-5B / %x5D-7E`).
//!
//! Strongroom interprets no scope: it stores what the member approved and what
//! each access token carries, and checks only that a narrower request is a
//! subset. The empty string is the empty set.

use std::fmt;

/// Longest scope string accepted, in bytes.
pub const MAX_SCOPE_BYTES: usize = 1024;

/// Why a string is not a scope. Never echoes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeError {
    /// Longer than [`MAX_SCOPE_BYTES`].
    Length,
    /// An empty token (a leading, trailing or doubled space) or a byte
    /// outside `NQCHAR`.
    Syntax,
    /// The same token twice.
    Duplicate,
}

impl fmt::Display for ScopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Length => "scope is longer than 1024 bytes",
            Self::Syntax => "scope must be single-space-separated tokens of NQCHAR",
            Self::Duplicate => "scope names a token twice",
        })
    }
}

impl std::error::Error for ScopeError {}

const fn nqchar(byte: u8) -> bool {
    matches!(byte, 0x21 | 0x23..=0x5B | 0x5D..=0x7E)
}

/// The tokens of a scope already validated; nothing for the empty scope.
pub fn scope_tokens(scope: &str) -> impl Iterator<Item = &str> {
    scope.split(' ').filter(|token| !token.is_empty())
}

/// Checks `scope`'s syntax.
///
/// # Errors
///
/// The first rule `scope` breaks.
pub fn validate_scope(scope: &str) -> Result<(), ScopeError> {
    if scope.len() > MAX_SCOPE_BYTES {
        return Err(ScopeError::Length);
    }
    if scope.is_empty() {
        return Ok(());
    }
    let mut seen: Vec<&str> = Vec::new();
    for token in scope.split(' ') {
        if token.is_empty() || !token.bytes().all(nqchar) {
            return Err(ScopeError::Syntax);
        }
        if seen.contains(&token) {
            return Err(ScopeError::Duplicate);
        }
        seen.push(token);
    }
    Ok(())
}

/// Whether every token of `requested` is in `approved` (equal sets included).
/// Either side failing [`validate_scope`] is never a subset.
#[must_use]
pub fn is_subset(requested: &str, approved: &str) -> bool {
    validate_scope(requested).is_ok()
        && validate_scope(approved).is_ok()
        && scope_tokens(requested).all(|token| scope_tokens(approved).any(|held| held == token))
}

#[cfg(test)]
mod tests;
