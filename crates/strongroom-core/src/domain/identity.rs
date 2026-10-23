use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct Identity {
    pub id: Uuid,
    pub user_id: Uuid,
    pub value: String,
}

/// Identity kind whose values are case-insensitive, as mail addresses are used.
pub const EMAIL_KIND: &str = "email";
/// Longest accepted value, matching the provisioning document's identity bound.
pub const MAX_VALUE_BYTES: usize = 1024;

/// Why an identity value cannot be stored or looked up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum IdentityError {
    #[error("identity value is empty, oversized or contains control characters")]
    Invalid,
}

/// Canonical stored form of an identity value.
///
/// Every kind is trimmed of the ASCII whitespace Ruby's `String#strip` removes,
/// so a Rails `email.strip.downcase` lookup and a Strongroom lookup agree on the
/// same principal. `email` is additionally lowercased with full Unicode case
/// mapping; other kinds keep their bytes, because case can be significant in a
/// username, phone label or external subject identifier, and silently folding
/// it would merge distinct principals.
///
/// # Errors
///
/// Returns [`IdentityError::Invalid`] when the canonical value would be empty,
/// longer than [`MAX_VALUE_BYTES`], or contain a control character.
pub fn canonical(kind: &str, value: &str) -> Result<String, IdentityError> {
    let trimmed = value.trim_matches(is_strip_whitespace);
    let canonical = if kind == EMAIL_KIND { trimmed.to_lowercase() } else { trimmed.to_owned() };
    (!canonical.is_empty()
        && canonical.len() <= MAX_VALUE_BYTES
        && !canonical.chars().any(char::is_control))
    .ok_or(IdentityError::Invalid)?;
    Ok(canonical)
}

/// The ASCII whitespace Ruby's `String#strip` removes, NUL included.
const fn is_strip_whitespace(character: char) -> bool {
    matches!(character, ' ' | '\t' | '\n' | '\u{b}' | '\u{c}' | '\r' | '\0')
}

#[cfg(test)]
mod tests;
