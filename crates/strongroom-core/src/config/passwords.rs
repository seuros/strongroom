//! `[passwords]`: what a new password must satisfy. Only registration applies
//! it; logins keep accepting existing passwords whatever their length.

use serde::Deserialize;

use super::{ConfigError, invalid};

/// Bounds on a password the kernel hashes for a new account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PasswordPolicy {
    /// Fewest Unicode scalar values.
    pub min_length: u16,
    /// Most UTF-8 bytes, which bounds the hash input.
    pub max_bytes: u16,
}

/// Why a new password was refused. The reason is reported to the service
/// caller; the password never is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PasswordRefusal {
    #[error("password is too short")]
    TooShort,
    #[error("password is too long")]
    TooLong,
    /// A NUL byte: no verifier this kernel imports from can prove one.
    #[error("password contains a NUL character")]
    Invalid,
}

impl PasswordPolicy {
    /// Floor on `min_length`, NIST SP 800-63B's minimum for chosen passwords.
    const SHORTEST: u16 = 8;
    /// Ceiling on `max_bytes`: a quarter of the request body bound.
    const LONGEST: u16 = 4096;

    /// Checks a new password against the policy.
    ///
    /// # Errors
    ///
    /// Returns the [`PasswordRefusal`] reason.
    pub fn check(&self, password: &str) -> Result<(), PasswordRefusal> {
        (!password.contains('\0')).ok_or(PasswordRefusal::Invalid)?;
        (password.len() <= usize::from(self.max_bytes)).ok_or(PasswordRefusal::TooLong)?;
        (password.chars().count() >= usize::from(self.min_length)).ok_or(PasswordRefusal::TooShort)
    }

    pub(super) fn validate(self) -> Result<(), ConfigError> {
        (Self::SHORTEST..=self.max_bytes)
            .contains(&self.min_length)
            .ok_or(invalid("passwords.min_length", "must be at least 8 and at most `max_bytes`"))?;
        (self.max_bytes <= Self::LONGEST)
            .ok_or(invalid("passwords.max_bytes", "must not exceed 4096"))
    }
}

impl PasswordRefusal {
    /// The `reason` the service API reports.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::TooShort => "too_short",
            Self::TooLong => "too_long",
            Self::Invalid => "invalid",
        }
    }
}

impl Default for PasswordPolicy {
    fn default() -> Self {
        Self { min_length: 12, max_bytes: 1024 }
    }
}

#[cfg(test)]
mod tests;
