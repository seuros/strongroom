//! Wire prefixes of Strongroom's bearer secrets.
//!
//! Every secret is a prefix naming its kind, then 32 random bytes as 43
//! unpadded base64url characters. Only Strongroom generates them and keeps
//! their digests; an application needs the prefixes to route a bearer token to
//! the right check without trying each.

/// An authorization code (single redemption).
pub const AUTHORIZATION_CODE_PREFIX: &str = "sra1_";
/// A delegated grant's access token.
pub const ACCESS_TOKEN_PREFIX: &str = "srd1_";
/// A delegated grant's refresh token.
pub const REFRESH_TOKEN_PREFIX: &str = "srf1_";
/// A personal access token.
pub const PERSONAL_TOKEN_PREFIX: &str = "srp1_";
/// A member's session token.
pub const SESSION_TOKEN_PREFIX: &str = "sr1_";

/// Characters after the prefix: 32 bytes in unpadded base64url.
pub const ENCODED_LEN: usize = 43;

/// What a bearer token presented to a protected resource claims to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BearerKind {
    /// A delegated grant's access token (`srd1_`).
    Access,
    /// A personal access token (`srp1_`).
    Personal,
}

/// The kind `token` claims by its prefix and length; `None` for anything that
/// cannot be a bearer token for a protected resource. The encoding is checked
/// by whoever parses the secret.
#[must_use]
pub fn bearer_kind(token: &str) -> Option<BearerKind> {
    let kind = if token.starts_with(ACCESS_TOKEN_PREFIX) {
        BearerKind::Access
    } else if token.starts_with(PERSONAL_TOKEN_PREFIX) {
        BearerKind::Personal
    } else {
        return None;
    };
    (token.len() == ACCESS_TOKEN_PREFIX.len() + ENCODED_LEN).then_some(kind)
}

#[cfg(test)]
mod tests;
