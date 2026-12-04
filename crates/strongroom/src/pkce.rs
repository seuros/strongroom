//! PKCE (RFC 7636) with the `S256` method only: `plain` and omission are
//! refused by the profile.

use base64ct::{Base64UrlUnpadded, Encoding};
use sha2::{Digest, Sha256};

/// The only `code_challenge_method` accepted.
pub const S256: &str = "S256";

/// An `S256` challenge: SHA-256 in unpadded base64url, exactly this long.
pub const CHALLENGE_LEN: usize = 43;

/// Shortest code verifier (RFC 7636 §4.1).
pub const MIN_VERIFIER_LEN: usize = 43;

/// Longest code verifier (RFC 7636 §4.1).
pub const MAX_VERIFIER_LEN: usize = 128;

const fn base64url(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'
}

/// RFC 3986 unreserved: `ALPHA / DIGIT / "-" / "." / "_" / "~"`.
const fn unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

/// Whether `challenge` has the shape of an `S256` challenge: exactly 43
/// base64url characters.
#[must_use]
pub fn is_s256_challenge(challenge: &str) -> bool {
    challenge.len() == CHALLENGE_LEN && challenge.bytes().all(base64url)
}

/// Whether `verifier` is 43 to 128 unreserved characters.
#[must_use]
pub fn is_code_verifier(verifier: &str) -> bool {
    (MIN_VERIFIER_LEN..=MAX_VERIFIER_LEN).contains(&verifier.len())
        && verifier.bytes().all(unreserved)
}

/// The `S256` challenge of `verifier`: `BASE64URL(SHA256(verifier))`, or
/// `None` when `verifier` is malformed.
#[must_use]
pub fn s256_challenge(verifier: &str) -> Option<String> {
    is_code_verifier(verifier)
        .then(|| Base64UrlUnpadded::encode_string(&Sha256::digest(verifier.as_bytes())))
}

/// Whether `verifier` proves `challenge`, comparing the derived challenge in
/// constant time. A malformed verifier or challenge never matches.
#[must_use]
pub fn verifier_matches(verifier: &str, challenge: &str) -> bool {
    let Some(derived) = s256_challenge(verifier) else {
        return false;
    };
    if !is_s256_challenge(challenge) {
        return false;
    }
    derived.bytes().zip(challenge.bytes()).fold(0u8, |diff, (a, b)| diff | (a ^ b)) == 0
}

#[cfg(test)]
mod tests;
