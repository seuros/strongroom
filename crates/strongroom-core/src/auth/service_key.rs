//! Service keys: the shared secret an application's server presents on the
//! service listener. The daemon reads each one from its environment variable
//! at boot and keeps only its digest.

use std::fmt;

use subtle::ConstantTimeEq as _;

use super::secret::{Kind, Secret};

const SERVICE_KEY: Kind = Kind { prefix: "srk1_", domain: b"strongroom:service-key:v1:" };

/// The digest of one namespace's service key.
///
/// Debug output is redacted; comparisons run in constant time.
#[derive(Clone)]
pub struct ServiceKeyDigest([u8; 32]);

/// A configured key that is not `srk1_` plus 32 random bytes in base64url.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("must be `srk1_` followed by 43 base64url characters encoding 32 random bytes")]
pub struct InvalidServiceKey;

impl ServiceKeyDigest {
    /// Exact wire length: a five-byte prefix plus 43 base64url characters.
    pub const WIRE_LEN: usize = SERVICE_KEY.wire_len();

    /// Digests a configured key, which is dropped (and zeroized) here.
    ///
    /// # Errors
    ///
    /// [`InvalidServiceKey`] for a malformed key, or one whose 32 bytes are all
    /// the same value, as a copied placeholder would be.
    pub fn from_key(wire: &str) -> Result<Self, InvalidServiceKey> {
        let secret = Secret::parse(&SERVICE_KEY, wire).ok_or(InvalidServiceKey)?;
        (!secret.is_uniform()).ok_or(InvalidServiceKey)?;
        Ok(Self(secret.digest(&SERVICE_KEY)))
    }

    /// Whether `presented` is this key. A malformed presentation is refused
    /// before hashing; well-formed ones compare digests in constant time.
    #[must_use]
    pub fn matches(&self, presented: &str) -> bool {
        Secret::parse(&SERVICE_KEY, presented)
            .is_some_and(|secret| bool::from(secret.digest(&SERVICE_KEY).ct_eq(&self.0)))
    }

    /// Whether two configured keys are the same key.
    #[must_use]
    pub fn same_key(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }
}

impl fmt::Debug for ServiceKeyDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ServiceKeyDigest(<redacted>)")
    }
}

#[cfg(test)]
mod tests;
