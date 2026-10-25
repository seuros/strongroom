//! 256-bit bearer secrets: a wire prefix naming the kind, then the 32 random
//! bytes in unpadded base64url. Only domain-separated SHA-256 digests are stored.

use base64ct::{Base64UrlUnpadded, Encoding};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Random bytes in every secret.
pub const SECRET_LEN: usize = 32;
/// [`SECRET_LEN`] bytes as unpadded base64url.
const ENCODED_LEN: usize = 43;

/// One kind of secret: its wire prefix, and the domain that keeps its digests
/// apart from every other kind's.
#[derive(Debug)]
pub struct Kind {
    pub prefix: &'static str,
    pub domain: &'static [u8],
}

impl Kind {
    /// Exact wire length: the prefix plus 43 base64url characters.
    pub const fn wire_len(&self) -> usize {
        self.prefix.len() + ENCODED_LEN
    }
}

/// The secret bytes, zeroized on drop. No `Display`, `Clone` or serialization.
pub struct Secret(Zeroizing<[u8; SECRET_LEN]>);

impl Secret {
    /// Fills a fresh secret from `fill`; a failed fill never yields one.
    pub fn generate_with(
        fill: impl FnOnce(&mut [u8]) -> Result<(), getrandom::Error>,
    ) -> Result<Self, getrandom::Error> {
        let mut secret = Zeroizing::new([0; SECRET_LEN]);
        fill(&mut secret[..])?;
        Ok(Self(secret))
    }

    /// Fresh OS randomness.
    pub fn generate() -> Result<Self, getrandom::Error> {
        Self::generate_with(getrandom::fill)
    }

    /// Exact length and prefix, canonical base64url; nothing is trimmed.
    pub fn parse(kind: &Kind, wire: &str) -> Option<Self> {
        // Bound the input before decoding anything.
        if wire.len() != kind.wire_len() {
            return None;
        }
        let encoded = wire.strip_prefix(kind.prefix)?;
        let mut secret = Zeroizing::new([0; SECRET_LEN]);
        // base64ct rejects padding, a foreign alphabet and nonzero trailing bits.
        Base64UrlUnpadded::decode(encoded, &mut secret[..]).ok()?;
        Some(Self(secret))
    }

    /// The wire form, in a buffer zeroized on drop. Copies a transport makes are
    /// not erased and must never be logged.
    pub fn expose(&self, kind: &Kind) -> Zeroizing<String> {
        let encoded = Zeroizing::new(Base64UrlUnpadded::encode_string(&self.0[..]));
        let mut wire = Zeroizing::new(String::with_capacity(kind.wire_len()));
        wire.push_str(kind.prefix);
        wire.push_str(&encoded);
        wire
    }

    /// Domain-separated SHA-256, the only form that is ever stored.
    pub fn digest(&self, kind: &Kind) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(kind.domain);
        hasher.update(&self.0[..]);
        hasher.finalize().into()
    }

    /// Every byte the same value: a placeholder, not randomness.
    pub fn is_uniform(&self) -> bool {
        self.0.iter().all(|byte| *byte == self.0[0])
    }

    #[cfg(test)]
    pub fn bytes(&self) -> &[u8; SECRET_LEN] {
        &self.0
    }
}

/// Declares a one-time link token over [`Secret`], with a five-byte prefix:
/// generated from OS randomness, parsed strictly, exposed only on request and
/// stored only as its digest. No `Display`, `Clone` or serialization; `Debug`
/// is redacted, and its parse error never echoes the input.
macro_rules! link_token {
    (
        $(#[$meta:meta])*
        pub struct $name:ident;
        $(#[$invalid_meta:meta])*
        pub struct $invalid:ident = $message:literal;
        kind: $kind:expr,
        generation: $generation:expr $(,)?
    ) => {
        $(#[$meta])*
        pub struct $name {
            secret: $crate::auth::secret::Secret,
        }

        $(#[$invalid_meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, ::thiserror::Error)]
        #[error($message)]
        pub struct $invalid;

        impl $name {
            /// Exact wire length: a five-byte prefix plus 43 base64url characters.
            pub const WIRE_LEN: usize = $kind.wire_len();

            /// Generates a fresh 256-bit secret using OS cryptographic randomness.
            ///
            /// # Errors
            ///
            /// The kind's generation error when the OS random source fails.
            pub fn generate() -> Result<Self, $crate::Error> {
                $crate::auth::secret::Secret::generate()
                    .map(|secret| Self { secret })
                    .map_err(|_| $generation)
            }

            /// The wire form to mail, in a buffer zeroized on drop. Never log it.
            #[must_use]
            pub fn expose(&self) -> ::zeroize::Zeroizing<String> {
                self.secret.expose(&$kind)
            }

            fn digest(&self) -> [u8; 32] {
                self.secret.digest(&$kind)
            }
        }

        impl ::std::str::FromStr for $name {
            type Err = $invalid;

            fn from_str(wire: &str) -> Result<Self, Self::Err> {
                $crate::auth::secret::Secret::parse(&$kind, wire)
                    .map(|secret| Self { secret })
                    .ok_or($invalid)
            }
        }

        impl ::std::fmt::Debug for $name {
            fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                f.write_str(concat!(stringify!($name), "(<redacted>)"))
            }
        }
    };
}
pub(super) use link_token;
