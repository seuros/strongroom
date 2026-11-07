//! Audience tokens: compact `EdDSA` JWS (RFC 8037) asserting a live session to
//! one named audience, verifiable offline against the published JWK set.
//!
//! A token never outlives the session it was minted from, carries no email,
//! local ID or session secret, and is not stored: revoking the session stops
//! further minting, and issued tokens end at their short expiry.

use std::fmt;

use base64ct::{Base64, Base64UrlUnpadded, Encoding as _};
use jiff::Timestamp;
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::session::SessionInfo;

const PEM_BEGIN: &str = "-----BEGIN PRIVATE KEY-----";
const PEM_END: &str = "-----END PRIVATE KEY-----";

/// An Ed25519 key that signs tokens. Debug output never shows key material.
pub struct SigningKey {
    pair: Ed25519KeyPair,
    public: PublicKey,
    /// The encoded JWS protected header, fixed per key.
    header: Box<str>,
}

/// The public half of a signing key, as one JWK (RFC 8037).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PublicKey {
    kty: &'static str,
    crv: &'static str,
    #[serde(rename = "use")]
    usage: &'static str,
    alg: &'static str,
    kid: Box<str>,
    x: Box<str>,
}

/// Why a key could not be read. Never carries key material.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum KeyError {
    #[error("not a PKCS#8 PEM document")]
    Pem,
    #[error("not an Ed25519 PKCS#8 key")]
    Key,
}

/// Why a token was not minted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum MintError {
    /// The session expires within the current second: nothing to assert.
    #[error("the session is ending")]
    SessionEnding,
    #[error("token identifier generation failed")]
    Randomness,
}

/// The current signing key and, during a rotation, the previous public key.
#[derive(Debug)]
pub struct TokenKeys {
    current: SigningKey,
    previous: Option<PublicKey>,
}

/// What one token asserts, besides the session itself.
#[derive(Debug, Clone, Copy)]
pub struct MintRequest<'a> {
    pub issuer: &'a str,
    pub audience: &'a str,
    pub namespace: &'a str,
    pub ttl_seconds: i64,
    pub now: Timestamp,
}

/// A signed token and the instant it stops verifying.
#[derive(Debug)]
pub struct AudienceToken {
    pub token: String,
    pub expires_at: Timestamp,
}

#[derive(Serialize)]
struct Header<'a> {
    alg: &'static str,
    typ: &'static str,
    kid: &'a str,
}

#[derive(Serialize)]
struct Claims<'a> {
    iss: &'a str,
    aud: &'a str,
    sub: Uuid,
    ns: &'a str,
    org: Uuid,
    app: Uuid,
    iat: i64,
    nbf: i64,
    exp: i64,
    jti: &'a str,
    identity_verified: bool,
}

#[derive(Serialize)]
struct KeySet<'a> {
    keys: Vec<&'a PublicKey>,
}

impl SigningKey {
    /// Reads a `-----BEGIN PRIVATE KEY-----` document, as
    /// `openssl genpkey -algorithm ed25519` writes it.
    ///
    /// # Errors
    ///
    /// [`KeyError::Pem`] for anything but one PKCS#8 PEM block,
    /// [`KeyError::Key`] for a PKCS#8 key that is not Ed25519.
    pub fn from_pem(pem: &str) -> Result<Self, KeyError> {
        let body = pem
            .trim()
            .strip_prefix(PEM_BEGIN)
            .and_then(|rest| rest.strip_suffix(PEM_END))
            .ok_or(KeyError::Pem)?;
        let encoded: Zeroizing<String> =
            Zeroizing::new(body.chars().filter(|c| !c.is_ascii_whitespace()).collect());
        let der = Zeroizing::new(Base64::decode_vec(&encoded).map_err(|_| KeyError::Pem)?);
        Self::from_pkcs8(&der)
    }

    /// Reads a PKCS#8 v1 or v2 DER document. A v2 public key must match.
    ///
    /// # Errors
    ///
    /// [`KeyError::Key`] unless `der` is an Ed25519 PKCS#8 key.
    pub fn from_pkcs8(der: &[u8]) -> Result<Self, KeyError> {
        let pair = Ed25519KeyPair::from_pkcs8_maybe_unchecked(der).map_err(|_| KeyError::Key)?;
        let public = PublicKey::ed25519(pair.public_key().as_ref());
        let header = encode_json(&Header { alg: "EdDSA", typ: "JWT", kid: &public.kid });
        Ok(Self { pair, public, header: header.into() })
    }

    /// The RFC 7638 thumbprint of the public key.
    #[must_use]
    pub fn kid(&self) -> &str {
        &self.public.kid
    }
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKey").field("kid", &self.public.kid).finish_non_exhaustive()
    }
}

impl PublicKey {
    fn ed25519(public: &[u8]) -> Self {
        let x = Base64UrlUnpadded::encode_string(public);
        // RFC 7638: the required members, lexicographically, no whitespace.
        let canonical = format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x}"}}"#);
        let kid = Base64UrlUnpadded::encode_string(&Sha256::digest(canonical.as_bytes()));
        Self {
            kty: "OKP",
            crv: "Ed25519",
            usage: "sig",
            alg: "EdDSA",
            kid: kid.into(),
            x: x.into(),
        }
    }
}

impl TokenKeys {
    /// Only the previous key's public half is kept: it never signs again.
    #[must_use]
    pub fn new(current: SigningKey, previous: Option<SigningKey>) -> Self {
        Self { current, previous: previous.map(|key| key.public) }
    }

    /// The JWK set (RFC 7517) to publish: the current key, then the previous one.
    #[must_use]
    pub fn jwks_json(&self) -> String {
        let keys = std::iter::once(&self.current.public).chain(self.previous.as_ref()).collect();
        serde_json::to_string(&KeySet { keys }).unwrap_or_default()
    }

    /// Signs a token for `session`, expiring at `now + ttl` or at the
    /// session's own expiry, whichever comes first.
    ///
    /// The caller has already established that `session` is live in the
    /// namespace and that the namespace may mint for the audience.
    ///
    /// # Errors
    ///
    /// [`MintError::SessionEnding`] when the session ends within the current
    /// second, [`MintError::Randomness`] when the OS random source fails.
    pub fn mint(
        &self,
        request: MintRequest<'_>,
        session: &SessionInfo,
    ) -> Result<AudienceToken, MintError> {
        let now = request.now.as_second();
        let exp = now.saturating_add(request.ttl_seconds).min(session.expires_at.as_second());
        (exp > now).ok_or(MintError::SessionEnding)?;
        let mut nonce = [0_u8; 16];
        getrandom::fill(&mut nonce).map_err(|_| MintError::Randomness)?;
        let jti = Base64UrlUnpadded::encode_string(&nonce);
        let claims = Claims {
            iss: request.issuer,
            aud: request.audience,
            sub: session.user_id,
            ns: request.namespace,
            org: session.org_id,
            app: session.app_id,
            iat: now,
            nbf: now,
            exp,
            jti: &jti,
            identity_verified: session.identity_verified,
        };
        let signing_input = format!("{}.{}", self.current.header, encode_json(&claims));
        let signature = self.current.pair.sign(signing_input.as_bytes());
        let token =
            format!("{signing_input}.{}", Base64UrlUnpadded::encode_string(signature.as_ref()));
        let expires_at = Timestamp::from_second(exp).map_err(|_| MintError::SessionEnding)?;
        Ok(AudienceToken { token, expires_at })
    }
}

/// base64url of the compact JSON; these shapes always serialize.
fn encode_json(value: &impl Serialize) -> String {
    Base64UrlUnpadded::encode_string(&serde_json::to_vec(value).unwrap_or_default())
}

#[cfg(test)]
mod tests;
