//! Verification of OIDC ID tokens against a trusted JWKS.

use std::fs::File;
use std::io::Read as _;
use std::path::Path;

use base64ct::{Base64UrlUnpadded, Encoding as _};
use ring::signature;
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use uuid::Uuid;

use crate::config::{OidcAlgorithm, OidcProvider};

pub(super) mod session;
pub mod transaction;
pub use session::{PasskeyProof, StepUp, federated_login, link, record_rejection, unlink};

#[derive(Debug, Clone, Copy, thiserror::Error)]
pub enum VerificationError {
    #[error("invalid ID token")]
    Format,
    #[error("unsupported ID token algorithm")]
    Algorithm,
    #[error("unknown or ambiguous signing key")]
    Key,
    #[error("invalid ID token signature")]
    Signature,
    #[error("invalid ID token issuer or tenant")]
    Issuer,
    #[error("invalid ID token audience")]
    Audience,
    #[error("ID token is outside its validity window")]
    Time,
    #[error("invalid ID token nonce")]
    Nonce,
}

/// A verified principal and the deadline through which replay must be denied.
pub struct VerifiedIdentity {
    value: String,
    replay_until: i64,
    replay_digest: [u8; 32],
}
crate::redacted::redacted_debug!(VerifiedIdentity);

/// Construct a principal only after the trusted adapter has fetched the
/// authenticated profile directly from the provider using its code exchange.
/// Neither the subject nor nonce may come from the browser.
#[must_use]
pub fn authenticated_profile(
    profile: crate::config::OAuthProfile,
    id: std::num::NonZeroU64,
    nonce: &str,
) -> VerifiedIdentity {
    let value = format!("{}|{id}", profile.namespace());
    let replay_digest =
        Sha256::digest(format!("strongroom:oauth:profile:v1:{value}:{nonce}")).into();
    VerifiedIdentity {
        value,
        replay_digest,
        replay_until: jiff::Timestamp::now().as_second() + 300,
    }
}

#[derive(Deserialize)]
struct Header {
    alg: String,
    kid: String,
    crit: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    Many(Vec<String>),
}

#[derive(Deserialize)]
struct Claims {
    iss: String,
    sub: String,
    aud: Audience,
    azp: Option<String>,
    exp: i64,
    iat: i64,
    nbf: Option<i64>,
    nonce: Option<String>,
    tid: Option<Uuid>,
    oid: Option<Uuid>,
}

#[derive(Deserialize)]
pub struct Jwks {
    keys: Vec<Jwk>,
}

const MAX_JWKS_BYTES: usize = 128 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum JwksError {
    #[error("cannot read JWKS file")]
    Io(#[from] std::io::Error),
    #[error("invalid or oversized JWKS document")]
    Document,
}

impl Jwks {
    /// Reads a bounded JWKS from an operator-configured regular file.
    ///
    /// # Errors
    ///
    /// Returns an error for an unreadable, malformed, empty or oversized file.
    pub fn from_file(path: &Path) -> Result<Self, JwksError> {
        if !path.metadata()?.is_file() {
            return Err(JwksError::Document);
        }
        let mut bytes = Vec::new();
        File::open(path)?.take((MAX_JWKS_BYTES + 1) as u64).read_to_end(&mut bytes)?;
        Self::from_bytes(&bytes)
    }

    /// Parses a bounded JSON document from a trusted key source.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid JSON, an empty document or an exceeded bound.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, JwksError> {
        if bytes.len() > MAX_JWKS_BYTES {
            return Err(JwksError::Document);
        }
        let set: Self = serde_json::from_slice(bytes).map_err(|_| JwksError::Document)?;
        if !(1..=128).contains(&set.keys.len()) {
            return Err(JwksError::Document);
        }
        Ok(set)
    }
}

#[derive(Deserialize)]
struct Jwk {
    kid: Option<String>,
    kty: String,
    alg: Option<String>,
    #[serde(rename = "use")]
    usage: Option<String>,
    key_ops: Option<Vec<String>>,
    n: Option<String>,
    e: Option<String>,
    crv: Option<String>,
    x: Option<String>,
    y: Option<String>,
    issuer: Option<String>,
}

/// Checks the signature and the provider, lifetime, audience and nonce claims.
/// Callers must enforce single use independently in the session transaction.
///
/// # Errors
///
/// Returns the first failed verification check without echoing token data.
pub fn verify(
    provider: &OidcProvider,
    keys: &Jwks,
    token: &str,
    nonce: &str,
    now: i64,
) -> Result<VerifiedIdentity, VerificationError> {
    if token.len() > 16_384 {
        return Err(VerificationError::Format);
    }
    let (signed, sig) = token.rsplit_once('.').ok_or(VerificationError::Format)?;
    let (header, claims) = signed.split_once('.').ok_or(VerificationError::Format)?;
    let header: Header = decode_json(header)?;
    let algorithm = match header.alg.as_str() {
        "RS256" => OidcAlgorithm::RS256,
        "ES256" => OidcAlgorithm::ES256,
        _ => return Err(VerificationError::Algorithm),
    };
    if header.crit.is_some() || !provider.algorithms.contains(&algorithm) {
        return Err(VerificationError::Algorithm);
    }
    let mut candidates = keys.keys.iter().filter(|key| {
        key.kid.as_deref() == Some(header.kid.as_str())
            && key.alg.as_ref().is_none_or(|alg| *alg == header.alg)
            && key.usage.as_deref().is_none_or(|usage| usage == "sig")
            && key.key_ops.as_ref().is_none_or(|ops| ops.iter().any(|op| op == "verify"))
    });
    let key = candidates.next().ok_or(VerificationError::Key)?;
    if candidates.next().is_some() {
        return Err(VerificationError::Key);
    }
    let sig = decode(sig)?;
    key.verify(algorithm, signed.as_bytes(), &sig)?;
    let claims: Claims = decode_json(claims)?;
    claims.validate(provider, key, nonce, now)
}

fn decode(value: &str) -> Result<Vec<u8>, VerificationError> {
    Base64UrlUnpadded::decode_vec(value).map_err(|_| VerificationError::Format)
}

fn decode_json<T: serde::de::DeserializeOwned>(value: &str) -> Result<T, VerificationError> {
    serde_json::from_slice(&decode(value)?).map_err(|_| VerificationError::Format)
}

impl Jwk {
    fn component(value: Option<&str>) -> Result<Vec<u8>, VerificationError> {
        decode(value.ok_or(VerificationError::Key)?).map_err(|_| VerificationError::Key)
    }

    fn verify(
        &self,
        algorithm: OidcAlgorithm,
        input: &[u8],
        sig: &[u8],
    ) -> Result<(), VerificationError> {
        let result = match algorithm {
            OidcAlgorithm::RS256 if self.kty == "RSA" => {
                let n = Self::component(self.n.as_deref())?;
                let e = Self::component(self.e.as_deref())?;
                // Issuers sign with e = 65537. A small exponent is the precondition
                // of the PKCS#1 v1.5 forgery family; refuse it outright.
                if e != [1, 0, 1] {
                    return Err(VerificationError::Key);
                }
                signature::RsaPublicKeyComponents { n, e }.verify(
                    &signature::RSA_PKCS1_2048_8192_SHA256,
                    input,
                    sig,
                )
            }
            OidcAlgorithm::ES256 if self.kty == "EC" && self.crv.as_deref() == Some("P-256") => {
                let x = Self::component(self.x.as_deref())?;
                let y = Self::component(self.y.as_deref())?;
                if x.len() != 32 || y.len() != 32 {
                    return Err(VerificationError::Key);
                }
                let mut point = [4; 65];
                point[1..33].copy_from_slice(&x);
                point[33..].copy_from_slice(&y);
                signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, point)
                    .verify(input, sig)
            }
            _ => return Err(VerificationError::Key),
        };
        result.map_err(|_| VerificationError::Signature)
    }
}

impl Claims {
    fn validate(
        self,
        provider: &OidcProvider,
        key: &Jwk,
        nonce: &str,
        now: i64,
    ) -> Result<VerifiedIdentity, VerificationError> {
        let subject = self.subject(provider, key)?;
        let audiences = match &self.aud {
            Audience::One(aud) => std::slice::from_ref(aud),
            Audience::Many(aud) => aud,
        };
        if !audiences.iter().any(|aud| provider.audiences.contains(aud))
            || (audiences.len() > 1 && self.azp.is_none())
            || self
                .azp
                .as_ref()
                .is_some_and(|azp| !audiences.contains(azp) || !provider.audiences.contains(azp))
        {
            return Err(VerificationError::Audience);
        }
        let skew = i64::from(provider.clock_skew_seconds);
        let replay_until = self.exp.saturating_add(skew);
        if replay_until <= now
            || replay_until > now.saturating_add(86_400 + skew)
            || self.iat >= self.exp
            || self.iat > now.saturating_add(skew)
            || self.nbf.is_some_and(|nbf| nbf > now.saturating_add(skew) || nbf >= self.exp)
        {
            return Err(VerificationError::Time);
        }
        if nonce.is_empty()
            || nonce.len() > 255
            || !self
                .nonce
                .as_ref()
                .is_some_and(|claim| bool::from(claim.as_bytes().ct_eq(nonce.as_bytes())))
        {
            return Err(VerificationError::Nonce);
        }
        let mut digest = Sha256::new();
        digest.update(b"strongroom:oidc:replay:v1:");
        for field in [self.iss.as_str(), self.sub.as_str(), nonce] {
            digest.update(
                u64::try_from(field.len()).map_err(|_| VerificationError::Format)?.to_be_bytes(),
            );
            digest.update(field.as_bytes());
        }
        Ok(VerifiedIdentity {
            value: format!("{}|{subject}", self.iss),
            replay_until,
            replay_digest: digest.finalize().into(),
        })
    }

    fn subject(&self, provider: &OidcProvider, key: &Jwk) -> Result<String, VerificationError> {
        if self.sub.is_empty()
            || self.sub.len() > 255
            || !self.sub.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(VerificationError::Format);
        }
        if let Some(template) = &provider.issuer_template {
            let tid = self.tid.filter(|id| !id.is_nil()).ok_or(VerificationError::Issuer)?;
            let oid = self.oid.filter(|id| !id.is_nil()).ok_or(VerificationError::Issuer)?;
            if self.iss != template.replace("{tenantid}", &tid.to_string())
                || (!provider.allowed_tenants.is_empty()
                    && !provider.allowed_tenants.contains(&tid))
                || !key.issuer.as_ref().is_some_and(|issuer| {
                    issuer.replace("{tenantid}", &tid.to_string()) == self.iss
                })
            {
                return Err(VerificationError::Issuer);
            }
            Ok(format!("{tid}|{oid}"))
        } else if provider.issuer.as_deref() == Some(self.iss.as_str()) {
            Ok(self.sub.clone())
        } else {
            Err(VerificationError::Issuer)
        }
    }
}

#[cfg(test)]
mod tests;
