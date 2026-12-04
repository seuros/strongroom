//! Offline verification of Strongroom's audience tokens: compact `EdDSA` JWS
//! (RFC 8037) signed with Ed25519, checked against the JWK set Strongroom
//! publishes at `/.well-known/jwks.json`.
//!
//! The key set is fetched once and cached. A token naming a key the cache
//! does not hold triggers one refresh (at most every [`MIN_REFRESH`]), which
//! is how a key rotation reaches a verifier. Each key's `kid` must be its
//! RFC 7638 thumbprint, as Strongroom writes it: a key set cannot alias one
//! key under another's ID.

use std::collections::HashMap;
use std::sync::RwLock;
use std::time::{Duration, Instant};

use base64ct::{Base64UrlUnpadded, Encoding as _};
use ring::signature::{ED25519, UnparsedPublicKey};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use uuid::Uuid;

/// The shortest interval between two key-set fetches.
pub const MIN_REFRESH: Duration = Duration::from_secs(30);

/// What a verified audience token asserts.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AudienceClaims {
    pub iss: String,
    pub aud: String,
    /// The member.
    pub sub: Uuid,
    /// The namespace the session belongs to.
    pub ns: String,
    pub org: Uuid,
    pub app: Uuid,
    pub iat: i64,
    pub nbf: i64,
    pub exp: i64,
    pub jti: String,
    pub identity_verified: bool,
}

/// Why a token was refused. Never carries the token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum VerifyError {
    #[error("not a compact JWS")]
    Malformed,
    #[error("not an EdDSA JWT")]
    Algorithm,
    #[error("signed by a key the key set does not hold")]
    UnknownKey,
    #[error("bad signature")]
    Signature,
    #[error("another issuer")]
    Issuer,
    #[error("another audience")]
    Audience,
    #[error("expired")]
    Expired,
    #[error("not yet valid")]
    NotYetValid,
    #[error("the key set could not be fetched")]
    KeySet,
}

/// Where the JWK set comes from.
pub trait KeySource: Send + Sync {
    /// The JWK set document.
    fn fetch(&self) -> impl Future<Output = Result<String, VerifyError>> + Send;
}

/// A fixed JWK set (tests, or keys distributed out of band).
#[derive(Debug, Clone)]
pub struct StaticKeys(pub String);

impl KeySource for StaticKeys {
    fn fetch(&self) -> impl Future<Output = Result<String, VerifyError>> + Send {
        std::future::ready(Ok(self.0.clone()))
    }
}

/// `GET /.well-known/jwks.json` on Strongroom's public listener.
#[cfg(feature = "client")]
#[derive(Debug, Clone)]
pub struct HttpKeySource {
    transport: crate::client::HttpTransport,
}

#[cfg(feature = "client")]
impl HttpKeySource {
    /// The key set of the Strongroom whose public listener is `base_url`,
    /// which must be on this host: a loopback address (`127.0.0.0/8`, `::1`)
    /// or `localhost`. This source speaks plain HTTP, so a key set fetched
    /// over a network could be substituted by anyone on the path; a remote
    /// Strongroom needs a [`KeySource`] of your own that fetches over
    /// authenticated HTTPS, or keys pinned out of band ([`StaticKeys`]).
    ///
    /// # Errors
    ///
    /// [`KeySourceError`] for a base URL that is not plain `http` on a
    /// loopback host.
    pub fn new(base_url: &str) -> Result<Self, KeySourceError> {
        let mut url = url::Url::parse(base_url).map_err(|_| KeySourceError)?;
        let loopback = match url.host() {
            Some(url::Host::Ipv4(address)) => address.is_loopback(),
            Some(url::Host::Ipv6(address)) => address.is_loopback(),
            // Never handed to a resolver: `localhost` means 127.0.0.1 here.
            Some(url::Host::Domain(name)) if name.eq_ignore_ascii_case("localhost") => {
                url.set_ip_host(std::net::Ipv4Addr::LOCALHOST.into())
                    .map_err(|()| KeySourceError)?;
                true
            }
            _ => false,
        };
        loopback.then_some(()).ok_or(KeySourceError)?;
        crate::client::HttpTransport::new(url.as_str())
            .map(|transport| Self { transport })
            .map_err(|_| KeySourceError)
    }
}

/// A key-set URL the built-in plaintext source refuses.
#[cfg(feature = "client")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "the built-in JWKS source fetches plain http from a loopback host only; supply a KeySource \
     over authenticated HTTPS, or pinned keys, for a remote Strongroom"
)]
pub struct KeySourceError;

#[cfg(feature = "client")]
impl KeySource for HttpKeySource {
    async fn fetch(&self) -> Result<String, VerifyError> {
        let answer = self
            .transport
            .get_public("/.well-known/jwks.json")
            .await
            .map_err(|_| VerifyError::KeySet)?;
        if answer.status != 200 {
            return Err(VerifyError::KeySet);
        }
        String::from_utf8(answer.body).map_err(|_| VerifyError::KeySet)
    }
}

#[derive(Debug, Default)]
struct Cache {
    keys: HashMap<String, Vec<u8>>,
    fetched: Option<Instant>,
}

/// Verifies audience tokens for one issuer and audience.
#[derive(Debug)]
pub struct AudienceVerifier<S> {
    issuer: String,
    audience: String,
    source: S,
    leeway: Duration,
    cache: RwLock<Cache>,
    /// One refresh at a time: concurrent misses wait for it, then look again.
    refresh: tokio::sync::Mutex<()>,
}

#[derive(Deserialize)]
struct Header {
    alg: String,
    typ: Option<String>,
    kid: String,
}

#[derive(Deserialize)]
struct KeySet {
    keys: Vec<Jwk>,
}

#[derive(Deserialize)]
struct Jwk {
    kty: Option<String>,
    crv: Option<String>,
    kid: Option<String>,
    x: Option<String>,
}

/// The Ed25519 keys of a JWK set whose `kid` is their RFC 7638 thumbprint.
fn parse_key_set(document: &str) -> Result<HashMap<String, Vec<u8>>, VerifyError> {
    let set: KeySet = serde_json::from_str(document).map_err(|_| VerifyError::KeySet)?;
    Ok(set
        .keys
        .into_iter()
        .filter(|jwk| jwk.kty.as_deref() == Some("OKP") && jwk.crv.as_deref() == Some("Ed25519"))
        .filter_map(|jwk| {
            let (kid, x) = (jwk.kid?, jwk.x?);
            let public = Base64UrlUnpadded::decode_vec(&x).ok().filter(|key| key.len() == 32)?;
            let canonical = format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x}"}}"#);
            let thumbprint =
                Base64UrlUnpadded::encode_string(&Sha256::digest(canonical.as_bytes()));
            (thumbprint == kid).then_some((kid, public))
        })
        .collect())
}

impl<S: KeySource> AudienceVerifier<S> {
    /// A verifier accepting tokens of `issuer` for `audience`, with a
    /// 30-second clock leeway.
    pub fn new(issuer: impl Into<String>, audience: impl Into<String>, source: S) -> Self {
        Self {
            issuer: issuer.into(),
            audience: audience.into(),
            source,
            leeway: Duration::from_secs(30),
            cache: RwLock::new(Cache::default()),
            refresh: tokio::sync::Mutex::new(()),
        }
    }

    /// Replaces the clock leeway applied to `exp` and `nbf`.
    #[must_use]
    pub const fn with_leeway(mut self, leeway: Duration) -> Self {
        self.leeway = leeway;
        self
    }

    /// Verifies `token` now.
    ///
    /// # Errors
    ///
    /// [`VerifyError`] naming the first check that failed.
    pub async fn verify(&self, token: &str) -> Result<AudienceClaims, VerifyError> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| i64::try_from(since.as_secs()).unwrap_or(i64::MAX));
        self.verify_at(token, now).await
    }

    /// Verifies `token` at `now` (Unix seconds).
    ///
    /// # Errors
    ///
    /// [`VerifyError`] naming the first check that failed.
    pub async fn verify_at(&self, token: &str, now: i64) -> Result<AudienceClaims, VerifyError> {
        let mut parts = token.split('.');
        let (Some(header), Some(claims), Some(signature), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(VerifyError::Malformed);
        };
        let decode =
            |part: &str| Base64UrlUnpadded::decode_vec(part).map_err(|_| VerifyError::Malformed);
        let parsed: Header =
            serde_json::from_slice(&decode(header)?).map_err(|_| VerifyError::Malformed)?;
        if parsed.alg != "EdDSA" || parsed.typ.as_deref().is_some_and(|typ| typ != "JWT") {
            return Err(VerifyError::Algorithm);
        }
        let key = self.key(&parsed.kid).await?;
        let signing_input = &token[..header.len() + 1 + claims.len()];
        UnparsedPublicKey::new(&ED25519, &key)
            .verify(signing_input.as_bytes(), &decode(signature)?)
            .map_err(|_| VerifyError::Signature)?;
        let claims: AudienceClaims =
            serde_json::from_slice(&decode(claims)?).map_err(|_| VerifyError::Malformed)?;
        let leeway = i64::try_from(self.leeway.as_secs()).unwrap_or(0);
        if claims.iss != self.issuer {
            return Err(VerifyError::Issuer);
        }
        if claims.aud != self.audience {
            return Err(VerifyError::Audience);
        }
        if claims.exp.saturating_add(leeway) <= now {
            return Err(VerifyError::Expired);
        }
        if claims.nbf.saturating_sub(leeway) > now {
            return Err(VerifyError::NotYetValid);
        }
        Ok(claims)
    }

    /// The key `kid`. An unknown one refreshes the set, single-flight: one
    /// fetch at a time, the cooldown reserved before it starts, so concurrent
    /// misses share it and at most one fetch happens per [`MIN_REFRESH`]. A
    /// failed fetch keeps the last good set; under the refresh lock no older
    /// fetch can land after a newer one.
    async fn key(&self, kid: &str) -> Result<Vec<u8>, VerifyError> {
        if let Some(key) = self.cached(kid) {
            return Ok(key);
        }
        let _refreshing = self.refresh.lock().await;
        // Another refresh may have run while this one waited.
        if let Some(key) = self.cached(kid) {
            return Ok(key);
        }
        {
            let mut cache = self.cache.write().unwrap_or_else(std::sync::PoisonError::into_inner);
            if cache.fetched.is_some_and(|at| at.elapsed() < MIN_REFRESH) {
                return Err(VerifyError::UnknownKey);
            }
            cache.fetched = Some(Instant::now());
        }
        let keys = self.source.fetch().await.and_then(|document| parse_key_set(&document))?;
        let mut cache = self.cache.write().unwrap_or_else(std::sync::PoisonError::into_inner);
        cache.keys = keys;
        cache.keys.get(kid).cloned().ok_or(VerifyError::UnknownKey)
    }

    fn cached(&self, kid: &str) -> Option<Vec<u8>> {
        let cache = self.cache.read().unwrap_or_else(std::sync::PoisonError::into_inner);
        cache.keys.get(kid).cloned()
    }
}

#[cfg(test)]
mod tests;
