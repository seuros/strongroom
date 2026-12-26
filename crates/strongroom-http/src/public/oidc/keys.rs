use std::time::{Duration, Instant};

use breaker_machines::AsyncCircuitBreaker;
use rama::Service as _;
use rama::http::{
    Body, Request, StatusCode, body::util::BodyExt as _, client::DefaultHttpWebClient,
};
use strongroom_core::auth::oidc::{self, Jwks, VerificationError, VerifiedIdentity};
use strongroom_core::{AuthError, config::OidcProvider};
use tokio::sync::Mutex;

use super::ApiError;

const TIMEOUT: Duration = Duration::from_secs(2);
const CAP: usize = 128 * 1024;

#[derive(Default)]
struct Cache {
    keys: Option<(Jwks, Instant)>,
    attempted: Option<Instant>,
}

pub(in crate::public) struct Provider {
    pub policy: OidcProvider,
    cache: Mutex<Cache>,
    pub(super) endpoints: Mutex<Option<(super::managed::Endpoints, Instant)>>,
    breaker: AsyncCircuitBreaker,
}

impl std::fmt::Debug for Provider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Provider").field("name", &self.policy.name).finish_non_exhaustive()
    }
}

impl Provider {
    pub fn new(policy: OidcProvider) -> Self {
        Self {
            // Loads are spaced >= 60 s apart, so the window must span several
            // of them or three failures can never coincide.
            breaker: AsyncCircuitBreaker::new(
                "oidc-jwks",
                crate::db::breaker_policy(3, Duration::from_secs(600), Duration::from_secs(300), 2),
            ),
            policy,
            cache: Mutex::default(),
            endpoints: Mutex::default(),
        }
    }

    pub async fn verify(&self, token: &str, nonce: &str) -> Result<VerifiedIdentity, ApiError> {
        tokio::time::timeout(TIMEOUT, self.verify_inner(token, nonce))
            .await
            .map_err(|_| ApiError::Saturated)?
    }

    async fn verify_inner(&self, token: &str, nonce: &str) -> Result<VerifiedIdentity, ApiError> {
        let mut cache = self.cache.lock().await;
        let verify = |keys: &Jwks| {
            oidc::verify(&self.policy, keys, token, nonce, jiff::Timestamp::now().as_second())
        };
        let denied = |_| ApiError::Auth(AuthError::InvalidCredentials);
        let recently_attempted =
            cache.attempted.is_some_and(|last| last.elapsed() < Duration::from_secs(60));
        if let Some((keys, expiry)) = &cache.keys
            && *expiry > Instant::now()
        {
            let result = verify(keys);
            if !matches!(result, Err(VerificationError::Key)) || recently_attempted {
                return result.map_err(denied);
            }
        }
        if recently_attempted {
            return Err(ApiError::Saturated);
        }
        let ticket = self.breaker.admit().map_err(|_| ApiError::Saturated)?;
        cache.attempted = Some(Instant::now());
        let loaded = self.load().await;
        ticket.complete(loaded.as_ref().map(|_| ()).map_err(|_| ())).unwrap_or_default();
        let (keys, ttl) = loaded?;
        let result = verify(&keys).map_err(denied);
        cache.keys = Some((keys, Instant::now() + ttl));
        result
    }

    async fn load(&self) -> Result<(Jwks, Duration), ApiError> {
        let unavailable = || ApiError::Saturated;
        if let Some(path) = &self.policy.jwks_file {
            let path = path.clone();
            return tokio::task::spawn_blocking(move || Jwks::from_file(&path))
                .await
                .map_err(|_| unavailable())?
                .map(|keys| (keys, Duration::from_secs(300)))
                .map_err(|_| unavailable());
        }
        let uri = if let Some(uri) = &self.policy.jwks_uri {
            uri.clone()
        } else if self.policy.authorization_code.is_some() {
            self.endpoints().await?.jwks_uri.ok_or_else(unavailable)?
        } else {
            let issuer = self.policy.issuer.as_deref().ok_or_else(unavailable)?;
            let (info, _): (Discovery, _) = discover(issuer).await?;
            if info.issuer != issuer {
                return Err(unavailable());
            }
            info.jwks_uri
        };
        let (bytes, ttl) = fetch(&uri).await?;
        Ok((Jwks::from_bytes(&bytes).map_err(|_| unavailable())?, ttl))
    }
}

#[derive(serde::Deserialize)]
struct Discovery {
    issuer: String,
    jwks_uri: String,
}

pub(super) fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, ApiError> {
    serde_json::from_slice(bytes).map_err(|_| ApiError::Saturated)
}

pub(super) async fn discover<T: serde::de::DeserializeOwned>(
    base: &str,
) -> Result<(T, Duration), ApiError> {
    let (bytes, ttl) =
        fetch(&format!("{}/.well-known/openid-configuration", base.trim_end_matches('/'))).await?;
    Ok((decode(&bytes)?, ttl))
}

async fn fetch(uri: &str) -> Result<(Vec<u8>, Duration), ApiError> {
    let unavailable = || ApiError::Saturated;
    let url = url::Url::parse(uri).map_err(|_| unavailable())?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(unavailable());
    }
    let req = Request::get(url.as_str()).body(Body::empty()).map_err(|_| unavailable())?;
    send(req).await
}

pub(super) async fn send(req: Request) -> Result<(Vec<u8>, Duration), ApiError> {
    let unavailable = || ApiError::Saturated;
    let exchange = req.method() == rama::http::Method::POST;
    let client = DefaultHttpWebClient::default();
    let response = client.serve(req).await.map_err(|_| unavailable())?;
    drop(client);
    if exchange && response.status() == StatusCode::BAD_REQUEST {
        return Err(ApiError::Auth(AuthError::InvalidCredentials));
    }
    if response.status() != StatusCode::OK {
        return Err(unavailable());
    }
    let ttl = response
        .headers()
        .get("cache-control")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            v.split(',').find_map(|part| part.trim().strip_prefix("max-age=")?.parse::<u64>().ok())
        })
        .unwrap_or(300)
        .clamp(60, 3600);
    let mut body = response.into_body();
    let mut bytes = Vec::new();
    while let Some(frame) = body.frame().await {
        if let Ok(data) = frame.map_err(|_| unavailable())?.into_data() {
            if data.len() > CAP - bytes.len() {
                return Err(unavailable());
            }
            bytes.extend_from_slice(&data);
        }
    }
    Ok((bytes, Duration::from_secs(ttl)))
}

#[cfg(test)]
mod tests;
