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
            breaker: AsyncCircuitBreaker::builder("oidc-jwks")
                // Loads are spaced >= 60 s apart, so the window must span
                // several of them or three failures can never coincide.
                .failure_threshold(3)
                .failure_window_secs(600.0)
                .half_open_timeout_secs(300.0)
                .build_async(),
            policy,
            cache: Mutex::default(),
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
        if let Some((keys, expiry)) = &cache.keys
            && *expiry > Instant::now()
        {
            let result = verify(keys);
            if !matches!(result, Err(VerificationError::Key))
                || cache.attempted.is_some_and(|last| last.elapsed() < Duration::from_secs(60))
            {
                return result.map_err(denied);
            }
        }
        if cache.attempted.is_some_and(|last| last.elapsed() < Duration::from_secs(60)) {
            return Err(ApiError::Saturated);
        }
        let ticket = self.breaker.try_acquire().map_err(|_| ApiError::Saturated)?;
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
        } else {
            let issuer = self.policy.issuer.as_deref().ok_or_else(unavailable)?;
            let (bytes, _) = fetch(&format!(
                "{}/.well-known/openid-configuration",
                issuer.trim_end_matches('/')
            ))
            .await?;
            let info: Discovery = serde_json::from_slice(&bytes).map_err(|_| unavailable())?;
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
    let client = DefaultHttpWebClient::default();
    let response = client.serve(req).await.map_err(|_| unavailable())?;
    drop(client);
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
