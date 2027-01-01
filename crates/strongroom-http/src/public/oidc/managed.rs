//! Server-side OIDC authorization code flow. No callback-supplied URLs.

use std::time::{Duration, Instant};

use base64ct::{Base64, Encoding as _};
use rama::http::{Body, Request};
use strongroom_core::auth::oidc::VerifiedIdentity;
use strongroom_core::auth::oidc::transaction::{Binding, Pending};
use strongroom_core::config::{AuthorizationCode, OAuthProfile};
mod profile;
use url::Url;

#[cfg(test)]
mod tests;

use super::{
    Account, ApiError, AuthError, Deserialize, Provider, PublicState, Response, StatusCode, json,
    keys,
};

#[derive(Clone, Deserialize)]
pub(super) struct Endpoints {
    pub(super) jwks_uri: Option<String>,
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    token_endpoint_auth_methods_supported: Option<Vec<String>>,
    code_challenge_methods_supported: Option<Vec<String>>,
}

fn trusted_endpoint(raw: &str, issuer: &Url, pin: Option<&str>) -> bool {
    let Ok(url) = Url::parse(raw) else { return false };
    url.scheme() == "https"
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
        && url.as_str() == raw
        && pin.map_or_else(|| url.origin() == issuer.origin(), |expected| raw == expected)
}

const ENTRA_TEMPLATE: &str = "https://login.microsoftonline.com/{tenantid}/v2.0";
const ENTRA_COMMON: &str = "https://login.microsoftonline.com/common/v2.0";

fn discovery_base(issuer: &str) -> &str {
    if issuer == ENTRA_TEMPLATE { ENTRA_COMMON } else { issuer }
}

impl Endpoints {
    fn validate(&self, issuer: &str, flow: &AuthorizationCode) -> Result<(), ApiError> {
        let google = (issuer == "https://accounts.google.com")
            .then_some("https://oauth2.googleapis.com/token");
        let origin = Url::parse(discovery_base(issuer)).map_err(|_| ApiError::Saturated)?;
        if issuer == ENTRA_TEMPLATE
            && (self.authorization_endpoint
                != "https://login.microsoftonline.com/common/oauth2/v2.0/authorize"
                || self.token_endpoint
                    != "https://login.microsoftonline.com/common/oauth2/v2.0/token")
        {
            return Err(ApiError::Saturated);
        }
        if self.issuer != issuer
            || !trusted_endpoint(
                &self.authorization_endpoint,
                &origin,
                flow.authorization_endpoint.as_deref(),
            )
            || !trusted_endpoint(
                &self.token_endpoint,
                &origin,
                flow.token_endpoint.as_deref().or(google),
            )
            || self
                .code_challenge_methods_supported
                .as_ref()
                .is_some_and(|methods| !methods.iter().any(|m| m == "S256"))
            || self.token_endpoint_auth_methods_supported.as_ref().is_some_and(|methods| {
                !methods
                    .iter()
                    .any(|m| matches!(m.as_str(), "client_secret_basic" | "client_secret_post"))
            })
        {
            return Err(ApiError::Saturated);
        }
        Ok(())
    }

    fn use_post(&self) -> bool {
        self.token_endpoint_auth_methods_supported
            .as_ref()
            .is_some_and(|methods| methods.iter().any(|m| m == "client_secret_post"))
    }
}

impl Provider {
    fn managed_issuer(&self) -> Result<&str, ApiError> {
        self.policy
            .issuer
            .as_deref()
            .or(self.policy.issuer_template.as_deref())
            .or_else(|| self.policy.oauth_profile.map(OAuthProfile::namespace))
            .ok_or(ApiError::NOT_FOUND)
    }

    pub(super) async fn endpoints(&self) -> Result<Endpoints, ApiError> {
        if let Some(strategy) = self.policy.oauth_profile {
            return Ok(profile::endpoints(strategy));
        }
        let mut cache = self.endpoints.lock().await;
        if let Some((info, until)) = &*cache
            && *until > Instant::now()
        {
            return Ok(info.clone());
        }
        let issuer = self.managed_issuer()?;
        let (info, ttl): (Endpoints, _) = keys::discover(discovery_base(issuer)).await?;
        info.validate(issuer, self.policy.authorization_code.as_ref().ok_or(ApiError::NOT_FOUND)?)?;
        *cache = Some((info.clone(), Instant::now() + ttl));
        drop(cache);
        Ok(info)
    }

    fn binding<'a>(&'a self, account: &'a Account) -> Result<Binding<'a>, ApiError> {
        Ok(Binding {
            scope: account.scope.ok_or(ApiError::NOT_FOUND)?,
            namespace: account.name(),
            provider: &self.policy.name,
            issuer: self.managed_issuer()?,
            flow: self.policy.authorization_code.as_ref().ok_or(ApiError::NOT_FOUND)?,
        })
    }
}

fn redirect(
    endpoint: &str,
    flow: &AuthorizationCode,
    pending: &Pending,
    oidc: bool,
) -> Result<String, ApiError> {
    let mut url = Url::parse(endpoint).map_err(|_| ApiError::Saturated)?;
    url.query_pairs_mut()
        .append_pair("client_id", &flow.client_id)
        .append_pair("redirect_uri", &flow.redirect_uri)
        .append_pair("response_type", "code")
        .append_pair("scope", &flow.scopes.join(" "))
        .append_pair("state", &pending.state)
        .append_pair("code_challenge", &pending.challenge)
        .append_pair("code_challenge_method", "S256");
    if oidc {
        url.query_pairs_mut().append_pair("nonce", &pending.nonce);
    }
    Ok(url.into())
}

pub(super) async fn begin(
    state: &PublicState,
    account: &Account,
    index: usize,
    bytes: &[u8],
) -> Result<Response, ApiError> {
    if !bytes.is_empty()
        && serde_json::from_slice::<serde_json::Value>(bytes).ok() != Some(serde_json::json!({}))
    {
        return Err(ApiError::INVALID_JSON);
    }
    let provider = &state.oidc_providers[index];
    let binding = provider.binding(account)?;
    let info = tokio::time::timeout(Duration::from_secs(2), provider.endpoints())
        .await
        .map_err(|_| ApiError::Saturated)??;
    let pending = state.db.run(|db| binding.begin(db)).await?;
    let url = redirect(
        &info.authorization_endpoint,
        binding.flow,
        &pending,
        provider.policy.oauth_profile.is_none(),
    )?;
    Ok(json(
        StatusCode::OK,
        serde_json::json!({
            "transaction": pending.transaction, "authorization_url": url
        }),
        None,
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Callback {
    transaction: String,
    state: String,
    code: Option<String>,
    error: Option<String>,
    /// Read by the caller, through `DeviceBody::peek`.
    #[serde(default)]
    #[allow(dead_code)]
    device: Option<serde::de::IgnoredAny>,
}

pub(super) async fn complete(
    state: &PublicState,
    account: &Account,
    index: usize,
    bytes: &[u8],
) -> Result<VerifiedIdentity, ApiError> {
    let callback: Callback = serde_json::from_slice(bytes).map_err(|_| ApiError::INVALID_JSON)?;
    let provider = &state.oidc_providers[index];
    let binding = provider.binding(account)?;
    let (nonce, verifier) =
        state.db.run(|db| binding.consume(db, &callback.transaction, &callback.state)).await?;
    let Some(code) = callback.code.filter(|s| !s.is_empty() && callback.error.is_none()) else {
        return Err(ApiError::Auth(AuthError::InvalidCredentials));
    };
    tokio::time::timeout(
        Duration::from_secs(5),
        exchange(provider, binding.flow, &code, &verifier, &nonce),
    )
    .await
    .map_err(|_| ApiError::Saturated)?
}

#[derive(Deserialize)]
struct Tokens {
    id_token: String,
}

async fn exchange(
    provider: &Provider,
    flow: &AuthorizationCode,
    code: &str,
    verifier: &str,
    nonce: &str,
) -> Result<VerifiedIdentity, ApiError> {
    let info = provider.endpoints().await?;
    let config = flow.clone();
    let secret = tokio::task::spawn_blocking(move || config.secret())
        .await
        .map_err(|_| ApiError::Saturated)?
        .map_err(|_| ApiError::Saturated)?;
    let request = token_request(&info, flow, &secret, code, verifier)?;
    let (bytes, _) = keys::send(request).await?;
    if let Some(strategy) = provider.policy.oauth_profile {
        return profile::identity(strategy, &bytes, nonce).await;
    }
    let tokens: Tokens = keys::decode(&bytes)?;
    provider.verify(&tokens.id_token, nonce).await
}

fn token_request(
    info: &Endpoints,
    flow: &AuthorizationCode,
    secret: &str,
    code: &str,
    verifier: &str,
) -> Result<Request, ApiError> {
    let mut request = Request::post(info.token_endpoint.as_str());
    let mut form = url::form_urlencoded::Serializer::new(String::new());
    if info.use_post() {
        form.append_pair("client_id", &flow.client_id).append_pair("client_secret", secret);
    } else {
        // RFC 6749 §2.3.1: form-encode each credential before joining.
        let encode =
            |s: &str| url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>();
        let credentials = format!("{}:{}", encode(&flow.client_id), encode(secret));
        let encoded = Base64::encode_string(credentials.as_bytes());
        request = request.header("authorization", format!("Basic {encoded}"));
    }
    let form = form
        .append_pair("grant_type", "authorization_code")
        .append_pair("redirect_uri", &flow.redirect_uri)
        .append_pair("code", code)
        .append_pair("code_verifier", verifier)
        .finish();
    request
        .header("accept", "application/json")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(form))
        .map_err(|_| ApiError::Saturated)
}
