//! RFC 7591 dynamic client registration, under the profile.
//!
//! Public clients only, so `token_endpoint_auth_method` must be present and `none` (RFC 7591
//! defaults an omitted one to `client_secret_basic`); `grant_types` a subset
//! of `authorization_code` and `refresh_token`; `response_types` of `code`;
//! one to five redirect URIs under the shared rules.

use serde_json::{Value, json};

use super::{HttpAnswer, OAuthError, unavailable};
use crate::client::{RegisteredClient, ServiceClient, ServiceError, Transport};

/// What a registration request asks for, once validated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientMetadata {
    pub client_name: String,
    pub redirect_uris: Vec<String>,
}

const INVALID_METADATA: OAuthError = OAuthError::new(400, "invalid_client_metadata");
const INVALID_REDIRECT: OAuthError = OAuthError::new(400, "invalid_redirect_uri");

/// Validates a registration request body.
///
/// # Errors
///
/// `invalid_client_metadata` or `invalid_redirect_uri` (400), with a fixed
/// description.
pub fn validate(body: &[u8]) -> Result<ClientMetadata, OAuthError> {
    let Ok(Value::Object(metadata)) = serde_json::from_slice::<Value>(body) else {
        return Err(INVALID_METADATA.described("the body must be a JSON object"));
    };
    profile(&metadata, |redirect_uris| default_name(&redirect_uris[0]))
}

/// The profile every client's metadata meets, however the client is known: a
/// registration request and a Client ID Metadata Document alike. `unnamed`
/// labels a client that gives no `client_name`, from its redirect URIs.
pub(super) fn profile(
    metadata: &serde_json::Map<String, Value>,
    unnamed: impl FnOnce(&[String]) -> String,
) -> Result<ClientMetadata, OAuthError> {
    match metadata.get("token_endpoint_auth_method") {
        Some(Value::String(method)) if method == "none" => {}
        _ => {
            return Err(INVALID_METADATA
                .described("token_endpoint_auth_method must be present and \"none\""));
        }
    }
    let subset = |field: &str, allowed: &[&str]| match metadata.get(field) {
        None => true,
        Some(Value::Array(values)) => {
            values.iter().all(|value| value.as_str().is_some_and(|value| allowed.contains(&value)))
        }
        Some(_) => false,
    };
    if !subset("grant_types", &["authorization_code", "refresh_token"]) {
        return Err(INVALID_METADATA
            .described("grant_types must be a subset of authorization_code and refresh_token"));
    }
    if !subset("response_types", &["code"]) {
        return Err(INVALID_METADATA.described("response_types must be a subset of code"));
    }
    let Some(Value::Array(uris)) = metadata.get("redirect_uris") else {
        return Err(INVALID_REDIRECT.described("redirect_uris is required"));
    };
    let redirect_uris: Vec<String> =
        uris.iter().filter_map(|uri| uri.as_str().map(str::to_owned)).collect();
    let distinct =
        redirect_uris.iter().enumerate().all(|(i, uri)| !redirect_uris[..i].contains(uri));
    let valid = redirect_uris.len() == uris.len()
        && (1..=5).contains(&redirect_uris.len())
        && distinct
        && redirect_uris.iter().all(|uri| crate::redirect::validate_redirect_uri(uri).is_ok());
    if !valid {
        return Err(INVALID_REDIRECT.described(
            "redirect_uris must be 1 to 5 distinct https, loopback http, http://localhost or \
             reverse-domain private-use scheme:/path URIs without fragment, userinfo or reserved \
             query parameters",
        ));
    }
    let client_name = match metadata.get("client_name") {
        None => unnamed(&redirect_uris),
        Some(Value::String(name)) if valid_name(name) => name.clone(),
        Some(_) => {
            return Err(INVALID_METADATA
                .described("client_name must be 1 to 80 characters without control characters"));
        }
    };
    Ok(ClientMetadata { client_name, redirect_uris })
}

/// 1 to 80 characters, none a control: what Strongroom stores.
pub(super) fn valid_name(name: &str) -> bool {
    (1..=80).contains(&name.chars().count()) && !name.chars().any(char::is_control)
}

/// A client without a name is labelled by its first redirect URI's host.
fn default_name(redirect_uri: &str) -> String {
    url::Url::parse(redirect_uri)
        .ok()
        .and_then(|url| url.host_str().map(str::to_owned))
        .filter(|host| valid_name(host))
        .unwrap_or_else(|| "Unnamed client".to_owned())
}

/// The RFC 7591 answer for a registered client.
#[must_use]
pub fn response(client: &RegisteredClient, issued_at: i64) -> Value {
    json!({
        "client_id": client.client_id,
        "client_id_issued_at": issued_at,
        "client_name": client.name,
        "redirect_uris": client.redirect_uris,
        "token_endpoint_auth_method": "none",
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
    })
}

/// The whole registration endpoint: validate, register with Strongroom (always
/// a dynamic client), answer `201` or an OAuth error.
pub async fn register<T: Transport>(client: &ServiceClient<T>, body: &[u8]) -> HttpAnswer {
    let metadata = match validate(body) {
        Ok(metadata) => metadata,
        Err(error) => return error.answer(),
    };
    match client.register_client(&metadata.client_name, &metadata.redirect_uris).await {
        Ok(registered) => {
            let now = jiff::Timestamp::now().as_second();
            HttpAnswer::json(201, &response(&registered, now))
        }
        Err(error) => registration_error(&error).answer(),
    }
}

/// Strongroom's refusal of a registration, as an OAuth error.
#[must_use]
pub const fn registration_error(error: &ServiceError) -> OAuthError {
    match error {
        ServiceError::InvalidRequest { .. } => {
            INVALID_METADATA.described("the client metadata was refused")
        }
        ServiceError::RegistrationClosed => OAuthError::new(403, "access_denied")
            .described("dynamic client registration is disabled"),
        ServiceError::RetryLater { retry_after, .. } | ServiceError::Busy { retry_after } => {
            unavailable(*retry_after)
        }
        ServiceError::Transport(_) => unavailable(std::time::Duration::from_secs(1)),
        _ => OAuthError::new(500, "server_error"),
    }
}
