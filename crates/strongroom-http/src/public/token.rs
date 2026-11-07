//! `POST /accounts/{name}/token` mints an audience token from the presented
//! session; `GET /.well-known/jwks.json` publishes the keys that verify it.
//! Both exist only when `[tokens]` is configured.

use std::collections::BTreeMap;
use std::convert::Infallible;

use jiff::Timestamp;
use rama::Service;
use rama::bytes::Bytes;
use rama::http::header;
use rama::http::{Body, HeaderValue, Request, Response, StatusCode};
use serde::{Deserialize, Serialize};
use strongroom_core::Error;
use strongroom_core::auth::audience_token::{MintError, MintRequest, TokenKeys};
use strongroom_core::auth::session::load_session_in_scope;
use strongroom_core::config::TokensConfig;

use super::accounts::Account;
use super::response::{ApiError, json};
use super::{PublicState, read_body};

/// Path of the published key set.
pub(super) const JWKS_PATH: &str = "/.well-known/jwks.json";

/// The signing keys and what each audience may receive.
#[derive(Debug)]
pub(super) struct Tokens {
    keys: TokenKeys,
    issuer: Box<str>,
    audiences: BTreeMap<Box<str>, Audience>,
    /// The key set, serialized once: it changes only with a restart.
    jwks: Bytes,
}

#[derive(Debug)]
struct Audience {
    namespaces: Box<[Box<str>]>,
    ttl_seconds: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenBody {
    audience: String,
}

#[derive(Serialize)]
struct TokenResponse<'a> {
    token: &'a str,
    token_type: &'static str,
    audience: &'a str,
    expires_at: Timestamp,
}

impl Tokens {
    pub(super) fn new(config: &TokensConfig, keys: TokenKeys) -> Self {
        let audiences = config
            .audiences
            .iter()
            .map(|(name, audience)| {
                let namespaces = audience.namespaces.iter().map(|ns| ns.as_str().into()).collect();
                let ttl_seconds = audience.ttl_seconds.as_secs();
                (name.as_str().into(), Audience { namespaces, ttl_seconds })
            })
            .collect();
        let jwks = Bytes::from(keys.jwks_json());
        Self { keys, issuer: config.issuer.as_str().into(), audiences, jwks }
    }

    /// Whether any audience accepts tokens from `namespace`.
    pub(super) fn mints_for(&self, namespace: &str) -> bool {
        self.audiences.values().any(|audience| audience.accepts(namespace))
    }

    fn audience(&self, namespace: &str, name: &str) -> Option<(&str, &Audience)> {
        self.audiences
            .get_key_value(name)
            .filter(|(_, audience)| audience.accepts(namespace))
            .map(|(name, audience)| (&**name, audience))
    }
}

impl Audience {
    fn accepts(&self, namespace: &str) -> bool {
        self.namespaces.iter().any(|ns| &**ns == namespace)
    }
}

/// Mints a token for the presented session, in the account's trusted scope.
///
/// The audience is checked before the database, so an unknown or foreign one
/// says nothing about the session. The token never outlives the session.
pub(super) async fn mint(
    state: &PublicState,
    account: &Account,
    req: Request,
) -> Result<Response, ApiError> {
    let (Some(tokens), Some(scope)) = (state.tokens.as_ref(), account.scope) else {
        return Err(ApiError::NOT_FOUND);
    };
    let session_token = account.cookie.token(req.headers()).ok_or(ApiError::INVALID_SESSION)?;
    let bytes = read_body(req).await?;
    let body: TokenBody = serde_json::from_slice(&bytes).map_err(|_| ApiError::INVALID_JSON)?;
    let (audience_name, audience) =
        tokens.audience(account.name(), &body.audience).ok_or(ApiError::UNKNOWN_AUDIENCE)?;
    let session = state.db.run(|db| load_session_in_scope(db, &session_token, scope)).await?;
    let now = Timestamp::now();
    session.is_valid_at(now).ok_or(ApiError::INVALID_SESSION)?;
    let request = MintRequest {
        issuer: &tokens.issuer,
        audience: audience_name,
        namespace: account.name(),
        ttl_seconds: audience.ttl_seconds,
        now,
    };
    let minted = tokens.keys.mint(request, &session).map_err(|error| match error {
        MintError::SessionEnding => ApiError::INVALID_SESSION,
        MintError::Randomness => ApiError::Core(Error::AudienceTokenGeneration),
    })?;
    state.metrics.token_issued();
    let response = TokenResponse {
        token: &minted.token,
        token_type: "Bearer",
        audience: audience_name,
        expires_at: minted.expires_at,
    };
    Ok(json(StatusCode::OK, response, None))
}

/// `GET /.well-known/jwks.json`: public, cacheable, no credentials involved.
#[derive(Clone)]
pub(super) struct KeySet {
    body: Bytes,
}

impl KeySet {
    pub(super) fn new(tokens: &Tokens) -> Self {
        Self { body: tokens.jwks.clone() }
    }
}

impl Service<Request> for KeySet {
    type Output = Response;
    type Error = Infallible;

    fn serve(
        &self,
        _req: Request,
    ) -> impl Future<Output = Result<Response, Infallible>> + Send + '_ {
        let mut response = Response::new(Body::from(self.body.clone()));
        let headers = response.headers_mut();
        headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("public, max-age=300"));
        headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
        std::future::ready(Ok(response))
    }
}
