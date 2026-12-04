//! The token endpoint.
//!
//! Form-encoded requests for the `authorization_code` and
//! `refresh_token` grants of public clients, Strongroom's answers turned into
//! the RFC 6749 shapes, `Cache-Control: no-store` on all of them. Errors keep
//! `invalid_request`, `invalid_client`, `invalid_grant`, `invalid_target`,
//! `invalid_scope` and `unsupported_grant_type` apart and never reveal account
//! state.

use std::fmt;
use std::time::Duration;

use serde_json::json;

use super::{HttpAnswer, OAuthError, pairs, single, unavailable};
use crate::client::{
    ExchangeRequest, GrantTokens, RefreshRequest, Resources, ServiceClient, ServiceError, Transport,
};

/// A parsed token request. `Debug` never shows a code, verifier or token.
#[derive(Clone, PartialEq, Eq)]
pub enum TokenRequest {
    AuthorizationCode {
        client_id: String,
        code: String,
        code_verifier: String,
        redirect_uri: Option<String>,
        resources: Vec<String>,
    },
    RefreshToken {
        client_id: String,
        refresh_token: String,
        scope: Option<String>,
        resources: Vec<String>,
    },
}

impl fmt::Debug for TokenRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AuthorizationCode { client_id, redirect_uri, resources, .. } => f
                .debug_struct("AuthorizationCode")
                .field("client_id", client_id)
                .field("redirect_uri", redirect_uri)
                .field("resources", resources)
                .finish_non_exhaustive(),
            Self::RefreshToken { client_id, scope, resources, .. } => f
                .debug_struct("RefreshToken")
                .field("client_id", client_id)
                .field("scope", scope)
                .field("resources", resources)
                .finish_non_exhaustive(),
        }
    }
}

/// Whether a request's raw `Content-Type` header values announce a form body.
///
/// Exactly one header, visible ASCII, the media type
/// `application/x-www-form-urlencoded` (case-insensitive), and at most one
/// parameter, `charset=utf-8` (case-insensitive, optionally quoted).
/// Anything else is `invalid_request` before the body is read.
#[must_use]
pub fn is_form(content_type: &[&[u8]]) -> bool {
    let [raw] = content_type else {
        return false;
    };
    let Ok(value) = std::str::from_utf8(raw) else {
        return false;
    };
    if !value.bytes().all(|byte| byte == b'\t' || (0x20..0x7f).contains(&byte)) {
        return false;
    }
    let ows: &[char] = &[' ', '\t'];
    let mut parts = value.split(';');
    let media = parts.next().unwrap_or_default().trim_matches(ows);
    let Some((kind, subtype)) = media.split_once('/') else {
        return false;
    };
    // Equal to fixed tokens, so type, subtype and parameter name are tokens.
    if !kind.eq_ignore_ascii_case("application")
        || !subtype.eq_ignore_ascii_case("x-www-form-urlencoded")
    {
        return false;
    }
    let mut charset = false;
    for parameter in parts {
        let Some((name, value)) = parameter.trim_matches(ows).split_once('=') else {
            return false;
        };
        let value =
            value.strip_prefix('"').and_then(|quoted| quoted.strip_suffix('"')).unwrap_or(value);
        if charset || !name.eq_ignore_ascii_case("charset") || !value.eq_ignore_ascii_case("utf-8")
        {
            return false;
        }
        charset = true;
    }
    true
}

/// Reads an `application/x-www-form-urlencoded` token request body.
///
/// # Errors
///
/// `invalid_request` (a missing or repeated parameter; `resource` may
/// repeat), `invalid_client` (a client secret: only public clients exist),
/// `unsupported_grant_type`.
pub fn parse(body: &[u8]) -> Result<TokenRequest, OAuthError> {
    let input = std::str::from_utf8(body).map_err(|_| OAuthError::invalid_request())?;
    let pairs = pairs(input);
    let one = |name: &str| single(&pairs, name).map_err(|()| OAuthError::invalid_request());
    let required = |name: &str| {
        one(name)?.filter(|value| !value.is_empty()).ok_or_else(OAuthError::invalid_request)
    };
    if one("client_secret")?.is_some() {
        return Err(
            OAuthError::new(401, "invalid_client").described("only public clients are supported")
        );
    }
    let resources: Vec<String> =
        pairs.iter().filter(|(key, _)| key == "resource").map(|(_, value)| value.clone()).collect();
    match required("grant_type")? {
        "authorization_code" => Ok(TokenRequest::AuthorizationCode {
            client_id: required("client_id")?.to_owned(),
            code: required("code")?.to_owned(),
            code_verifier: required("code_verifier")?.to_owned(),
            redirect_uri: one("redirect_uri")?.map(str::to_owned),
            resources,
        }),
        "refresh_token" => Ok(TokenRequest::RefreshToken {
            client_id: required("client_id")?.to_owned(),
            refresh_token: required("refresh_token")?.to_owned(),
            scope: one("scope")?.map(str::to_owned),
            resources,
        }),
        _ => Err(OAuthError::new(400, "unsupported_grant_type")),
    }
}

/// The `200` answer for fresh grant tokens, `expires_in` counted from `now`.
#[must_use]
pub fn success(tokens: &GrantTokens, now: jiff::Timestamp) -> HttpAnswer {
    let expires_in = tokens.access_expires_at.as_second().saturating_sub(now.as_second()).max(0);
    HttpAnswer::json(
        200,
        &json!({
            "access_token": tokens.access_token.expose(),
            "token_type": "Bearer",
            "expires_in": expires_in,
            "refresh_token": tokens.refresh_token.expose(),
            "scope": tokens.scope,
        }),
    )
}

/// Strongroom's refusal as an OAuth token error. Busy and rate-limited
/// answers fail closed with `503 temporarily_unavailable` and `Retry-After`;
/// anything a client cannot act on is `500 server_error`.
#[must_use]
pub const fn error(error: &ServiceError) -> OAuthError {
    match error {
        ServiceError::InvalidGrant => OAuthError::new(400, "invalid_grant"),
        ServiceError::InvalidTarget { .. } => OAuthError::new(400, "invalid_target"),
        ServiceError::InvalidScope => OAuthError::new(400, "invalid_scope"),
        ServiceError::InvalidRequest { .. } => OAuthError::invalid_request(),
        ServiceError::InvalidClient => OAuthError::new(401, "invalid_client"),
        ServiceError::RetryLater { retry_after, .. } | ServiceError::Busy { retry_after } => {
            unavailable(*retry_after)
        }
        ServiceError::Transport(_) => unavailable(Duration::from_secs(1)),
        _ => OAuthError::new(500, "server_error"),
    }
}

/// The whole token endpoint: parse, ask Strongroom, answer.
pub async fn token<T: Transport>(client: &ServiceClient<T>, body: &[u8]) -> HttpAnswer {
    let request = match parse(body) {
        Ok(request) => request,
        Err(refused) => return refused.answer(),
    };
    let answered = match &request {
        TokenRequest::AuthorizationCode {
            client_id,
            code,
            code_verifier,
            redirect_uri,
            resources,
        } => {
            let resources: Vec<&str> = resources.iter().map(String::as_str).collect();
            let exchange = ExchangeRequest {
                client_id,
                code,
                code_verifier,
                redirect_uri: redirect_uri.as_deref(),
                resource: Resources(&resources),
            };
            client.exchange(&exchange).await
        }
        TokenRequest::RefreshToken { client_id, refresh_token, scope, resources } => {
            let resources: Vec<&str> = resources.iter().map(String::as_str).collect();
            let refresh = RefreshRequest {
                client_id,
                refresh_token,
                scope: scope.as_deref(),
                resource: Resources(&resources),
            };
            client.refresh(&refresh).await
        }
    };
    match answered {
        Ok(tokens) => success(&tokens, jiff::Timestamp::now()),
        Err(refused) => error(&refused).answer(),
    }
}
