//! The protected resource: the bearer token of each request, introspected
//! against the resource from the application's own configuration, and the
//! `WWW-Authenticate` challenges (RFC 6750, RFC 9728).

use super::{HttpAnswer, OAuthConfig};
use crate::client::{ActiveToken, Introspection, ServiceClient, Transport};

/// Why a request carries no usable bearer token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BearerError {
    /// No `Authorization` header: challenge without an error.
    Missing,
    /// Several headers, another scheme, or an empty token.
    Malformed,
}

/// The token of the request's one `Authorization: Bearer <token>` header
/// (the scheme compared case-insensitively). Tokens in a query or body are
/// never read.
///
/// # Errors
///
/// [`BearerError`].
pub fn bearer_token<'a>(authorization: &[&'a str]) -> Result<&'a str, BearerError> {
    let header = match authorization {
        [] => return Err(BearerError::Missing),
        [one] => *one,
        _ => return Err(BearerError::Malformed),
    };
    let (scheme, token) = header.split_once(' ').ok_or(BearerError::Malformed)?;
    let token = token.trim();
    let shaped = scheme.eq_ignore_ascii_case("bearer")
        && !token.is_empty()
        && token.bytes().all(|b| b.is_ascii_graphic());
    shaped.then_some(token).ok_or(BearerError::Malformed)
}

/// `401` with `WWW-Authenticate: Bearer resource_metadata="..."`, and
/// `error="invalid_token"` when a token was presented and refused.
#[must_use]
pub fn unauthorized(resource: &str, invalid_token: bool) -> HttpAnswer {
    let metadata = OAuthConfig::resource_metadata_url(resource);
    let challenge = if invalid_token {
        format!(r#"Bearer error="invalid_token", resource_metadata="{metadata}""#)
    } else {
        format!(r#"Bearer resource_metadata="{metadata}""#)
    };
    let error = if invalid_token { "invalid_token" } else { "unauthorized" };
    let mut answer = HttpAnswer::json(401, &serde_json::json!({ "error": error }));
    answer.headers.push(("www-authenticate", challenge));
    answer
}

/// `403` with `WWW-Authenticate: Bearer error="insufficient_scope",
/// scope="<needed>", resource_metadata="..."`.
#[must_use]
pub fn insufficient_scope(resource: &str, scope: &str) -> HttpAnswer {
    let metadata = OAuthConfig::resource_metadata_url(resource);
    let challenge = format!(
        r#"Bearer error="insufficient_scope", scope="{scope}", resource_metadata="{metadata}""#
    );
    let mut answer = HttpAnswer::json(
        403,
        &serde_json::json!({ "error": "insufficient_scope", "scope": scope }),
    );
    answer.headers.push(("www-authenticate", challenge));
    answer
}

/// Strongroom could not answer: fail closed.
#[must_use]
pub fn unavailable() -> HttpAnswer {
    let mut answer =
        HttpAnswer::json(503, &serde_json::json!({ "error": "temporarily_unavailable" }));
    answer.headers.push(("retry-after", "1".to_owned()));
    answer
}

/// Authenticates one request to `resource`: its bearer token must be live for
/// it and, when `required_scope` is given, carry every token of it.
///
/// # Errors
///
/// The answer to send instead: `401` with the challenge, `403
/// insufficient_scope`, or `503` when Strongroom cannot answer (never let a
/// request through then).
pub async fn protect<T: Transport>(
    client: &ServiceClient<T>,
    resource: &str,
    authorization: &[&str],
    required_scope: Option<&str>,
) -> Result<ActiveToken, HttpAnswer> {
    let token = match bearer_token(authorization) {
        Ok(token) => token,
        Err(BearerError::Missing) => return Err(unauthorized(resource, false)),
        Err(BearerError::Malformed) => return Err(unauthorized(resource, true)),
    };
    match client.introspect(token, resource).await {
        Ok(Introspection::Active(active)) => match required_scope {
            Some(scope) if !active.allows(scope) => Err(insufficient_scope(resource, scope)),
            _ => Ok(active),
        },
        Ok(Introspection::Inactive) => Err(unauthorized(resource, true)),
        Err(_) => Err(unavailable()),
    }
}
