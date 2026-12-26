//! OAuth-only login. Never accept an access token or profile from the app.

use std::num::NonZeroU64;

use strongroom_core::auth::oidc::authenticated_profile;

use super::{
    ApiError, AuthError, Body, Deserialize, Endpoints, OAuthProfile, Request, VerifiedIdentity,
    keys,
};

pub(super) fn endpoints(strategy: OAuthProfile) -> Endpoints {
    let (authorize, token) = match strategy {
        OAuthProfile::GitHub => (
            "https://github.com/login/oauth/authorize",
            "https://github.com/login/oauth/access_token",
        ),
        OAuthProfile::Discord => {
            ("https://discord.com/oauth2/authorize", "https://discord.com/api/oauth2/token")
        }
    };
    Endpoints {
        jwks_uri: None,
        issuer: strategy.namespace().into(),
        authorization_endpoint: authorize.into(),
        token_endpoint: token.into(),
        token_endpoint_auth_methods_supported: Some(vec!["client_secret_post".into()]),
        code_challenge_methods_supported: None,
    }
}

#[derive(Deserialize)]
struct Grant {
    access_token: String,
    token_type: String,
    error: Option<String>,
}

#[derive(Deserialize)]
struct User {
    id: serde_json::Value,
}

pub(super) fn user_id(strategy: OAuthProfile, bytes: &[u8]) -> Option<NonZeroU64> {
    let user: User = serde_json::from_slice(bytes).ok()?;
    match strategy {
        OAuthProfile::GitHub => NonZeroU64::new(user.id.as_u64()?),
        OAuthProfile::Discord => {
            let raw = user.id.as_str()?;
            let id = raw.parse::<NonZeroU64>().ok()?;
            (raw == id.to_string()).then_some(id)
        }
    }
}

pub(super) async fn identity(
    strategy: OAuthProfile,
    bytes: &[u8],
    nonce: &str,
) -> Result<VerifiedIdentity, ApiError> {
    let denied = || ApiError::Auth(AuthError::InvalidCredentials);
    let grant: Grant = serde_json::from_slice(bytes).map_err(|_| denied())?;
    if grant.error.is_some()
        || !grant.token_type.eq_ignore_ascii_case("bearer")
        || grant.access_token.is_empty()
        || !grant.access_token.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(denied());
    }
    let url = match strategy {
        OAuthProfile::GitHub => "https://api.github.com/user",
        OAuthProfile::Discord => "https://discord.com/api/v10/users/@me",
    };
    let request = Request::get(url)
        .header("user-agent", "Strongroom (https://github.com/seuros/strongroom, 1)")
        .header("accept", "application/json")
        .header("authorization", format!("Bearer {}", grant.access_token))
        .body(Body::empty())
        .map_err(|_| denied())?;
    let (body, _) = keys::send(request).await?;
    let id = user_id(strategy, &body).ok_or_else(denied)?;
    Ok(authenticated_profile(strategy, id, nonce))
}
