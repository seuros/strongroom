//! The revocation endpoint (RFC 7009).
//!
//! A client that is done with a connection presents one of its tokens, access
//! or refresh, and the grant behind it ends: both tokens stop working. The
//! answer is `200` whether or not anything ended. An unknown token, another
//! client's, a grant already over: a client asking to forget a token has what
//! it wanted in every case, and the endpoint tells nobody whether a token
//! exists.

use std::time::Duration;

use super::{HttpAnswer, OAuthError, pairs, single, unavailable};
use crate::client::{ServiceClient, ServiceError, Transport};

/// A parsed revocation request. `Debug` never shows the token.
#[derive(Clone, PartialEq, Eq)]
pub struct RevocationRequest {
    pub client_id: String,
    pub token: String,
}

impl std::fmt::Debug for RevocationRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RevocationRequest")
            .field("client_id", &self.client_id)
            .finish_non_exhaustive()
    }
}

/// Reads an `application/x-www-form-urlencoded` revocation request body.
/// `token_type_hint` is read and ignored: the token says what it is.
///
/// # Errors
///
/// `invalid_request` (a missing, empty or repeated parameter),
/// `invalid_client` (a client secret: only public clients exist).
pub fn parse(body: &[u8]) -> Result<RevocationRequest, OAuthError> {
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
    one("token_type_hint")?;
    Ok(RevocationRequest {
        client_id: required("client_id")?.to_owned(),
        token: required("token")?.to_owned(),
    })
}

/// The whole revocation endpoint: parse, ask Strongroom, answer.
///
/// `200` with an empty body whatever ended. Only a request Strongroom could
/// not decide is an error: `503` with `Retry-After`, so the client tries
/// again instead of believing a token is gone.
pub async fn revoke<T: Transport>(client: &ServiceClient<T>, body: &[u8]) -> HttpAnswer {
    let request = match parse(body) {
        Ok(request) => request,
        Err(refused) => return refused.answer(),
    };
    match client.revoke_token(&request.client_id, &request.token).await {
        // A malformed client_id or token is a token that does not exist.
        Ok(_) | Err(ServiceError::InvalidRequest { .. } | ServiceError::InvalidClient) => {
            let mut answer = HttpAnswer::json(200, &serde_json::Value::Null);
            answer.body.clear();
            answer.headers.retain(|(name, _)| *name != "content-type");
            answer
        }
        Err(ServiceError::RetryLater { retry_after, .. } | ServiceError::Busy { retry_after }) => {
            unavailable(retry_after).answer()
        }
        Err(ServiceError::Transport(_)) => unavailable(Duration::from_secs(1)).answer(),
        Err(_) => OAuthError::new(500, "server_error").answer(),
    }
}
