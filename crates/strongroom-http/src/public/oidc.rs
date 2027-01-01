//! Public OIDC redemption endpoints.

use super::{
    Account, Action, ApiError, Deserialize, IntoResponse, PublicState, Request, Response,
    StatusCode, Uuid, client, complete_login, device, json, read_body, step_up,
};
use strongroom_core::AuthError;
use strongroom_core::auth::{login::PasswordLogin, oidc};

mod keys;
mod managed;
pub(super) use keys::Provider;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Redemption {
    provider: String,
    id_token: String,
    nonce: String,
    password: Option<String>,
    code: Option<String>,
    ceremony: Option<String>,
    assertion: Option<serde_json::Value>,
    /// Read by [`device::DeviceBody::peek`].
    #[serde(default)]
    #[allow(dead_code)]
    device: Option<serde::de::IgnoredAny>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Unlink {
    identity_id: Uuid,
    password: Option<String>,
    code: Option<String>,
    ceremony: Option<String>,
    assertion: Option<serde_json::Value>,
}

#[allow(clippy::too_many_lines)]
pub(super) async fn handle(
    state: &PublicState,
    account: &Account,
    client: client::Client,
    action: Action,
    req: Request,
) -> Result<Response, ApiError> {
    let _admission = state.oidc_admission.admit(client.key())?;
    let scope = account.scope.ok_or(ApiError::NOT_FOUND)?;
    let rp = account.webauthn.as_ref().and_then(|config| config.build().ok());
    let member = account.cookie.token(req.headers());
    let replaced = account.cookie.presented_cookie(req.headers());
    let management = matches!(action, Action::OidcLink | Action::OidcUnlink);
    if management {
        state.password_change.admit()?;
    }
    let bytes = read_body(req).await?;
    let _worker = if management {
        let token = member.as_ref().ok_or(ApiError::INVALID_SESSION)?;
        Some(step_up::budget(state, token, scope).await?)
    } else {
        None
    };
    if matches!(action, Action::OidcUnlink) {
        let member = member.ok_or(ApiError::INVALID_SESSION)?;
        let body: Unlink = serde_json::from_slice(&bytes).map_err(|_| ApiError::INVALID_JSON)?;
        let result = state
            .db
            .run(|db| {
                oidc::unlink(
                    db,
                    scope,
                    &member,
                    body.identity_id,
                    step_up::proof(
                        state,
                        rp.as_ref(),
                        body.password.as_deref(),
                        body.code.as_deref(),
                        body.ceremony.as_deref(),
                        body.assertion.as_ref(),
                    ),
                )
            })
            .await;
        audit_refusal(state, scope, result).await?;
        return Ok((StatusCode::NO_CONTENT, [("cache-control", "no-store")]).into_response());
    }
    let denied = || ApiError::Auth(AuthError::InvalidCredentials);
    let declared = if matches!(action, Action::OidcBegin(_) | Action::OidcLink) {
        None
    } else {
        device::DeviceBody::peek(&bytes)?
    };
    let device = device::declared(declared.as_ref())?;
    let (provider, result, link) = match action {
        Action::OidcBegin(i) => return managed::begin(state, account, i, &bytes).await,
        Action::OidcComplete(i) => {
            (&state.oidc_providers[i], managed::complete(state, account, i, &bytes).await, None)
        }
        _ => {
            let body: Redemption =
                serde_json::from_slice(&bytes).map_err(|_| ApiError::INVALID_JSON)?;
            let provider = state
                .oidc_providers
                .iter()
                .find(|p| {
                    p.policy.oauth_profile.is_none()
                        && p.policy.name == body.provider
                        && account.oidc_providers.contains(&p.policy.name)
                })
                .ok_or_else(denied)?;
            (
                provider,
                provider.verify(&body.id_token, &body.nonce).await,
                matches!(action, Action::OidcLink).then_some(body),
            )
        }
    };
    let assertion = match result {
        Ok(assertion) => assertion,
        Err(error) => {
            if matches!(error, ApiError::Auth(_)) {
                state.db.run(|db| oidc::record_rejection(db, scope, "invalid_assertion")).await?;
            }
            return Err(error);
        }
    };
    if let Some(body) = link {
        let member = member.ok_or(ApiError::INVALID_SESSION)?;
        let result = state
            .db
            .run(|db| {
                oidc::link(
                    db,
                    scope,
                    &member,
                    &assertion,
                    step_up::proof(
                        state,
                        rp.as_ref(),
                        body.password.as_deref(),
                        body.code.as_deref(),
                        body.ceremony.as_deref(),
                        body.assertion.as_ref(),
                    ),
                )
            })
            .await;
        let id = audit_refusal(state, scope, result).await?;
        return Ok(json(StatusCode::CREATED, serde_json::json!({"identity_id": id}), None));
    }
    let result = state
        .db
        .run(|db| {
            oidc::federated_login(db, scope, state.sessions.ttl, &assertion, &provider.policy)
        })
        .await;
    match audit_refusal(state, scope, result).await? {
        PasswordLogin::Session(login) => {
            complete_login(state, account, login, replaced, device).await
        }
        PasswordLogin::MfaRequired(challenge) => {
            if state.mfa_key.is_none() && account.webauthn.is_none() {
                return Err(denied());
            }
            Ok(json(
                StatusCode::ACCEPTED,
                serde_json::json!({"mfa_required": true, "challenge": challenge.expose()}),
                None,
            ))
        }
    }
}

async fn audit_refusal<T>(
    state: &PublicState,
    scope: strongroom_core::auth::session::SessionScope,
    result: Result<T, ApiError>,
) -> Result<T, ApiError> {
    if matches!(result, Err(ApiError::Auth(_))) {
        state.db.run(|db| oidc::record_rejection(db, scope, "binding_or_replay")).await?;
    }
    result
}
