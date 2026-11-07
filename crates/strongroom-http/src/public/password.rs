//! `POST /accounts/{name}/auth/password`: self-service password change.
//!
//! The caller authenticates with its session token (an `Authorization` bearer
//! or the session cookie, selected as `/me` selects it) and proves the current
//! password. The answer is the caller's session rotated onto the new password,
//! delivered as rotation delivers it: `Set-Cookie` plus the session metadata.
//! Every other session family of the user in the org ends. An unverified
//! identity cannot change its password here: nobody has proven they own it.
//!
//! Passwords are never logged, counted or echoed.

use std::borrow::Cow;

use rama::http::{Request, Response, StatusCode};
use serde::Deserialize;
use strongroom_core::auth::password_change::{PasswordChange, change_password};
use strongroom_core::auth::session::load_session_in_scope;

use super::accounts::Account;
use super::audit::shown;
use super::client::Client;
use super::decode;
use super::response::{ApiError, json};
use super::{MeResponse, PublicState, read_body};
use crate::metrics::{Outcome as _, PasswordChangeOutcome};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChangeBody<'a> {
    #[serde(borrow)]
    current_password: Cow<'a, str>,
    #[serde(borrow)]
    new_password: Cow<'a, str>,
}

/// A credential, the global budget, the body, the session and its identity,
/// the policy, then the user's budget and a work slot before any password is
/// verified. Records its own outcome; browser-policy refusals happen before it
/// runs.
pub(super) async fn change(
    state: &PublicState,
    account: &Account,
    client: Client,
    req: Request,
) -> Result<Response, ApiError> {
    let result = decide(state, account, req).await;
    record(state, account, client, outcome(&result));
    result
}

/// The browser policy refused the request before [`change`] ran.
pub(super) fn refused(state: &PublicState, account: &Account, client: Client) {
    record(state, account, client, PasswordChangeOutcome::Forbidden);
}

async fn decide(
    state: &PublicState,
    account: &Account,
    req: Request,
) -> Result<Response, ApiError> {
    let token = account.cookie.token(req.headers()).ok_or(ApiError::INVALID_SESSION)?;
    // Only named namespaces route here; the unscoped set has no such path.
    let scope = account.scope.ok_or(ApiError::INVALID_SESSION)?;
    state.password_change.admit()?;
    let bytes = read_body(req).await?;
    let body: ChangeBody<'_> = decode(&bytes)?;
    let session = state.db.run(|db| load_session_in_scope(db, &token, scope)).await?;
    session.identity_verified.ok_or(ApiError::IDENTITY_UNVERIFIED)?;
    // A refused new password spends no budget and verifies nothing: it can
    // never confirm a guess of the current one.
    state.passwords.check(&body.new_password).map_err(ApiError::InvalidPassword)?;
    let _worker = state.password_change.work(session.user_id)?;
    let change = PasswordChange {
        current_password: &body.current_password,
        new_password: &body.new_password,
    };
    let issued = state
        .db
        .run(|db| change_password(db, scope, &token, change, state.sessions, &state.passwords))
        .await?;
    let cookie = account.cookie.issue(&issued.token, issued.session.expires_at)?;
    Ok(json(StatusCode::OK, MeResponse::from(&issued.session), Some(cookie)))
}

const fn outcome(result: &Result<Response, ApiError>) -> PasswordChangeOutcome {
    match result {
        Ok(_) => PasswordChangeOutcome::Changed,
        Err(ApiError::Auth(_)) => PasswordChangeOutcome::Refused,
        Err(ApiError::Rejected(StatusCode::UNAUTHORIZED, _)) => {
            PasswordChangeOutcome::InvalidSession
        }
        Err(ApiError::InvalidPassword(_)) => PasswordChangeOutcome::InvalidPassword,
        Err(ApiError::Conflict(_)) => PasswordChangeOutcome::Conflict,
        Err(ApiError::Rejected(..)) => PasswordChangeOutcome::Malformed,
        Err(ApiError::Throttled(..)) => PasswordChangeOutcome::Throttled,
        Err(ApiError::Saturated | ApiError::Busy) => PasswordChangeOutcome::Busy,
        Err(ApiError::Overloaded(_) | ApiError::DbDown(_)) => PasswordChangeOutcome::Unavailable,
        Err(_) => PasswordChangeOutcome::Error,
    }
}

/// One `info` line per decision (target `strongroom::password`): never a
/// password, token or cookie.
fn record(state: &PublicState, account: &Account, client: Client, outcome: PasswordChangeOutcome) {
    state.metrics.password_change(outcome);
    tracing::info!(
        target: "strongroom::password",
        outcome = %outcome.label(),
        account = %account.name(),
        client = %shown(client.ip),
        "password change decision",
    );
}
