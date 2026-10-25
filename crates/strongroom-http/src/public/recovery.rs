//! `POST /accounts/{name}/recovery`: completes a password recovery.
//!
//! The application mails a link to its own page with the token in its URL
//! fragment; the page asks for a new password and posts both here. The route
//! takes the browser mutation policy (exactly one `X-Strongroom-Request: 1`,
//! an allowed `Origin` if any) like every other public mutation.
//!
//! The token and the password are the request's secrets: neither is ever
//! logged, counted or echoed.

use std::borrow::Cow;

use rama::http::{Request, Response, StatusCode};
use serde::{Deserialize, Serialize};
use strongroom_core::auth::recovery::{Recover, RecoveryToken, complete_recovery};

use super::accounts::Account;
use super::audit::shown;
use super::client::Client;
use super::response::{ApiError, json};
use super::{PublicState, read_body};
use crate::metrics::{Outcome as _, RecoveryOutcome};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoveryBody<'a> {
    #[serde(borrow)]
    token: Cow<'a, str>,
    #[serde(borrow)]
    password: Cow<'a, str>,
}

#[derive(Serialize)]
struct Recovered {
    status: &'static str,
}

/// Admission, the body, then the kernel's one transaction. Records its own
/// outcome; browser-policy refusals happen before it runs.
pub(super) async fn complete(
    state: &PublicState,
    account: &Account,
    client: Client,
    req: Request,
) -> Result<Response, ApiError> {
    let decision = decide(state, account, client, req).await;
    record(state, account, client, outcome(&decision));
    match decision? {
        Recover::Recovered => Ok(json(StatusCode::OK, Recovered { status: "recovered" }, None)),
        Recover::Expired => Err(ApiError::InvalidToken("expired")),
        Recover::Invalid => Err(ApiError::InvalidToken("invalid")),
    }
}

/// The browser policy refused the request before [`complete`] ran.
pub(super) fn refused(state: &PublicState, account: &Account, client: Client) {
    record(state, account, client, RecoveryOutcome::Forbidden);
}

async fn decide(
    state: &PublicState,
    account: &Account,
    client: Client,
    req: Request,
) -> Result<Recover, ApiError> {
    state.recovery.admit(client.key())?;
    let bytes = read_body(req).await?;
    let body: RecoveryBody<'_> =
        serde_json::from_slice(&bytes).map_err(|_| ApiError::INVALID_JSON)?;
    // A malformed token is an invalid one: no database or hash work.
    let (Ok(token), Some(scope)) = (body.token.parse::<RecoveryToken>(), account.scope) else {
        return Ok(Recover::Invalid);
    };
    let _worker = state.recovery.work()?;
    Ok(complete_recovery(&state.pool, scope, &token, &body.password, &state.passwords).await?)
}

const fn outcome(decision: &Result<Recover, ApiError>) -> RecoveryOutcome {
    match decision {
        Ok(Recover::Recovered) => RecoveryOutcome::Recovered,
        Ok(Recover::Expired) => RecoveryOutcome::Expired,
        Ok(Recover::Invalid) => RecoveryOutcome::Invalid,
        Err(ApiError::InvalidPassword(_)) => RecoveryOutcome::InvalidPassword,
        Err(ApiError::Throttled(..)) => RecoveryOutcome::Throttled,
        Err(ApiError::Rejected(..)) => RecoveryOutcome::Malformed,
        Err(ApiError::Saturated | ApiError::Busy) => RecoveryOutcome::Busy,
        Err(ApiError::Overloaded(_)) => RecoveryOutcome::Unavailable,
        Err(_) => RecoveryOutcome::Error,
    }
}

/// One `info` line per decision (target `strongroom::recovery`): never the
/// token or the password.
fn record(state: &PublicState, account: &Account, client: Client, outcome: RecoveryOutcome) {
    state.metrics.recovery(outcome);
    tracing::info!(
        target: "strongroom::recovery",
        outcome = %outcome.label(),
        account = %account.name(),
        client = %shown(client.ip),
        "recovery decision",
    );
}
