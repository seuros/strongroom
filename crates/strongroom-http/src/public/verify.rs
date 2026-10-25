//! `POST /accounts/{name}/verify`: confirms a verification link.
//!
//! The mail carries a link to the application's own page with the token in
//! its URL fragment, which no request sends anywhere; a person's click there
//! posts it here. A mail scanner that follows the link with `GET` therefore
//! verifies nothing. The route takes the browser mutation policy (exactly one
//! `X-Strongroom-Request: 1`, an allowed `Origin` if any) like every other
//! public mutation.
//!
//! The token is the request's secret: it is never logged, counted or echoed.

use std::borrow::Cow;

use rama::http::{Request, Response, StatusCode};
use serde::{Deserialize, Serialize};
use strongroom_core::auth::verification::{VerificationToken, Verify, consume_verification};

use super::accounts::Account;
use super::client::Client;
use super::response::{ApiError, json};
use super::{PublicState, read_body};
use crate::metrics::{Outcome as _, VerifyOutcome};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyBody<'a> {
    #[serde(borrow)]
    token: Cow<'a, str>,
}

#[derive(Serialize)]
struct Confirmed {
    status: &'static str,
}

/// Admission, the body, then at most one statement that consumes the token.
/// Records its own outcome; browser-policy refusals happen before it runs.
pub(super) async fn confirm(
    state: &PublicState,
    account: &Account,
    client: Client,
    req: Request,
) -> Result<Response, ApiError> {
    let decision = decide(state, account, client, req).await;
    record(state, account, client, outcome(&decision));
    let status = match decision? {
        Verify::Verified => "verified",
        Verify::AlreadyVerified => "already_verified",
        Verify::Expired => return Err(ApiError::InvalidToken("expired")),
        Verify::Invalid => return Err(ApiError::InvalidToken("invalid")),
    };
    Ok(json(StatusCode::OK, Confirmed { status }, None))
}

/// The browser policy refused the request before [`confirm`] ran.
pub(super) fn refused(state: &PublicState, account: &Account, client: Client) {
    record(state, account, client, VerifyOutcome::Forbidden);
}

async fn decide(
    state: &PublicState,
    account: &Account,
    client: Client,
    req: Request,
) -> Result<Verify, ApiError> {
    state.verify.admit(client.key())?;
    let bytes = read_body(req).await?;
    let body: VerifyBody<'_> =
        serde_json::from_slice(&bytes).map_err(|_| ApiError::INVALID_JSON)?;
    // A malformed token is an invalid one: no database work.
    let (Ok(token), Some(scope)) = (body.token.parse::<VerificationToken>(), account.scope) else {
        return Ok(Verify::Invalid);
    };
    Ok(consume_verification(&state.pool, scope, &token).await?)
}

const fn outcome(decision: &Result<Verify, ApiError>) -> VerifyOutcome {
    match decision {
        Ok(Verify::Verified) => VerifyOutcome::Verified,
        Ok(Verify::AlreadyVerified) => VerifyOutcome::AlreadyVerified,
        Ok(Verify::Expired) => VerifyOutcome::Expired,
        Ok(Verify::Invalid) => VerifyOutcome::Invalid,
        Err(ApiError::Throttled(..)) => VerifyOutcome::Throttled,
        Err(ApiError::Rejected(..)) => VerifyOutcome::Malformed,
        Err(ApiError::Overloaded(_)) => VerifyOutcome::Unavailable,
        Err(_) => VerifyOutcome::Error,
    }
}

/// One `info` line per decision (target `strongroom::verify`): never the token.
fn record(state: &PublicState, account: &Account, client: Client, outcome: VerifyOutcome) {
    state.metrics.verify(outcome);
    tracing::info!(
        target: "strongroom::verify",
        outcome = %outcome.label(),
        account = %account.name(),
        client = %client.ip.map_or_else(|| "-".to_owned(), |ip| ip.to_string()),
        "verification link confirmed",
    );
}

#[cfg(test)]
mod tests;
