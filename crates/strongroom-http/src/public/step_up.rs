//! Step-up proofs and the per-user budget shared by guarded account changes.

use serde_json::Value;
use strongroom_core::auth::oidc::{PasskeyProof, StepUp};
use strongroom_core::auth::passkey::RelyingParty;
use strongroom_core::auth::session::{SessionScope, SessionToken, load_session_in_scope};
use tokio::sync::SemaphorePermit;

use super::{ApiError, PublicState};

/// Builds a step-up proof from the optional request fields. A passkey proof
/// needs the relying party, the ceremony and the assertion together.
pub(super) fn proof<'a>(
    state: &'a PublicState,
    rp: Option<&'a RelyingParty>,
    password: Option<&'a str>,
    code: Option<&'a str>,
    ceremony: Option<&'a str>,
    assertion: Option<&'a Value>,
) -> StepUp<'a> {
    let passkey = (|| Some(PasskeyProof { rp: rp?, ceremony: ceremony?, assertion: assertion? }))();
    StepUp { password, code, key: state.mfa_key.as_ref(), passkey }
}

/// Spends the session owner's step-up budget and holds a worker slot.
pub(super) async fn budget<'s>(
    state: &'s PublicState,
    token: &SessionToken,
    scope: SessionScope,
) -> Result<SemaphorePermit<'s>, ApiError> {
    let session = state.db.run(|db| load_session_in_scope(db, token, scope)).await?;
    state.password_change.work(session.user_id)
}
