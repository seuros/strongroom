use super::{
    Account, ApiError, Deserialize, IntoResponse, LoginPolicy, PublicState, Request, Response,
    StatusCode, Uuid, client, complete_login, json, mfa::decode,
};
use serde_json::{Value, json as data};
use strongroom_core::auth::{
    login::{begin_passkey_factor, redeem_passkey_factor},
    oidc::StepUp,
    passkey,
    session::load_session_in_scope,
};

#[derive(Clone, Copy, Debug)]
pub(super) enum CeremonyAction {
    LoginBegin,
    LoginFinish,
    FactorBegin,
    FactorFinish,
    RegisterBegin,
    RegisterFinish,
    Remove,
    StepUpBegin,
}

impl CeremonyAction {
    pub(super) const fn path(self) -> &'static str {
        match self {
            Self::LoginBegin => "/auth/passkey/begin",
            Self::LoginFinish => "/auth/passkey/finish",
            Self::FactorBegin => "/auth/mfa/passkey/begin",
            Self::FactorFinish => "/auth/mfa/passkey/finish",
            Self::RegisterBegin => "/auth/passkey/register/begin",
            Self::RegisterFinish => "/auth/passkey/register/finish",
            Self::Remove => "/auth/passkey/remove",
            Self::StepUpBegin => "/auth/passkey/step-up/begin",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Body {
    challenge: Option<String>,
    ceremony: Option<String>,
    assertion: Option<Value>,
    attestation: Option<Value>,
    label: Option<String>,
    credential_id: Option<Uuid>,
    password: Option<String>,
    code: Option<String>,
    display_name: Option<String>,
}

pub(super) fn step_up_proof<'a>(
    rp: Option<&'a passkey::RelyingParty>,
    ceremony: Option<&'a str>,
    assertion: Option<&'a Value>,
) -> Option<strongroom_core::auth::oidc::PasskeyProof<'a>> {
    Some(strongroom_core::auth::oidc::PasskeyProof {
        rp: rp?,
        ceremony: ceremony?,
        assertion: assertion?,
    })
}

#[allow(clippy::too_many_lines)] // Keep admission, dispatch and refusal auditing in one scope.
pub(super) async fn handle(
    state: &PublicState,
    account: &Account,
    client: client::Client,
    action: CeremonyAction,
    req: Request,
) -> Result<Response, ApiError> {
    use CeremonyAction::{
        FactorBegin, FactorFinish, LoginBegin, LoginFinish, RegisterBegin, RegisterFinish, Remove,
        StepUpBegin,
    };
    let _admission = state.mfa_admission.admit(client.key())?;
    let scope = account.scope.ok_or(ApiError::NOT_FOUND)?;
    let config = account.webauthn.as_ref().ok_or(ApiError::NOT_FOUND)?;
    let rp = config.build().map_err(|_| ApiError::NOT_FOUND)?;
    let member = account.cookie.token(req.headers());
    let replaced = account.cookie.presented_cookie(req.headers());
    let body: Body = decode(req).await?;
    let policy = LoginPolicy { ttl: state.sessions.ttl, unverified_grace: account.grace() };
    let _worker = if matches!(action, RegisterBegin | Remove) {
        state.password_change.admit()?;
        let token = member.as_ref().ok_or(ApiError::INVALID_SESSION)?;
        let session = state.db.run(|db| load_session_in_scope(db, token, scope)).await?;
        Some(state.password_change.work(session.user_id)?)
    } else {
        None
    };
    let proof = StepUp {
        password: body.password.as_deref(),
        code: body.code.as_deref(),
        key: state.mfa_key.as_ref(),
        passkey: step_up_proof(Some(&rp), body.ceremony.as_deref(), body.assertion.as_ref()),
    };
    let challenge = || body.challenge.as_deref().ok_or(ApiError::INVALID_JSON);
    let ceremony = || body.ceremony.as_deref().ok_or(ApiError::INVALID_JSON);
    let token = || member.as_ref().ok_or(ApiError::INVALID_SESSION);
    let result = match action {
        StepUpBegin => {
            let token = token()?;
            state.db.run(|db| passkey::begin_step_up(db, scope, &rp, token)).await.map(options)
        }
        LoginBegin => state.db.run(|db| passkey::begin_login(db, scope, &rp)).await.map(options),
        FactorBegin => {
            let challenge = challenge()?;
            state
                .db
                .run(|db| begin_passkey_factor(db, scope, policy, challenge, &rp))
                .await
                .map(options)
        }
        RegisterBegin => {
            if !body.display_name.as_deref().is_none_or(passkey::display_name_valid) {
                return Err(ApiError::Rejected(StatusCode::BAD_REQUEST, "invalid display name"));
            }
            let token = token()?;
            state
                .db
                .run(|db| {
                    passkey::begin_registration_named(
                        db,
                        scope,
                        &rp,
                        token,
                        proof,
                        body.display_name.as_deref(),
                    )
                })
                .await
                .map(options)
        }
        LoginFinish | FactorFinish => {
            let ceremony = ceremony()?;
            let assertion = body.assertion.ok_or(ApiError::INVALID_JSON)?;
            let login = if matches!(action, LoginFinish) {
                state
                    .db
                    .run(|db| {
                        passkey::finish_login(db, scope, &rp, policy.ttl, ceremony, assertion)
                    })
                    .await
            } else {
                let challenge = challenge()?;
                state
                    .db
                    .run(|db| {
                        redeem_passkey_factor(
                            db, scope, policy, challenge, &rp, ceremony, &assertion,
                        )
                    })
                    .await
            };
            match login {
                Ok(login) => complete_login(state, account, login, replaced).await,
                Err(error) => Err(error),
            }
        }
        RegisterFinish => {
            let (token, ceremony) = (token()?, ceremony()?);
            let attestation = body.attestation.as_ref().ok_or(ApiError::INVALID_JSON)?;
            let label = body.label.as_deref().ok_or(ApiError::INVALID_JSON)?;
            state
                .db
                .run(|db| {
                    passkey::finish_registration(
                        db,
                        scope,
                        &rp,
                        token,
                        ceremony,
                        attestation,
                        label,
                    )
                })
                .await
                .map(|(id, codes)| {
                    let codes: Vec<_> = codes.0.iter().map(|code| code.as_str()).collect();
                    json(
                        StatusCode::CREATED,
                        data!({"credential_id": id, "recovery_codes": codes}),
                        None,
                    )
                })
        }
        Remove => {
            let token = token()?;
            let id = body.credential_id.ok_or(ApiError::INVALID_JSON)?;
            state
                .db
                .run(|db| passkey::remove(db, scope, token, id, proof))
                .await
                .map(|()| (StatusCode::NO_CONTENT, [("cache-control", "no-store")]).into_response())
        }
    };
    if matches!(result, Err(ApiError::Auth(_))) {
        state.db.run(|db| passkey::record_rejection(db, scope, action.path())).await?;
    }
    result
}

fn options(ceremony: passkey::Ceremony) -> Response {
    let passkey::Ceremony { ceremony, options } = ceremony;
    let mut body = data!({"ceremony": &*ceremony});
    body["options"] = options;
    json(StatusCode::OK, body, None)
}
