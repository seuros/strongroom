use super::{
    Account, Action, ApiError, Deserialize, HeaderValue, IntoResponse, LoginPolicy, PublicState,
    Request, Response, StatusCode, client, complete_login, header, json, read_body,
};
use strongroom_core::auth::{
    login::redeem_mfa,
    mfa::{self, EnrollmentError},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Proof {
    challenge: String,
    code: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Code {
    code: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Password {
    password: String,
}

pub(super) async fn handle(
    state: &PublicState,
    account: &Account,
    client: client::Client,
    action: Action,
    req: Request,
) -> Result<Response, ApiError> {
    let key = state.mfa_key.as_ref().ok_or(ApiError::NOT_FOUND)?;
    let _admission = state.mfa_admission.admit(client.key())?;
    if matches!(action, Action::Mfa) {
        let replaced = account.cookie.presented_cookie(req.headers());
        let body: Proof = decode(req).await?;
        let policy = LoginPolicy { ttl: state.sessions.ttl, unverified_grace: account.grace() };
        let result = state
            .db
            .run(|db| redeem_mfa(db, account.scope, policy, key, &body.challenge, &body.code))
            .await?;
        return complete_login(state, account, result, replaced).await;
    }
    let scope = account.scope.ok_or(ApiError::NOT_FOUND)?;
    let token = account.cookie.token(req.headers()).ok_or(ApiError::INVALID_SESSION)?;
    match action {
        Action::MfaBegin => {
            let result = state.db.run(|db| mfa::begin(db, &token, scope, key)).await?;
            Ok(json(
                StatusCode::OK,
                serde_json::json!({
                    "secret": &*result.secret, "otpauth_uri": &*result.otpauth_uri
                }),
                None,
            ))
        }
        Action::MfaConfirm => {
            let body: Code = decode(req).await?;
            let codes = state.db.run(|db| mfa::confirm(db, &token, scope, key, &body.code)).await?;
            let codes: Vec<&str> = codes.0.iter().map(|code| code.as_str()).collect();
            Ok(json(StatusCode::OK, serde_json::json!({"recovery_codes": codes}), None))
        }
        Action::MfaRemove => {
            state.password_change.admit()?;
            let body: Password = decode(req).await?;
            let session = state
                .db
                .run(|db| strongroom_core::auth::session::load_session_in_scope(db, &token, scope))
                .await?;
            let _worker = state.password_change.work(session.user_id)?;
            state.db.run(|db| mfa::remove(db, &token, scope, &body.password)).await?;
            Ok((
                StatusCode::NO_CONTENT,
                [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
            )
                .into_response())
        }
        _ => Err(ApiError::NOT_FOUND),
    }
}

async fn decode<T: serde::de::DeserializeOwned>(req: Request) -> Result<T, ApiError> {
    serde_json::from_slice(&read_body(req).await?).map_err(|_| ApiError::INVALID_JSON)
}

impl From<EnrollmentError> for ApiError {
    fn from(error: EnrollmentError) -> Self {
        match error {
            EnrollmentError::Session => Self::INVALID_SESSION,
            EnrollmentError::Enrolled => Self::Conflict("mfa_enrolled"),
            EnrollmentError::Code => Self::Rejected(StatusCode::BAD_REQUEST, "invalid MFA code"),
            EnrollmentError::Password(error) => error.into(),
            EnrollmentError::Db(error) => strongroom_core::Error::from(error).into(),
            EnrollmentError::Crypto(_) => {
                Self::Rejected(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
            }
        }
    }
}
