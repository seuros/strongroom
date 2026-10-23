use super::*;
use rama::http::service::web::response::IntoResponse;
use std::time::Duration;
use strongroom_core::AuthError;

#[test]
fn every_handler_result_maps_to_one_outcome() {
    let wait = Duration::from_secs(1);
    let cases: [(Result<Response, ApiError>, LoginOutcome, Option<&str>); 11] = [
        (Ok(StatusCode::OK.into_response()), LoginOutcome::Success, None),
        (
            Err(ApiError::Auth(AuthError::IdentityNotFound)),
            LoginOutcome::Refused,
            Some("identity not found"),
        ),
        (Err(ApiError::Throttled(Limiter::Client, wait)), LoginOutcome::ThrottledClient, None),
        (Err(ApiError::Throttled(Limiter::Global, wait)), LoginOutcome::ThrottledGlobal, None),
        (Err(ApiError::Throttled(Limiter::Identity, wait)), LoginOutcome::ThrottledIdentity, None),
        (Err(ApiError::Busy), LoginOutcome::Busy, None),
        (
            Err(ApiError::Overloaded(strongroom_core::Error::Db(sqlx::Error::PoolTimedOut))),
            LoginOutcome::Unavailable,
            None,
        ),
        (Err(ApiError::FORBIDDEN), LoginOutcome::Forbidden, None),
        (Err(ApiError::INVALID_JSON), LoginOutcome::Invalid, Some("invalid json")),
        (Err(ApiError::BODY_TOO_LARGE), LoginOutcome::Invalid, Some("request body too large")),
        (Err(ApiError::Core(strongroom_core::Error::PasswordHashing)), LoginOutcome::Error, None),
    ];
    for (result, outcome, reason) in &cases {
        let (found, why) = classify(result);
        assert_eq!((found, why.as_deref()), (*outcome, *reason), "{result:?}");
    }
}

#[test]
fn absent_fields_render_as_a_dash() {
    assert_eq!(shown(None::<u8>).to_string(), "-");
    assert_eq!(shown(Some(7)).to_string(), "7");
}
