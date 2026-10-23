use super::*;
use crate::test_support::reply;

#[tokio::test]
async fn api_errors_render_status_and_safe_message() {
    let cases = [
        (ApiError::INVALID_SESSION, StatusCode::UNAUTHORIZED, "invalid session"),
        (ApiError::BODY_TOO_LARGE, StatusCode::PAYLOAD_TOO_LARGE, "request body too large"),
        (
            ApiError::from(Error::Auth(AuthError::InvalidCredentials)),
            StatusCode::UNAUTHORIZED,
            "invalid credentials",
        ),
        (
            ApiError::from(Error::Auth(AuthError::SessionNotFound)),
            StatusCode::UNAUTHORIZED,
            "invalid session",
        ),
        // Database details stay in the log, never in the response.
        (
            ApiError::from(Error::Db(sqlx::Error::Protocol("detail".into()))),
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal error",
        ),
        (
            ApiError::from(Error::PasswordHashing),
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal error",
        ),
    ];
    for (err, status, message) in cases {
        let label = format!("{err:?}");
        let reply = reply(err.into_response()).await;
        assert_eq!(reply.status, status, "{label}");
        assert_eq!(reply.headers[header::CONTENT_TYPE], "application/json", "{label}");
        assert_eq!(reply.headers[header::CACHE_CONTROL], "no-store", "{label}");
        assert_eq!(reply.headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff", "{label}");
        assert_eq!(reply.text(), format!(r#"{{"error":"{message}"}}"#), "{label}");
    }
}

#[tokio::test]
async fn every_password_refusal_has_the_same_public_response() {
    for reason in [
        AuthError::IdentityNotFound,
        AuthError::InvalidCredentials,
        AuthError::InvalidCredentialHash,
        AuthError::AppInactive,
        AuthError::AccountInactive,
        AuthError::GrantInactive,
        AuthError::IdentityDisabled,
        AuthError::CredentialInactive,
    ] {
        let response = reply(ApiError::from(Error::Auth(reason)).into_response()).await;
        assert_eq!(response.status, StatusCode::UNAUTHORIZED);
        assert_eq!(response.text(), r#"{"error":"invalid credentials"}"#);
        assert_eq!(response.headers[header::CACHE_CONTROL], "no-store");
        assert!(!response.headers.contains_key(header::SET_COOKIE));
    }
}

#[tokio::test]
async fn json_sets_the_cookie_and_escapes_messages() {
    let cookie = HeaderValue::from_static("strongroom_session=abc");
    let reply = reply(json(StatusCode::OK, ErrorBody("say \"hi\""), Some(cookie))).await;
    assert_eq!(reply.headers[header::SET_COOKIE], "strongroom_session=abc");
    assert_eq!(reply.text(), r#"{"error":"say \"hi\""}"#);
}

#[test]
fn rfc3339_writes_utc_timestamps() {
    #[derive(serde::Serialize)]
    struct At(jiff::Timestamp);

    let cases = [
        (0, "1970-01-01T00:00:00Z"),
        (1_500_000_000, "1970-01-01T00:00:01.5Z"),
        (-1, "1969-12-31T23:59:59.999999999Z"),
        (1_123_456_789, "1970-01-01T00:00:01.123456789Z"),
        (784_111_777_000_000_000, "1994-11-06T08:49:37Z"),
    ];
    for (nanos, expected) in cases {
        let at = jiff::Timestamp::from_nanosecond(nanos).expect("timestamp");
        assert_eq!(serde_json::to_string(&At(at)).expect("serialize"), format!("\"{expected}\""));
    }
}

#[tokio::test]
async fn admission_errors_have_safe_retry_headers() {
    for (error, status, message, delay) in [
        (
            ApiError::Throttled(Limiter::Client, Duration::ZERO),
            StatusCode::TOO_MANY_REQUESTS,
            "login rate limited",
            "1",
        ),
        (
            ApiError::Throttled(Limiter::Identity, Duration::from_millis(1001)),
            StatusCode::TOO_MANY_REQUESTS,
            "login rate limited",
            "2",
        ),
        (ApiError::Busy, StatusCode::SERVICE_UNAVAILABLE, "login busy", "1"),
        (
            ApiError::from(Error::Db(sqlx::Error::PoolTimedOut)),
            StatusCode::SERVICE_UNAVAILABLE,
            "server busy",
            "1",
        ),
    ] {
        let response = reply(error.into_response()).await;
        assert_eq!(response.status, status);
        assert_eq!(response.text(), format!(r#"{{"error":"{message}"}}"#));
        assert_eq!(response.headers[header::RETRY_AFTER], delay);
        assert_eq!(response.headers[header::CACHE_CONTROL], "no-store");
        assert!(!response.headers.contains_key(header::SET_COOKIE));
    }
}
