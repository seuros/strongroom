use super::fake::{KEY, Scripted, client};
use super::*;
use serde_json::json;

const USER: &str = "00000000-0000-7000-8000-000000000003";
const CLIENT: &str = "0193a0b0-0000-7000-8000-000000000001";

fn user() -> Uuid {
    Uuid::try_parse(USER).expect("uuid")
}

#[test]
fn secrets_and_keys_never_show_in_debug() {
    let secret = Secret("srd1_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8".into());
    assert_eq!(format!("{secret:?}"), "Secret(srd1_<redacted>)");
    assert_eq!(secret.prefix(), "srd1");
    let key = ServiceKey::new(KEY).expect("key");
    assert_eq!(format!("{key:?}"), "ServiceKey(<redacted>)");
    for bad in [
        "",
        "srk1_short",
        &KEY.replace("srk1_", "srk2_"),
        &format!("{KEY}A"),
        &KEY.replace('A', "+"),
    ] {
        assert_eq!(ServiceKey::new(bad).err(), Some(InvalidServiceKey), "{bad}");
    }
    let exchange = ExchangeRequest {
        client_id: CLIENT,
        code: "sra1_SECRETCODE",
        code_verifier: "VERIFIER-SECRET",
        redirect_uri: None,
        resource: Resources(&[]),
    };
    let shown = format!("{exchange:?}");
    assert!(!shown.contains("SECRET") && shown.contains("<redacted>"), "{shown}");
    let refresh = RefreshRequest {
        client_id: CLIENT,
        refresh_token: "srf1_SECRET",
        scope: None,
        resource: Resources(&[]),
    };
    assert!(!format!("{refresh:?}").contains("SECRET"));
    let code = CodeRequest {
        session_token: "sr1_SECRET",
        client_id: CLIENT,
        redirect_uri: "https://a.test/cb",
        resource: Resources(&["https://a.test/mcp"]),
        code_challenge: "c",
        approved_scope: "read",
        client_device_id: None,
    };
    assert!(!format!("{code:?}").contains("SECRET"));
    let registration = Registration {
        external_id: "e",
        identity_kind: "email",
        identity: "who@SECRET.test",
        password: Some("SECRET"),
    };
    assert!(!format!("{registration:?}").contains("SECRET"));
    let request = WireRequest {
        method: Method::Post,
        path: "/x?cursor=SECRET".into(),
        body: Some(b"SECRET".to_vec()),
    };
    assert!(!format!("{request:?}").contains("SECRET"));
    let answer = WireResponse { status: 200, retry_after: None, body: b"SECRET".to_vec() };
    assert!(!format!("{answer:?}").contains("SECRET"));
}

#[test]
fn every_documented_code_maps_to_its_variant() {
    let wait = Some(Duration::from_secs(7));
    for (status, body, expected) in [
        (400, json!({"error": "invalid_grant"}), ServiceError::InvalidGrant),
        (
            400,
            json!({"error": "invalid_target", "reason": "several_resources"}),
            ServiceError::InvalidTarget { reason: Some("several_resources".into()) },
        ),
        (400, json!({"error": "invalid_scope"}), ServiceError::InvalidScope),
        (
            400,
            json!({"error": "invalid_request", "reason": "unknown_client"}),
            ServiceError::InvalidRequest { reason: Some("unknown_client".into()) },
        ),
        (
            400,
            json!({"error": "invalid query"}),
            ServiceError::InvalidRequest { reason: Some("invalid query".into()) },
        ),
        (401, json!({"error": "invalid_client"}), ServiceError::InvalidClient),
        (401, json!({"error": "invalid_session"}), ServiceError::InvalidSession),
        (401, json!({"error": "invalid service key"}), ServiceError::Unauthorized),
        (403, json!({"error": "request not allowed"}), ServiceError::Unauthorized),
        (403, json!({"error": "registration_closed"}), ServiceError::RegistrationClosed),
        (404, json!({"error": "not_found"}), ServiceError::NotFound),
        (409, json!({"error": "operation_conflict"}), ServiceError::OperationConflict),
        (409, json!({"error": "personal_token_limit"}), ServiceError::PersonalTokenLimit),
        (409, json!({"error": "identity_taken"}), ServiceError::Conflict("identity_taken".into())),
        (
            422,
            json!({"error": "invalid_password", "reason": "too_short"}),
            ServiceError::InvalidPassword { reason: "too_short".into() },
        ),
        (
            429,
            json!({"error": "refresh_too_soon"}),
            ServiceError::RetryLater {
                code: "refresh_too_soon".into(),
                retry_after: Duration::from_secs(7),
            },
        ),
        (
            503,
            json!({"error": "server busy"}),
            ServiceError::Busy { retry_after: Duration::from_secs(7) },
        ),
        (
            500,
            json!({"error": "internal error"}),
            ServiceError::Unexpected { status: 500, code: Some("internal error".into()) },
        ),
    ] {
        let mapped = ServiceError::from_answer(status, body.to_string().as_bytes(), wait);
        assert_eq!(mapped, expected, "{status} {body}");
    }
    assert_eq!(
        ServiceError::from_answer(502, b"<html>", None),
        ServiceError::Unexpected { status: 502, code: None }
    );
    assert!(ServiceError::Busy { retry_after: Duration::ZERO }.is_retryable());
    assert!(!ServiceError::InvalidGrant.is_retryable());
}

#[test]
fn resources_serialize_as_a_string_for_one_and_an_array_for_several() {
    let one = serde_json::to_value(Resources(&["https://a.test/mcp"])).expect("one");
    assert_eq!(one, json!("https://a.test/mcp"));
    let two =
        serde_json::to_value(Resources(&["https://a.test/mcp", "https://a.test/b"])).expect("two");
    assert_eq!(two, json!(["https://a.test/mcp", "https://a.test/b"]));
    let check = AuthorizationCheck {
        client_id: CLIENT,
        response_type: "code",
        redirect_uri: "https://a.test/cb",
        resource: Resources(&[]),
        code_challenge: "c",
        code_challenge_method: "S256",
        scope: "",
    };
    assert!(
        serde_json::to_value(check).expect("check").get("resource").is_none(),
        "none is omitted"
    );
}

#[test]
fn operation_ids_are_fresh_uuid_v7() {
    let one = operation_id().expect("id");
    let two = operation_id().expect("id");
    assert_eq!((one.get_version_num(), two.get_version_num()), (7, 7));
    assert_ne!(one, two);
    let (seconds, _) = one.get_timestamp().expect("timestamp").to_unix();
    let now =
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("now").as_secs();
    assert!(now.abs_diff(seconds) < 5);
}

#[test]
fn introspection_reads_each_kind_and_inactive() {
    let grant: Introspection = serde_json::from_value(json!({
        "active": true, "kind": "grant", "grant_id": CLIENT, "client_id": CLIENT, "user_id": USER,
        "scope": "read write", "expires_at": "2026-12-04T15:00:00Z", "identity_verified": true,
    }))
    .expect("grant");
    let Introspection::Active(active) = grant else { panic!("active") };
    assert_eq!(active.user_id(), user());
    assert!(active.allows("read") && active.allows("write read") && !active.allows("admin"));
    let personal: Introspection = serde_json::from_value(json!({
        "active": true, "kind": "personal", "token_id": CLIENT, "user_id": USER, "scope": "",
        "expires_at": "2026-12-04T15:00:00Z", "identity_verified": false,
    }))
    .expect("personal");
    assert!(matches!(personal, Introspection::Active(ActiveToken::Personal { .. })));
    let inactive: Introspection =
        serde_json::from_value(json!({"active": false})).expect("inactive");
    assert_eq!(inactive, Introspection::Inactive);
    assert!(serde_json::from_value::<Introspection>(json!({"kind": "grant"})).is_err());
}

#[tokio::test]
async fn calls_reach_their_paths_with_the_key_and_mirror_the_wire() {
    let fake = Scripted::default();
    fake.answer(
        201,
        &json!({"user_id": USER, "identity_id": USER, "identity_state": "Unverified"}),
    )
    .answer(200, &json!({"user_id": USER, "identity_id": USER, "identity_state": "Unverified"}))
    .answer(200, &json!({"grants": [], "next_cursor": "AQ"}))
    .answer(204, &serde_json::Value::Null)
    .answer(404, &json!({"error": "not_found"}))
    .answer(200, &json!({"revoked_grants": 2}))
    .answer(200, &json!({"events": [], "next": null, "oldest_at": null}));
    let client = client(fake);
    let registration = Registration {
        external_id: "app-7",
        identity_kind: "email",
        identity: "new@example.test",
        password: Some("correct horse battery"),
    };
    assert!(client.register(&registration).await.expect("created").created);
    assert!(!client.register(&registration).await.expect("replayed").created);
    let page = client
        .grants(user(), PageRequest { limit: Some(2), cursor: Some("AQ") })
        .await
        .expect("page");
    assert_eq!(page.next_cursor.as_deref(), Some("AQ"));
    let seen = client.transport().last();
    assert_eq!(
        (seen.0, seen.1.as_str(), seen.3.as_str()),
        (
            Method::Get,
            &*format!("/accounts/users/service/delegation/grants?user_id={USER}&limit=2&cursor=AQ"),
            KEY
        )
    );
    client.revoke_personal_token("sr1_x", user()).await.expect("204 revoked");
    assert_eq!(client.client("not-a-uuid").await.expect("malformed"), None);
    assert_eq!(client.client(CLIENT).await.expect("missing"), None);
    let operation = operation_id().expect("op");
    let request = Disconnect { operation_id: operation, user_id: user(), client_id: user() };
    assert_eq!(client.disconnect(&request).await.expect("disconnect"), 2);
    let seen = client.transport().last();
    assert_eq!(
        seen.2,
        Some(json!({"operation_id": operation, "user_id": USER, "client_id": USER}))
    );
    client.events(Some("cursor"), Some(10)).await.expect("feed");
    assert_eq!(client.transport().last().1, "/accounts/users/service/events?after=cursor&limit=10");
    let sent: Vec<String> =
        client.transport().seen.lock().expect("seen").iter().map(|seen| seen.1.clone()).collect();
    assert_eq!(
        &sent[..2],
        ["/accounts/users/service/registrations", "/accounts/users/service/registrations"]
    );
}

#[tokio::test]
async fn transport_failures_and_malformed_answers_fail_closed() {
    let fake = Scripted::default();
    fake.queue(Err(TransportError::Timeout)).answer(200, &json!({"unexpected": true}));
    let client = client(fake);
    assert_eq!(
        client.introspect("srd1_x", "https://a.test/mcp").await,
        Err(ServiceError::Transport(TransportError::Timeout))
    );
    assert_eq!(
        client.introspect("srd1_x", "https://a.test/mcp").await,
        Err(ServiceError::Unexpected { status: 200, code: None })
    );
}

#[test]
fn base_urls_and_namespaces_are_checked() {
    for good in ["http://127.0.0.1:8082", "http://localhost:8082/", "http://[::1]:8082/prefix"] {
        assert!(HttpTransport::new(good).is_ok(), "{good}");
    }
    for bad in [
        "https://127.0.0.1:8082",
        "http://u:p@127.0.0.1",
        "http://127.0.0.1/?q=1",
        "127.0.0.1:8082",
        "",
    ] {
        assert_eq!(HttpTransport::new(bad).err(), Some(BaseUrlError), "{bad}");
    }
    let key = || ServiceKey::new(KEY).expect("key");
    for bad in ["", "Users", "1users", "users-x", &"a".repeat(33)] {
        assert!(ServiceClient::new("http://127.0.0.1:8082", bad, key()).is_err(), "{bad}");
    }
    assert!(ServiceClient::new("http://127.0.0.1:8082", "users", key()).is_ok());
}

#[test]
fn a_registration_without_a_password_leaves_the_field_out() {
    let registration = Registration {
        external_id: "app-7",
        identity_kind: "email",
        identity: "new@example.test",
        password: None,
    };
    assert_eq!(
        serde_json::to_value(registration).expect("json"),
        json!({"external_id": "app-7", "identity_kind": "email", "identity": "new@example.test"})
    );
    let with = Registration { password: Some("correct horse battery"), ..registration };
    assert_eq!(serde_json::to_value(with).expect("json")["password"], "correct horse battery");
}
