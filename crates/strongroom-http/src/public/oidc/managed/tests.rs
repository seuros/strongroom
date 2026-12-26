use super::*;

#[test]
fn entra_common_discovery_preserves_template_and_pins_both_endpoints() {
    let flow: AuthorizationCode = serde_json::from_value(serde_json::json!({
        "client_id": "client", "client_secret_file": "unused",
        "redirect_uri": "https://app.example/entra", "scopes": ["openid", "profile"]
    }))
    .expect("flow");
    let mut info: Endpoints = serde_json::from_value(serde_json::json!({
        "issuer": ENTRA_TEMPLATE,
        "authorization_endpoint": "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
        "token_endpoint": "https://login.microsoftonline.com/common/oauth2/v2.0/token",
        "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic"]
    }))
    .expect("metadata");
    assert_eq!(discovery_base(ENTRA_TEMPLATE), ENTRA_COMMON);
    info.validate(ENTRA_TEMPLATE, &flow).expect("common metadata");
    assert!(info.use_post());
    info.issuer = ENTRA_COMMON.into();
    assert!(info.validate(ENTRA_TEMPLATE, &flow).is_err());
    info.issuer = ENTRA_TEMPLATE.into();
    info.token_endpoint = info.token_endpoint.replace("common", "other");
    assert!(info.validate(ENTRA_TEMPLATE, &flow).is_err());
}

#[test]
fn discovery_binds_issuer_endpoints_and_client_auth() {
    let issuer = "https://id.example/realms/team";
    let mut flow = AuthorizationCode {
        client_id: "client".into(),
        client_secret_file: "unused".into(),
        redirect_uri: "https://app.example/callback".into(),
        scopes: vec!["openid".into()],
        authorization_endpoint: None,
        token_endpoint: None,
    };
    let mut info: Endpoints = serde_json::from_value(serde_json::json!({
        "issuer": issuer, "authorization_endpoint": "https://id.example/authorize",
        "token_endpoint": "https://id.example/token"
    }))
    .expect("metadata");
    info.validate(issuer, &flow).expect("same origin");
    assert!(info.validate("https://id.example/other", &flow).is_err());
    let req = token_request(&info, &flow, "a:b", "code", "verifier").expect("basic");
    assert_eq!(
        req.headers()["authorization"],
        format!("Basic {}", Base64::encode_string(b"client:a%3Ab"))
    );
    info.token_endpoint = "https://tokens.example/token".into();
    assert!(info.validate(issuer, &flow).is_err());
    flow.token_endpoint = Some(info.token_endpoint.clone());
    info.token_endpoint_auth_methods_supported = Some(vec!["client_secret_post".into()]);
    info.validate(issuer, &flow).expect("pinned");
    let req = token_request(&info, &flow, "secret", "code", "verifier").expect("post");
    assert!(!req.headers().contains_key("authorization"));
    info.code_challenge_methods_supported = Some(vec!["plain".into()]);
    assert!(info.validate(issuer, &flow).is_err());
}

#[test]
fn google_redirect_exposes_only_front_channel_parameters() {
    let flow = AuthorizationCode {
        client_id: "client".into(),
        redirect_uri: "https://app.example.com/callback".into(),
        client_secret_file: "private".into(),
        scopes: vec!["openid".into(), "email".into()],
        authorization_endpoint: None,
        token_endpoint: None,
    };
    let pending = Pending {
        transaction: "browser-only".into(),
        state: "state".into(),
        nonce: "nonce".into(),
        challenge: "challenge".into(),
    };
    let url = redirect("https://accounts.google.com/o/oauth2/v2/auth", &flow, &pending, true)
        .expect("url");
    let url = Url::parse(&url).expect("absolute");
    let params: std::collections::HashMap<_, _> = url.query_pairs().collect();
    assert_eq!(params.len(), 8);
    assert_eq!(params["response_type"], "code");
    assert_eq!(params["scope"], "openid email");
    assert_eq!(params["client_id"], "client");
    assert_eq!(params["redirect_uri"], flow.redirect_uri);
    assert_eq!(params["state"], pending.state);
    assert_eq!(params["nonce"], pending.nonce);
    assert_eq!(params["code_challenge"], pending.challenge);
    assert_eq!(params["code_challenge_method"], "S256");
}

#[test]
fn oauth_profiles_require_provider_specific_stable_ids() {
    use OAuthProfile::{Discord, GitHub};
    let github = br#"{"id":42,"login":"mutable"}"#;
    let discord = br#"{"id":"123456789012345678","email":"ignored"}"#;
    assert_eq!(profile::user_id(GitHub, github).map(std::num::NonZeroU64::get), Some(42));
    assert!(profile::user_id(Discord, discord).is_some());
    assert!(profile::user_id(Discord, github).is_none());
    assert!(profile::user_id(GitHub, discord).is_none());
    assert!(profile::user_id(GitHub, br#"{"id":0}"#).is_none());
    assert!(profile::user_id(Discord, br#"{"id":"001"}"#).is_none());
    assert!(profile::user_id(GitHub, br#"{"email":"ignored"}"#).is_none());
}
