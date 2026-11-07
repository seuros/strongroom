//! Audience tokens: minted only from a live session in a namespace an audience
//! accepts, refused before the database when the request cannot succeed, and
//! verifiable against the published key set.

use super::*;

use base64ct::{Base64UrlUnpadded, Encoding as _};
use ring::signature::{ED25519, UnparsedPublicKey};

const ACCOUNTS: &str = include_str!("../../../tests/fixtures/accounts.toml");
/// Well formed: it reaches the (closed) database.
const BEARER: &str = "Bearer sr1_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
const TOKEN_PATH: &str = "/accounts/users/token";
const KID: &str = "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k";
/// RFC 8037 A.1's key as PKCS#8 PEM.
const KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\n\
    MC4CAQAwBQYDK2VwBCIEIJ1hsZ3v/VpguoRK9JLsLMREScVpezJpGXA7rAMcrn9g\n\
    -----END PRIVATE KEY-----";
const TOKENS: &str = r#"
[tokens]
issuer = "https://auth.example.test"
signing_key_env = "STRONGROOM_TOKEN_SIGNING_KEY"

[tokens.audiences.maps]
namespaces = ["users"]
ttl_seconds = 600
"#;

fn token_config(accounts: &str) -> Config {
    format!("{CONFIG}\n{accounts}\n{TOKENS}").parse().expect("token config")
}

fn minting(config: &Config, pool: PgPool) -> PublicState {
    let keys = config.tokens.as_ref().expect("tokens").keys(|_| Some(KEY_PEM.into())).expect("key");
    PublicState::new(pool, config).expect("state").with_token_keys(config, keys)
}

fn audience(name: &str) -> String {
    serde_json::json!({ "audience": name }).to_string()
}

#[tokio::test]
async fn without_tokens_neither_route_exists() {
    let plain: Config = format!("{CONFIG}\n{ACCOUNTS}").parse().expect("config");
    // Configured tokens without keys attached serve nothing either.
    for state in [
        PublicState::new(closed_pool(), &plain).expect("state"),
        PublicState::new(closed_pool(), &token_config(ACCOUNTS)).expect("state"),
    ] {
        let app = service(router(state));
        let jwks = send(&app, request(Method::GET, "/.well-known/jwks.json", &[], "")).await;
        assert_eq!(jwks.status, StatusCode::NOT_FOUND);
        let mint = send(
            &app,
            request(Method::POST, TOKEN_PATH, &[("authorization", BEARER)], audience("maps")),
        )
        .await;
        assert_eq!(mint.status, StatusCode::NOT_FOUND);
    }
}

#[tokio::test]
async fn the_key_set_is_public_and_cacheable() {
    let app = service(router(minting(&token_config(ACCOUNTS), closed_pool())));
    let reply = send(&app, request(Method::GET, "/.well-known/jwks.json", &[], "")).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.headers[header::CACHE_CONTROL], "public, max-age=300");
    assert_eq!(reply.headers[header::CONTENT_TYPE], "application/json");
    let keys: serde_json::Value = serde_json::from_str(reply.text()).expect("jwks");
    assert_eq!(keys["keys"][0]["kid"], KID);
    assert_eq!(keys["keys"][0]["alg"], "EdDSA");
    assert!(keys["keys"][0].get("d").is_none());
}

#[tokio::test]
async fn refusals_that_need_no_database() {
    let app = service(router(minting(&token_config(ACCOUNTS), closed_pool())));
    // Only namespaces an audience names mint.
    let admin = send(
        &app,
        request(
            Method::POST,
            "/accounts/admin/token",
            &[("authorization", BEARER)],
            audience("maps"),
        ),
    )
    .await;
    assert_eq!(admin.status, StatusCode::NOT_FOUND);
    let cases: [(Request, StatusCode, &str); 5] = [
        (
            request(Method::POST, TOKEN_PATH, &[], audience("maps")),
            StatusCode::UNAUTHORIZED,
            "invalid session",
        ),
        (
            request(Method::POST, TOKEN_PATH, &[("authorization", BEARER)], "{"),
            StatusCode::BAD_REQUEST,
            "invalid json",
        ),
        (
            request(
                Method::POST,
                TOKEN_PATH,
                &[("authorization", BEARER)],
                r#"{"audience":"maps","extra":1}"#,
            ),
            StatusCode::BAD_REQUEST,
            "invalid json",
        ),
        (
            request(Method::POST, TOKEN_PATH, &[("authorization", BEARER)], audience("other")),
            StatusCode::BAD_REQUEST,
            "unknown audience",
        ),
        (
            request(
                Method::POST,
                TOKEN_PATH,
                &[("authorization", BEARER), ("origin", "https://evil.example.test")],
                audience("maps"),
            ),
            StatusCode::FORBIDDEN,
            "request not allowed",
        ),
    ];
    for (req, status, message) in cases {
        let reply = send(&app, req).await;
        assert_eq!(reply.status, status, "{}", reply.text());
        assert_eq!(reply.headers[header::CACHE_CONTROL], "no-store");
        let body: serde_json::Value = serde_json::from_str(reply.text()).expect("json");
        assert_eq!(body["error"], message);
    }
    // A mint is a mutation: without the intent marker the browser policy refuses it.
    let unmarked = Request::builder()
        .method(Method::POST)
        .uri(TOKEN_PATH)
        .header("authorization", BEARER)
        .body(Body::from(audience("maps")))
        .expect("request");
    assert_eq!(send(&app, unmarked).await.status, StatusCode::FORBIDDEN);
}

fn decode(part: &str) -> serde_json::Value {
    serde_json::from_slice(&Base64UrlUnpadded::decode_vec(part).expect("base64url")).expect("json")
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn postgres_tokens_assert_a_live_session_and_verify_against_the_key_set() {
    let (prepared, pool, body) = prepared_database().await;
    let seeded: serde_json::Value = serde_json::from_str(&body).expect("seed");
    let accounts = format!(
        "[accounts.users]\ntable = \"users\"\norg_id = \"{}\"\napp_id = \"{}\"\n",
        seeded["org_id"].as_str().expect("org"),
        seeded["app_id"].as_str().expect("app"),
    );
    let mut config = token_config(&accounts);
    config.database = prepared.database.clone();
    let app = service(router(minting(&config, pool.clone())));

    let login_body = serde_json::json!({
        "identity_kind": "email", "identity": "user@example.com", "password": "password123",
    })
    .to_string();
    let login = send(
        &app,
        request(
            Method::POST,
            "/accounts/users/auth/login",
            &[("content-type", "application/json")],
            login_body,
        ),
    )
    .await;
    assert_eq!(login.status, StatusCode::OK, "{}", login.text());
    let session: serde_json::Value = serde_json::from_str(login.text()).expect("login");
    let cookie = cookie_pair(&login).to_owned();

    let minted = send(
        &app,
        request(
            Method::POST,
            TOKEN_PATH,
            &[("cookie", &cookie), ("origin", "https://app.example.test")],
            audience("maps"),
        ),
    )
    .await;
    assert_eq!(minted.status, StatusCode::OK, "{}", minted.text());
    assert_eq!(minted.headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(minted.headers[header::ACCESS_CONTROL_ALLOW_ORIGIN], "https://app.example.test");
    assert!(!minted.headers.contains_key(header::SET_COOKIE));
    let reply: serde_json::Value = serde_json::from_str(minted.text()).expect("token reply");
    assert_eq!(reply["token_type"], "Bearer");
    assert_eq!(reply["audience"], "maps");
    let token = reply["token"].as_str().expect("token");
    assert!(!token.contains("sr1_"), "the session secret never rides along");

    let parts: Vec<&str> = token.split('.').collect();
    assert_eq!(decode(parts[0])["kid"], KID);
    let claims = decode(parts[1]);
    assert_eq!(claims["iss"], "https://auth.example.test");
    assert_eq!(claims["aud"], "maps");
    assert_eq!(claims["ns"], "users");
    assert_eq!(claims["sub"], session["user_id"]);
    assert_eq!(claims["org"], seeded["org_id"]);
    assert_eq!(claims["identity_verified"], true);
    let exp = claims["exp"].as_i64().expect("exp");
    assert_eq!(exp - claims["iat"].as_i64().expect("iat"), 600);
    assert!(claims.get("email").is_none() && claims.get("identity").is_none());

    let jwks = send(&app, request(Method::GET, "/.well-known/jwks.json", &[], "")).await;
    let jwks: serde_json::Value = serde_json::from_str(jwks.text()).expect("jwks");
    let x = Base64UrlUnpadded::decode_vec(jwks["keys"][0]["x"].as_str().expect("x")).expect("x");
    let signature = Base64UrlUnpadded::decode_vec(parts[2]).expect("signature");
    UnparsedPublicKey::new(&ED25519, x)
        .verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &signature)
        .expect("the published key verifies the token");

    // A logged-out session mints nothing more.
    let logout = send(
        &app,
        request(Method::DELETE, "/accounts/users/auth/logout", &[("cookie", &cookie)], ""),
    )
    .await;
    assert_eq!(logout.status, StatusCode::NO_CONTENT);
    let after =
        send(&app, request(Method::POST, TOKEN_PATH, &[("cookie", &cookie)], audience("maps")))
            .await;
    assert_eq!(after.status, StatusCode::UNAUTHORIZED, "{}", after.text());
}
