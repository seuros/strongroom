//! OIDC link and MFA removal re-check the member's password, so they spend
//! the per-user password-change budget, whatever address the requests use.

use super::*;

use base64ct::{Base64UrlUnpadded, Encoding as _};
use ring::rand::SystemRandom;
use ring::signature::{self, EcdsaKeyPair, KeyPair as _};
use strongroom_core::auth::totp::TotpKey;

const LINK: &str = "/accounts/users/oidc/link";
const REMOVE: &str = "/accounts/users/auth/mfa/remove";
const ORIGIN: &str = "https://app.example.test";

/// The trusted issuer's signing key and the JWKS file that publishes it.
struct Issuer {
    key: EcdsaKeyPair,
    file: std::path::PathBuf,
}

impl Issuer {
    fn new() -> Self {
        static SEQUENCE: AtomicUsize = AtomicUsize::new(0);
        let rng = SystemRandom::new();
        let alg = &signature::ECDSA_P256_SHA256_FIXED_SIGNING;
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(alg, &rng).expect("generate");
        let key = EcdsaKeyPair::from_pkcs8(alg, pkcs8.as_ref(), &rng).expect("key");
        let point = key.public_key().as_ref();
        let jwks = serde_json::json!({"keys": [{
            "kid": "k", "kty": "EC", "crv": "P-256", "alg": "ES256",
            "x": Base64UrlUnpadded::encode_string(&point[1..33]),
            "y": Base64UrlUnpadded::encode_string(&point[33..]),
        }]});
        let file = std::env::temp_dir().join(format!(
            "strongroom-http-oidc-{}-{}.json",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(&file, jwks.to_string()).expect("JWKS file");
        Self { key, file }
    }

    fn token(&self, subject: &str, nonce: &str) -> String {
        let now = Timestamp::now().as_second();
        let encode =
            |v: serde_json::Value| Base64UrlUnpadded::encode_string(v.to_string().as_bytes());
        let signed = format!(
            "{}.{}",
            encode(serde_json::json!({"alg": "ES256", "kid": "k"})),
            encode(serde_json::json!({
                "iss": "https://issuer.example", "sub": subject, "aud": "client",
                "iat": now, "exp": now + 300, "nonce": nonce,
            })),
        );
        let sig = self.key.sign(&SystemRandom::new(), signed.as_bytes()).expect("sign");
        format!("{signed}.{}", Base64UrlUnpadded::encode_string(sig.as_ref()))
    }
}

impl Drop for Issuer {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.file);
    }
}

/// A `users` namespace bound to the seeded org and app, with one OIDC
/// provider, an MFA key and a per-user budget of `burst` re-checks.
async fn budgeted(issuer: &Issuer, burst: u16) -> (Arc<PublicState>, PgPool, String) {
    let (prepared, pool, body) = prepared_database().await;
    let seeded: serde_json::Value = serde_json::from_str(&body).expect("seed");
    let document = format!(
        "{CONFIG}\n[accounts.users]\ntable = \"users\"\norg_id = \"{}\"\napp_id = \"{}\"\n\
         oidc_providers = [\"corp\"]\n\n[[oidc.providers]]\nname = \"corp\"\n\
         issuer = \"https://issuer.example\"\naudiences = [\"client\"]\nalgorithms = [\"ES256\"]\n\
         jwks_file = {:?}\n",
        seeded["org_id"].as_str().expect("org"),
        seeded["app_id"].as_str().expect("app"),
        issuer.file.display().to_string(),
    );
    let mut config: Config = document.parse().expect("OIDC config");
    config.database = prepared.database;
    let n = |value: u16| value.try_into().expect("nonzero");
    config.password_change_limits.user_burst = n(burst);
    config.password_change_limits.user_period_seconds = n(u16::MAX);
    config.password_change_limits.global_burst = n(u16::MAX);
    // Lift the per-client OIDC budget: only the per-user one is under test.
    config.login_limits.client_burst = n(u16::MAX);
    let mut state = PublicState::new(pool.clone(), &config).expect("state");
    state.mfa_key = Some(TotpKey::new(&[7; 32]).expect("MFA key"));
    let schema = config.database.schema.to_string();
    (Arc::new(state), pool, schema)
}

async fn signed_in(
    app: &impl rama::Service<Request, Output = Response, Error = std::convert::Infallible>,
) -> String {
    let body = serde_json::json!({
        "identity_kind": "email", "identity": "user@example.com", "password": "password123",
    })
    .to_string();
    let login = send(
        app,
        request(
            Method::POST,
            "/accounts/users/auth/login",
            &[("content-type", "application/json")],
            body,
        ),
    )
    .await;
    assert_eq!(login.status, StatusCode::OK, "{}", login.text());
    cookie_pair(&login).to_owned()
}

fn from(peer: usize, path: &str, cookie: &str, body: String) -> Request {
    let req = request(Method::POST, path, &[("cookie", cookie), ("origin", ORIGIN)], body);
    from_peer(req, ip(&format!("198.51.100.{}", peer + 1)))
}

async fn refusals(pool: &PgPool) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM events WHERE event_type = 'OidcRejected'
         AND meta->>'reason' = 'binding_or_replay'",
    )
    .fetch_one(pool)
    .await
    .expect("refusal events")
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn postgres_oidc_link_password_rechecks_share_one_budget_per_user_across_addresses() {
    let issuer = Issuer::new();
    let (state, pool, schema) = budgeted(&issuer, 3).await;
    let app = service(shared_router(&state));
    let cookie = signed_in(&app).await;
    let link = |peer: usize, password: &str| {
        let nonce = format!("guess-{peer}");
        let body = serde_json::json!({
            "provider": "corp", "id_token": issuer.token("member", &nonce),
            "nonce": nonce, "password": password,
        })
        .to_string();
        from(peer, LINK, &cookie, body)
    };
    // Three guesses from three addresses reach the password check and fail.
    for peer in 0..3 {
        let reply = send(&app, link(peer, "not-the-password")).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{peer}: {}", reply.text());
    }
    let events: Vec<(String, Option<String>)> =
        sqlx::query_as("SELECT event_type, meta::text FROM events ORDER BY at, id")
            .fetch_all(&pool)
            .await
            .expect("events");
    assert_eq!(refusals(&pool).await, 3, "each admitted guess was checked and audited: {events:?}");
    // A fourth address, even with the right password, is out of budget.
    for (peer, password) in [(3, "not-the-password"), (4, "password123")] {
        let reply = send(&app, link(peer, password)).await;
        assert_eq!(reply.status, StatusCode::TOO_MANY_REQUESTS, "{peer}: {}", reply.text());
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(reply.text()).expect("JSON"),
            serde_json::json!({"error": "password change rate limited"})
        );
        assert!(reply.headers.contains_key(header::RETRY_AFTER));
    }
    assert_eq!(refusals(&pool).await, 3, "throttled requests never reached the password check");
    let linked: i64 = sqlx::query_scalar("SELECT count(*) FROM identities WHERE kind = 'oidc'")
        .fetch_one(&pool)
        .await
        .expect("identities");
    assert_eq!(linked, 0);
    // The same budget guards MFA removal, the other password re-check.
    let reply = send(&app, from(5, REMOVE, &cookie, r#"{"password":"password123"}"#.into())).await;
    assert_eq!(reply.status, StatusCode::TOO_MANY_REQUESTS, "{}", reply.text());
    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn postgres_mfa_removal_password_rechecks_are_budgeted_per_user_across_addresses() {
    let issuer = Issuer::new();
    let (state, pool, schema) = budgeted(&issuer, 2).await;
    let app = service(shared_router(&state));
    let cookie = signed_in(&app).await;
    let remove = |peer: usize, password: &str| {
        from(peer, REMOVE, &cookie, serde_json::json!({"password": password}).to_string())
    };
    for peer in 0..2 {
        let reply = send(&app, remove(peer, "not-the-password")).await;
        assert_ne!(reply.status, StatusCode::TOO_MANY_REQUESTS, "{peer}: {}", reply.text());
        assert!(reply.status.is_client_error(), "{peer}: {} {}", reply.status, reply.text());
    }
    for peer in 2..4 {
        let reply = send(&app, remove(peer, "password123")).await;
        assert_eq!(reply.status, StatusCode::TOO_MANY_REQUESTS, "{peer}: {}", reply.text());
    }
    // A new session does not reset the budget: it is keyed by user.
    let again = signed_in(&app).await;
    let reply = send(&app, from(9, REMOVE, &again, r#"{"password":"password123"}"#.into())).await;
    assert_eq!(reply.status, StatusCode::TOO_MANY_REQUESTS, "budget is per user, not per session");
    drop_schema(&pool, &schema).await;
}

async fn drop_schema(pool: &PgPool, schema: &str) {
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
        .execute(pool)
        .await
        .expect("drop schema");
}
