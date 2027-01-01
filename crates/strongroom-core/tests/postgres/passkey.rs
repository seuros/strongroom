//! `WebAuthn` passkeys driven by a software authenticator: every attestation and
//! assertion here is signed by `webauthn-authenticator-rs`'s `SoftToken`.
//!
//! The soft token stores no resident keys and returns no user handle. Neither
//! is covered by a signature (the token signs authenticator data and the
//! client-data hash only), so [`Device`] plays the browser's part for a
//! discoverable credential: it drops the resident-key request before the
//! token sees it, names the credential the authenticator would have found,
//! and attaches the user handle a resident credential returns.

use super::*;
use base64ct::{Base64UrlUnpadded, Encoding as _};
use serde_json::{Value, json};
use strongroom_core::auth::login::{
    LoginPolicy, PasswordLogin, begin_passkey_factor, redeem_mfa_code, redeem_passkey_factor,
    start_login,
};
use strongroom_core::auth::{
    mfa as factor, oidc as rp, passkey, session::SessionScope, totp::TotpKey,
};
use strongroom_core::config::{PasskeyConfig, UnverifiedGrace};
use webauthn_authenticator_rs::WebauthnAuthenticator as _;
use webauthn_authenticator_rs::prelude::{CreationChallengeResponse, RequestChallengeResponse};
use webauthn_authenticator_rs::softtoken::SoftToken;
use webauthn_rs::prelude::{Url, Webauthn};

const SCOPE: SessionScope =
    SessionScope { org_id: ORG, app_id: APP, unverified_grace: UnverifiedGrace::NONE };
const ORIGIN: &str = "https://login.example.test";
const OTHER: &str = "other@example.com";

fn ttl() -> SessionTtl {
    SessionTtl::from_secs(3600).expect("ttl")
}

fn relying_party() -> Webauthn {
    PasskeyConfig {
        rp_id: "example.test".into(),
        rp_name: "Strongroom".into(),
        origins: vec![Url::parse(ORIGIN).expect("origin")],
        allow_insecure_localhost: false,
        authenticators: Vec::new(),
    }
    .build()
    .expect("relying party")
}

const fn password() -> rp::StepUp<'static> {
    rp::StepUp { password: Some("password123"), code: None, key: None, passkey: None }
}

const fn with_code<'a>(code: Option<&'a str>, key: &'a TotpKey) -> rp::StepUp<'a> {
    rp::StepUp { password: Some("password123"), code, key: Some(key), passkey: None }
}

const fn no_proof() -> rp::StepUp<'static> {
    rp::StepUp { password: None, code: None, key: None, passkey: None }
}

/// A software authenticator. `Clone` copies its keys and its signature counter,
/// the way a cloned hardware key would.
struct Device(SoftToken);

impl Clone for Device {
    fn clone(&self) -> Self {
        Self(SoftToken::from_cbor(&self.0.to_cbor().expect("export")).expect("import"))
    }
}

impl Device {
    /// A token that performs user verification.
    fn new() -> Self {
        Self(SoftToken::new(true).expect("soft token").0)
    }

    fn origin() -> Url {
        Url::parse(ORIGIN).expect("origin")
    }

    /// Answers the server's creation options; returns the attestation JSON.
    fn register(&mut self, options: &Value) -> Value {
        let mut options = options.clone();
        let selection = &mut options["publicKey"]["authenticatorSelection"];
        selection["residentKey"] = "discouraged".into();
        selection["requireResidentKey"] = false.into();
        let options: CreationChallengeResponse =
            serde_json::from_value(options).expect("creation options");
        let credential = self.0.do_registration(Self::origin(), options).expect("registration");
        serde_json::to_value(credential).expect("attestation JSON")
    }

    /// Signs the server's request options. `discoverable` names the resident
    /// credential and its user handle; without it the token picks from the
    /// server's allow list. `verify: false` withholds user verification.
    fn sign(&mut self, options: &Value, discoverable: Option<(&str, Uuid)>, verify: bool) -> Value {
        let mut options = options.clone();
        if let Some((id, _)) = discoverable {
            options["publicKey"]["allowCredentials"] = json!([{"type": "public-key", "id": id}]);
        }
        if !verify {
            options["publicKey"]["userVerification"] = "discouraged".into();
        }
        let options: RequestChallengeResponse =
            serde_json::from_value(options).expect("request options");
        let assertion = self.0.do_authentication(Self::origin(), options).expect("assertion");
        let mut assertion = serde_json::to_value(assertion).expect("assertion JSON");
        if let Some((_, user)) = discoverable {
            assertion["response"]["userHandle"] =
                Base64UrlUnpadded::encode_string(user.as_bytes()).into();
        }
        assertion
    }
}

/// A registered passkey: its row, the browser-facing credential id and the
/// recovery codes its registration returned.
struct Registered {
    id: Uuid,
    credential: String,
    codes: Vec<String>,
}

async fn register(
    pool: &PgPool,
    token: &SessionToken,
    device: &mut Device,
    proof: rp::StepUp<'_>,
) -> Registered {
    let begun = passkey::begin_registration(pool, SCOPE, &relying_party(), token, proof)
        .await
        .expect("begin registration");
    let attestation = device.register(&begun.options);
    let (id, codes) = passkey::finish_registration(
        pool,
        SCOPE,
        &relying_party(),
        token,
        &begun.ceremony,
        &attestation,
        "laptop",
    )
    .await
    .expect("finish registration");
    Registered {
        id,
        credential: attestation["id"].as_str().expect("credential id").to_owned(),
        codes: codes.0.iter().map(|code| code.as_str().to_owned()).collect(),
    }
}

/// Finishes a registration ceremony in the seeded scope.
async fn finish(
    pool: &PgPool,
    token: &SessionToken,
    ceremony: &str,
    attestation: &Value,
    label: &str,
) -> Result<(Uuid, factor::RecoveryCodes), Error> {
    passkey::finish_registration(pool, SCOPE, &relying_party(), token, ceremony, attestation, label)
        .await
}

/// Redeems an MFA challenge with a passkey assertion in the seeded scope.
async fn redeem(
    pool: &PgPool,
    challenge: &strongroom_core::auth::login::MfaChallenge,
    ceremony: &str,
    assertion: &Value,
) -> Result<LoginResult, Error> {
    let policy: LoginPolicy = ttl().into();
    redeem_passkey_factor(
        pool,
        SCOPE,
        policy,
        challenge.expose(),
        &relying_party(),
        ceremony,
        assertion,
    )
    .await
}

async fn login(
    pool: &PgPool,
    device: &mut Device,
    key: &Registered,
    user: Uuid,
    verify: bool,
) -> Result<LoginResult, Error> {
    let begun = passkey::begin_login(pool, SCOPE, &relying_party()).await.expect("begin login");
    let assertion = device.sign(&begun.options, Some((&key.credential, user)), verify);
    passkey::finish_login(pool, SCOPE, &relying_party(), ttl(), &begun.ceremony, assertion).await
}

/// Amr, primary credential and session state.
async fn session_row(pool: &PgPool, id: Uuid) -> (Vec<String>, Uuid, String) {
    sqlx::query_as("SELECT amr, credential_id, state FROM sessions WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("session row")
}

async fn count(pool: &PgPool, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(pool).await.expect(sql)
}

async fn event_count(pool: &PgPool, kind: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM events WHERE event_type = $1")
        .bind(kind)
        .fetch_one(pool)
        .await
        .expect("events")
}

async fn mfa_failures(pool: &PgPool, user: Uuid) -> Option<i32> {
    sqlx::query_scalar("SELECT failures FROM mfa_login_locks WHERE user_id = $1")
        .bind(user)
        .fetch_optional(pool)
        .await
        .expect("lock row")
}

async fn active_recovery_codes(pool: &PgPool, user: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM credentials
         WHERE user_id = $1 AND kind = 'recovery_code' AND state = 'Active'",
    )
    .bind(user)
    .fetch_one(pool)
    .await
    .expect("recovery codes")
}

/// A second password member of the seeded org and app; their user and session.
async fn second_member(pool: &PgPool) -> (Uuid, LoginResult) {
    let user: Uuid = sqlx::query_scalar("INSERT INTO users DEFAULT VALUES RETURNING id")
        .fetch_one(pool)
        .await
        .expect("user");
    sqlx::query(
        "WITH account AS (
             INSERT INTO accounts (user_id, org_id, state) VALUES ($1, $2, 'Active')
         ), grant_row AS (
             INSERT INTO app_grants (user_id, app_id, state) VALUES ($1, $3, 'Granted')
         ), identity AS (
             INSERT INTO identities (org_id, user_id, kind, value, state)
             VALUES ($2, $1, 'email', $4, 'Verified') RETURNING id
         )
         INSERT INTO credentials (user_id, identity_id, kind, state, secret_hash)
         SELECT $1, id, 'password', 'Active', $5 FROM identity",
    )
    .bind(user)
    .bind(ORG)
    .bind(APP)
    .bind(OTHER)
    .bind(SEED_HASH.as_str())
    .execute(pool)
    .await
    .expect("second member");
    let session = login_with_password(
        pool,
        LoginRequest {
            org_id: ORG,
            app_id: APP,
            identity_kind: "email",
            identity: OTHER,
            password: "password123",
        },
        ttl(),
    )
    .await
    .expect("second member login");
    (user, session)
}

/// A passwordless member signed up through OIDC subject `subject`.
async fn federated_member(pool: &PgPool, subject: &str) -> LoginResult {
    let PasswordLogin::Session(login) = rp::federated_login(
        pool,
        SCOPE,
        ttl(),
        &super::oidc::assertion_for(subject, &format!("signup-{subject}")),
        &super::oidc::provider(true),
    )
    .await
    .expect("signup") else {
        panic!("a new account has no second factor")
    };
    login
}

async fn age_root(pool: &PgPool, session: Uuid, ago: &str) {
    sqlx::query(
        "UPDATE sessions SET root_issued_at = clock_timestamp() - $2::interval WHERE id = $1",
    )
    .bind(session)
    .bind(ago)
    .execute(pool)
    .await
    .expect("age session");
}

const fn password_request(identity: &str) -> LoginRequest<'_> {
    LoginRequest {
        org_id: ORG,
        app_id: APP,
        identity_kind: "email",
        identity,
        password: "password123",
    }
}

async fn mfa_challenge(
    pool: &PgPool,
    identity: &str,
) -> strongroom_core::auth::login::MfaChallenge {
    match start_login(pool, password_request(identity), ttl()).await.expect("password") {
        PasswordLogin::MfaRequired(challenge) => challenge,
        PasswordLogin::Session(_) => panic!("a member with a passkey got a session without MFA"),
    }
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn passkey_registration_needs_step_up_and_stores_one_credential_per_ceremony() {
    let (pool, schema) = seeded_database("pkreg").await;
    let member = issue(&pool).await;
    let rp = relying_party();
    for supplied in [None, Some("incorrect")] {
        let proof = rp::StepUp { password: supplied, code: None, key: None, passkey: None };
        refused(passkey::begin_registration(&pool, SCOPE, &rp, &member.token, proof).await);
    }
    assert_eq!(count(&pool, "SELECT count(*) FROM tokens").await, 0, "no ceremony without proof");

    let begun = passkey::begin_registration_named(
        &pool,
        SCOPE,
        &rp,
        &member.token,
        password(),
        passkey::NewPasskey { display_name: Some("My laptop"), ..Default::default() },
    )
    .await
    .expect("begin");
    assert_eq!(begun.options["publicKey"]["user"]["name"], "user@example.com");
    assert_eq!(begun.options["publicKey"]["user"]["displayName"], "My laptop");
    let selection = &begun.options["publicKey"]["authenticatorSelection"];
    assert_eq!(
        (selection["residentKey"].as_str(), &selection["requireResidentKey"]),
        (Some("required"), &json!(true))
    );
    assert_eq!(selection["userVerification"], "required");
    assert!(begun.options["publicKey"]["excludeCredentials"].as_array().is_none_or(Vec::is_empty));
    let user_handle = begun.options["publicKey"]["user"]["id"].as_str().expect("user handle");
    assert_eq!(Base64UrlUnpadded::decode_vec(user_handle).expect("b64"), USER.as_bytes());
    // The verification state never leaves the server.
    assert!(!begun.options.to_string().contains("rs_chal"), "{}", begun.options);

    let mut device = Device::new();
    let attestation = device.register(&begun.options);
    let (id, codes) = finish(&pool, &member.token, &begun.ceremony, &attestation, "laptop")
        .await
        .expect("finish");
    assert_eq!(codes.0.len(), 10, "the first second factor issues recovery codes");
    let (kind, state, raw, label, identity_kind): (String, String, Vec<u8>, String, String) =
        sqlx::query_as(
            "SELECT c.kind, c.state, c.webauthn_id, c.label, i.kind FROM credentials c
             JOIN identities i ON i.id = c.identity_id WHERE c.id = $1",
        )
        .bind(id)
        .fetch_one(&pool)
        .await
        .expect("credential");
    assert_eq!(
        (kind.as_str(), state.as_str(), label.as_str(), identity_kind.as_str()),
        ("webauthn", "Active", "laptop", "webauthn")
    );
    let credential = attestation["id"].as_str().expect("id").to_owned();
    assert_eq!(Base64UrlUnpadded::encode_string(&raw), credential);
    let ceremony: (String, bool) = sqlx::query_as(
        "SELECT state, ceremony_state IS NULL FROM tokens WHERE kind = 'webauthn_registration'",
    )
    .fetch_one(&pool)
    .await
    .expect("ceremony");
    assert_eq!(ceremony, ("Consumed".to_owned(), true), "state erased once consumed");

    // Single use: the same ceremony and attestation do not register again.
    refused(finish(&pool, &member.token, &begun.ceremony, &attestation, "laptop").await);
    assert_eq!(count(&pool, "SELECT count(*) FROM credentials WHERE kind = 'webauthn'").await, 1);

    // The next ceremony excludes the registered passkey; a second one adds no codes.
    let next_proof = rp::StepUp { code: Some(codes.0[0].as_str()), ..password() };
    let next = passkey::begin_registration(&pool, SCOPE, &rp, &member.token, next_proof)
        .await
        .expect("begin second");
    let excluded: Vec<&str> = next.options["publicKey"]["excludeCredentials"]
        .as_array()
        .expect("excludeCredentials")
        .iter()
        .map(|c| c["id"].as_str().expect("id"))
        .collect();
    assert_eq!(excluded, [credential.as_str()]);
    let mut spare = Device::new();
    let attestation = spare.register(&next.options);
    let (_, more) = finish(&pool, &member.token, &next.ceremony, &attestation, "spare")
        .await
        .expect("second passkey");
    assert!(more.0.is_empty(), "a second factor must not regenerate recovery codes");
    assert_eq!(active_recovery_codes(&pool, USER).await, 9);
    assert_eq!(event_count(&pool, "PasskeyRegistered").await, 2);

    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn registration_ceremonies_expire_stay_with_their_member_and_check_labels() {
    let (pool, schema) = seeded_database("pkregbound").await;
    let member = issue(&pool).await;
    let rp = relying_party();
    // Five minutes, then refused.
    let late = passkey::begin_registration(&pool, SCOPE, &rp, &member.token, password())
        .await
        .expect("begin late");
    let lifetime: f64 = sqlx::query_scalar(
        "SELECT extract(epoch FROM expires_at - created_at)::float8 FROM tokens
         WHERE kind = 'webauthn_registration' AND state = 'Issued'",
    )
    .fetch_one(&pool)
    .await
    .expect("lifetime");
    assert!((299.0..=301.0).contains(&lifetime), "{lifetime}");
    let attestation = Device::new().register(&late.options);
    sqlx::query(
        "UPDATE tokens SET expires_at = clock_timestamp() - interval '1 second'
         WHERE kind = 'webauthn_registration' AND state = 'Issued'",
    )
    .execute(&pool)
    .await
    .expect("expire");
    refused(finish(&pool, &member.token, &late.ceremony, &attestation, "late").await);
    assert_eq!(count(&pool, "SELECT count(*) FROM credentials WHERE kind = 'webauthn'").await, 0);

    // Another member cannot finish a ceremony started by this one, nor burn it.
    let (_, other) = second_member(&pool).await;
    let mine = passkey::begin_registration(&pool, SCOPE, &rp, &member.token, password())
        .await
        .expect("begin mine");
    let attestation = Device::new().register(&mine.options);
    refused(finish(&pool, &other.token, &mine.ceremony, &attestation, "stolen").await);
    let theirs: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM credentials WHERE user_id <> $1 AND kind = 'webauthn'",
    )
    .bind(USER)
    .fetch_one(&pool)
    .await
    .expect("foreign keys");
    assert_eq!(theirs, 0);
    let (_, codes) = finish(&pool, &member.token, &mine.ceremony, &attestation, "mine")
        .await
        .expect("the owner's ceremony survived the foreign attempt");
    // Now enrolled: the password alone no longer re-checks this member.
    refused(passkey::begin_registration(&pool, SCOPE, &rp, &member.token, password()).await);
    // Labels are validated before anything is consumed.
    let recovery = rp::StepUp {
        password: Some("password123"),
        code: Some(codes.0[0].as_str()),
        key: None,
        passkey: None,
    };
    let bad = passkey::begin_registration(&pool, SCOPE, &rp, &member.token, recovery)
        .await
        .expect("begin with a recovery code");
    let attestation = Device::new().register(&bad.options);
    for label in ["", "   ", "a\u{7}b", &"x".repeat(129)] {
        refused(finish(&pool, &member.token, &bad.ceremony, &attestation, label).await);
    }
    finish(&pool, &member.token, &bad.ceremony, &attestation, "ok")
        .await
        .expect("a bad label does not consume the ceremony");
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn passkey_registration_step_up_follows_the_session_and_enrolled_factors() {
    let (pool, schema) = seeded_database("pkstepup").await;
    let rp = relying_party();

    // Passwordless federated member: a fresh login is the proof, a stale one is not.
    let member = federated_member(&pool, "passwordless").await;
    let mut device = Device::new();
    let key = register(&pool, &member.token, &mut device, no_proof()).await;
    assert_eq!(key.codes.len(), 10);
    age_root(&pool, member.session_id, "10 minutes 5 seconds").await;
    refused(passkey::begin_registration(&pool, SCOPE, &rp, &member.token, no_proof()).await);
    refused(passkey::begin_registration(&pool, SCOPE, &rp, &member.token, password()).await);

    // A fresh passkey login is also a fresh primary login.
    let fresh = login(&pool, &mut device, &key, member.user_id, true).await.expect("passkey login");
    refused(passkey::begin_registration(&pool, SCOPE, &rp, &fresh.token, no_proof()).await);
    let step_up = passkey::begin_step_up(&pool, SCOPE, &rp, &fresh.token).await.expect("step-up");
    let assertion = device.sign(&step_up.options, None, true);
    passkey::begin_registration(
        &pool,
        SCOPE,
        &rp,
        &fresh.token,
        rp::StepUp {
            passkey: Some(rp::PasskeyProof {
                rp: &rp,
                ceremony: &step_up.ceremony,
                assertion: &assertion,
            }),
            ..no_proof()
        },
    )
    .await
    .expect("fresh hwk session needs no password");
    age_root(&pool, fresh.session_id, "11 minutes").await;
    refused(passkey::begin_registration(&pool, SCOPE, &rp, &fresh.token, no_proof()).await);

    // A TOTP-enrolled password member needs the password and a current code.
    let session = issue(&pool).await;
    let totp = TotpKey::new(&[7; 32]).expect("key");
    let (seed, step, _) = super::oidc::enroll_through_api(&pool, &session.token, &totp).await;
    assert_matches!(
        passkey::begin_registration(
            &pool,
            SCOPE,
            &rp,
            &session.token,
            rp::StepUp { code: Some("123456"), ..password() }
        )
        .await
        .err(),
        Some(Error::MfaSecretUnreadable)
    );
    refused(
        passkey::begin_registration(&pool, SCOPE, &rp, &session.token, with_code(None, &totp))
            .await,
    );
    assert_eq!(mfa_failures(&pool, USER).await, Some(1), "a missing code is a failure");
    let code = super::mfa::totp(&seed, step + 1);
    let begun = passkey::begin_registration(
        &pool,
        SCOPE,
        &rp,
        &session.token,
        with_code(Some(&code), &totp),
    )
    .await
    .expect("password and code");
    assert_eq!(mfa_failures(&pool, USER).await, None, "a proof clears the budget");
    let attestation = Device::new().register(&begun.options);
    let (_, codes) = finish(&pool, &session.token, &begun.ceremony, &attestation, "after totp")
        .await
        .expect("finish");
    assert!(codes.0.is_empty(), "TOTP already issued the codes");
    assert_eq!(active_recovery_codes(&pool, USER).await, 10);
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn discoverable_passkey_login_issues_an_hwk_session_and_requires_verification() {
    let (pool, schema) = seeded_database("pklogin").await;
    let member = issue(&pool).await;
    let mut device = Device::new();
    let key = register(&pool, &member.token, &mut device, password()).await;
    let rp = relying_party();

    // Without user verification: refused, and the ceremony is spent.
    let begun = passkey::begin_login(&pool, SCOPE, &rp).await.expect("begin");
    assert_eq!(begun.options["publicKey"]["userVerification"], "required");
    assert!(begun.options["publicKey"]["allowCredentials"].as_array().is_none_or(Vec::is_empty));
    let unverified = device.sign(&begun.options, Some((&key.credential, USER)), false);
    let sessions = count(&pool, "SELECT count(*) FROM sessions").await;
    refused(passkey::finish_login(&pool, SCOPE, &rp, ttl(), &begun.ceremony, unverified).await);
    assert_eq!(count(&pool, "SELECT count(*) FROM sessions").await, sessions);
    let verified = device.sign(&begun.options, Some((&key.credential, USER)), true);
    refused(passkey::finish_login(&pool, SCOPE, &rp, ttl(), &begun.ceremony, verified).await);

    let session = login(&pool, &mut device, &key, USER, true).await.expect("passkey login");
    assert_eq!(session.user_id, USER);
    assert!(session.identity_verified);
    let (amr, credential, state) = session_row(&pool, session.session_id).await;
    assert_eq!((amr, credential, state.as_str()), (vec!["hwk".to_owned()], key.id, "Issued"));
    load_session(&pool, &session.token).await.expect("live session");
    let (counter, used): (i64, bool) = sqlx::query_as(
        "SELECT sign_count, last_used_at IS NOT NULL FROM credentials WHERE id = $1",
    )
    .bind(key.id)
    .fetch_one(&pool)
    .await
    .expect("counter");
    assert!(counter > 0 && used, "{counter}");
    assert_eq!(event_count(&pool, "PasskeyLogin").await, 1);

    // A credential the server never stored.
    let mut stranger = Device::new();
    let begun = passkey::begin_registration(
        &pool,
        SCOPE,
        &rp,
        &member.token,
        rp::StepUp { code: Some(&key.codes[0]), ..password() },
    )
    .await
    .expect("begin");
    let unfinished = stranger.register(&begun.options);
    let unknown = Registered {
        id: Uuid::nil(),
        credential: unfinished["id"].as_str().expect("id").to_owned(),
        codes: Vec::new(),
    };
    refused(login(&pool, &mut stranger, &unknown, USER, true).await);
    // A real credential claiming another user's handle.
    let (other, _) = second_member(&pool).await;
    refused(login(&pool, &mut device, &key, other, true).await);
    // Malformed ceremony handles and assertions.
    refused(passkey::finish_login(&pool, SCOPE, &rp, ttl(), "not-a-ceremony", json!({})).await);
    let begun = passkey::begin_login(&pool, SCOPE, &rp).await.expect("begin");
    refused(
        passkey::finish_login(&pool, SCOPE, &rp, ttl(), &begun.ceremony, json!({"id": 1})).await,
    );
    assert_eq!(event_count(&pool, "PasskeyLogin").await, 1);
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn passkey_counter_regression_is_refused_and_recorded() {
    let (pool, schema) = seeded_database("pkcounter").await;
    let member = issue(&pool).await;
    let mut device = Device::new();
    let key = register(&pool, &member.token, &mut device, password()).await;
    let mut clone = device.clone();
    login(&pool, &mut device, &key, USER, true).await.expect("first");
    login(&pool, &mut device, &key, USER, true).await.expect("second");
    let stored = |pool: PgPool| async move {
        sqlx::query_scalar::<_, i64>("SELECT sign_count FROM credentials WHERE kind = 'webauthn'")
            .fetch_one(&pool)
            .await
            .expect("counter")
    };
    let before = stored(pool.clone()).await;
    assert!(before >= 2, "{before}");

    // The clone signs with a counter the original already passed.
    let sessions = count(&pool, "SELECT count(*) FROM sessions").await;
    refused(login(&pool, &mut clone, &key, USER, true).await);
    assert_eq!(event_count(&pool, "PasskeyCounterRegression").await, 1);
    assert_eq!(count(&pool, "SELECT count(*) FROM sessions").await, sessions);
    assert_eq!(stored(pool.clone()).await, before, "a regression does not move the counter");
    let (subject, user): (Uuid, Uuid) = sqlx::query_as(
        "SELECT subject_id, user_id FROM events WHERE event_type = 'PasskeyCounterRegression'",
    )
    .fetch_one(&pool)
    .await
    .expect("event");
    assert_eq!((subject, user), (key.id, USER));

    // The stored counter is authoritative even when the serialized key lags.
    sqlx::query("UPDATE credentials SET sign_count = 1000 WHERE id = $1")
        .bind(key.id)
        .execute(&pool)
        .await
        .expect("advance stored counter");
    refused(login(&pool, &mut device, &key, USER, true).await);
    assert_eq!(event_count(&pool, "PasskeyCounterRegression").await, 2);
    assert_eq!(count(&pool, "SELECT count(*) FROM sessions").await, sessions);
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn one_authenticator_credential_belongs_to_one_member() {
    let (pool, schema) = seeded_database("pkunique").await;
    let (other, theirs) = second_member(&pool).await;
    let member = issue(&pool).await;
    let rp = relying_party();
    // The other member's ceremony produces a credential id; plant it on the
    // seeded member first, as if that member had registered it already.
    let begun = passkey::begin_registration(&pool, SCOPE, &rp, &theirs.token, password())
        .await
        .expect("begin");
    let mut device = Device::new();
    let attestation = device.register(&begun.options);
    let raw = Base64UrlUnpadded::decode_vec(attestation["id"].as_str().expect("id")).expect("raw");
    let mut planted = Device::new();
    let owner = register(&pool, &member.token, &mut planted, password()).await;
    sqlx::query("UPDATE credentials SET webauthn_id = $2 WHERE id = $1")
        .bind(owner.id)
        .bind(&raw)
        .execute(&pool)
        .await
        .expect("plant credential id");
    let identities = count(&pool, "SELECT count(*) FROM identities").await;
    refused(finish(&pool, &theirs.token, &begun.ceremony, &attestation, "dup").await);
    let theirs_now: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM credentials WHERE user_id = $1 AND kind = 'webauthn'",
    )
    .bind(other)
    .fetch_one(&pool)
    .await
    .expect("keys");
    assert_eq!(theirs_now, 0);
    assert_eq!(
        count(&pool, "SELECT count(*) FROM identities").await,
        identities,
        "no orphan identity"
    );
    assert_eq!(event_count(&pool, "PasskeyRegistered").await, 1);
    // The index holds for revoked rows too: the id is never reused.
    sqlx::query("UPDATE credentials SET state = 'Revoked' WHERE id = $1")
        .bind(owner.id)
        .execute(&pool)
        .await
        .expect("revoke");
    let copy = sqlx::query(
        "INSERT INTO credentials (user_id, identity_id, kind, state, secret_hash, passkey,
             webauthn_id, sign_count, backup_eligible, backup_state, label)
         SELECT $2, identity_id, kind, 'Active', '', passkey, webauthn_id, 0, false, false, 'copy'
         FROM credentials WHERE id = $1",
    )
    .bind(owner.id)
    .bind(other)
    .execute(&pool)
    .await;
    let error = copy.expect_err("duplicate credential id");
    assert_eq!(
        error.as_database_error().and_then(|e| e.constraint()),
        Some("credentials_webauthn_id_idx")
    );
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn passkey_login_refuses_inactive_layers() {
    let (pool, schema) = seeded_database("pklayers").await;
    let member = issue(&pool).await;
    let mut device = Device::new();
    let key = register(&pool, &member.token, &mut device, password()).await;
    let rp = relying_party();
    let toggle = |sql: &'static str| {
        let pool = &pool;
        async move { sqlx::query(sql).bind(USER).execute(pool).await.expect(sql) }
    };
    for (deny, restore) in [
        (
            "UPDATE accounts SET state = 'Suspended' WHERE user_id = $1",
            "UPDATE accounts SET state = 'Active' WHERE user_id = $1",
        ),
        (
            "UPDATE app_grants SET state = 'Revoked' WHERE user_id = $1",
            "UPDATE app_grants SET state = 'Granted' WHERE user_id = $1",
        ),
        (
            "UPDATE apps SET state = 'Disabled' WHERE $1::uuid IS NOT NULL",
            "UPDATE apps SET state = 'Active' WHERE $1::uuid IS NOT NULL",
        ),
        (
            "UPDATE identities SET state = 'Disabled' WHERE user_id = $1 AND kind = 'webauthn'",
            "UPDATE identities SET state = 'Verified' WHERE user_id = $1 AND kind = 'webauthn'",
        ),
        (
            "UPDATE credentials SET state = 'Revoked' WHERE user_id = $1 AND kind = 'webauthn'",
            "UPDATE credentials SET state = 'Active' WHERE user_id = $1 AND kind = 'webauthn'",
        ),
    ] {
        // Started while everything was active; the layer changes mid-ceremony.
        let begun = passkey::begin_login(&pool, SCOPE, &rp).await.expect("begin");
        let assertion = device.sign(&begun.options, Some((&key.credential, USER)), true);
        toggle(deny).await;
        let sessions = count(&pool, "SELECT count(*) FROM sessions").await;
        refused(passkey::finish_login(&pool, SCOPE, &rp, ttl(), &begun.ceremony, assertion).await);
        assert_eq!(count(&pool, "SELECT count(*) FROM sessions").await, sessions, "{deny}");
        if deny.starts_with("UPDATE apps") {
            refused(passkey::begin_login(&pool, SCOPE, &rp).await);
        }
        toggle(restore).await;
        login(&pool, &mut device, &key, USER, true).await.expect(restore);
    }
    assert_eq!(event_count(&pool, "PasskeyLogin").await, 5);
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn passkey_second_factor_completes_password_logins_of_its_member_only() {
    let (pool, schema) = seeded_database("pkfactor").await;
    let member = issue(&pool).await;
    let mut device = Device::new();
    let key = register(&pool, &member.token, &mut device, password()).await;
    let (other, theirs) = second_member(&pool).await;
    let mut foreign = Device::new();
    let foreign_key = register(&pool, &theirs.token, &mut foreign, password()).await;
    let rp = relying_party();
    let policy: LoginPolicy = ttl().into();

    // Password, then passkey: {pwd, hwk}, bound to the password credential.
    let challenge = mfa_challenge(&pool, "user@example.com").await;
    let sessions = count(&pool, "SELECT count(*) FROM sessions").await;
    let begun = begin_passkey_factor(&pool, SCOPE, policy, challenge.expose(), &rp)
        .await
        .expect("begin factor");
    let allowed: Vec<&str> = begun.options["publicKey"]["allowCredentials"]
        .as_array()
        .expect("allow list")
        .iter()
        .map(|c| c["id"].as_str().expect("id"))
        .collect();
    assert_eq!(allowed, [key.credential.as_str()], "only this member's passkeys");
    // The other member's passkey cannot answer this member's challenge.
    let wrong = foreign.sign(&begun.options, Some((&foreign_key.credential, other)), true);
    refused(redeem(&pool, &challenge, &begun.ceremony, &wrong).await);
    assert_eq!(mfa_failures(&pool, USER).await, Some(1), "a foreign passkey spends the budget");
    // Nor can a ceremony begun for the other member's own challenge.
    let their_challenge = mfa_challenge(&pool, OTHER).await;
    let their_ceremony = begin_passkey_factor(&pool, SCOPE, policy, their_challenge.expose(), &rp)
        .await
        .expect("their factor");
    let their_assertion = foreign.sign(&their_ceremony.options, None, true);
    refused(redeem(&pool, &challenge, &their_ceremony.ceremony, &their_assertion).await);
    assert_eq!(mfa_failures(&pool, USER).await, Some(2));
    // Nor a ceremony this member began under a different challenge of theirs.
    let sibling = mfa_challenge(&pool, "user@example.com").await;
    let sibling_ceremony = begin_passkey_factor(&pool, SCOPE, policy, sibling.expose(), &rp)
        .await
        .expect("sibling factor");
    let sibling_assertion = device.sign(&sibling_ceremony.options, None, true);
    refused(redeem(&pool, &challenge, &sibling_ceremony.ceremony, &sibling_assertion).await);
    assert_eq!(mfa_failures(&pool, USER).await, Some(3));
    // Unverified: refused and counted.
    let begun = begin_passkey_factor(&pool, SCOPE, policy, challenge.expose(), &rp)
        .await
        .expect("begin again");
    let unverified = device.sign(&begun.options, None, false);
    refused(redeem(&pool, &challenge, &begun.ceremony, &unverified).await);
    assert_eq!(mfa_failures(&pool, USER).await, Some(4));
    assert_eq!(count(&pool, "SELECT count(*) FROM sessions").await, sessions);

    let begun = begin_passkey_factor(&pool, SCOPE, policy, challenge.expose(), &rp)
        .await
        .expect("begin once more");
    let assertion = device.sign(&begun.options, None, true);
    let login =
        redeem(&pool, &challenge, &begun.ceremony, &assertion).await.expect("passkey factor");
    assert_eq!(login.user_id, USER);
    assert_eq!(mfa_failures(&pool, USER).await, None, "success clears the budget");
    let (password_credential, _) = seeded_binding(&pool).await;
    let (amr, credential, _) = session_row(&pool, login.session_id).await;
    assert_eq!((amr, credential), (vec!["pwd".to_owned(), "hwk".to_owned()], password_credential));
    let factor: Option<Uuid> =
        sqlx::query_scalar("SELECT factor_credential_id FROM sessions WHERE id = $1")
            .bind(login.session_id)
            .fetch_one(&pool)
            .await
            .expect("factor credential");
    assert_eq!(factor, Some(key.id), "revoking the passkey must find this session");
    assert_eq!(event_count(&pool, "PasskeyUsedAsFactor").await, 1);
    // The redeemed challenge and its ceremony are spent.
    refused(redeem(&pool, &challenge, &begun.ceremony, &assertion).await);
    refused(begin_passkey_factor(&pool, SCOPE, policy, challenge.expose(), &rp).await);

    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn passkey_second_factor_completes_federated_logins_and_keeps_recovery_codes() {
    let (pool, schema) = seeded_database("pkfactorfed").await;
    let member = issue(&pool).await;
    let identity = rp::link(
        &pool,
        SCOPE,
        &member.token,
        &super::oidc::assertion_for("member", "link"),
        password(),
    )
    .await
    .expect("link before the passkey");
    let mut device = Device::new();
    let key = register(&pool, &member.token, &mut device, password()).await;
    let rp = relying_party();
    let policy: LoginPolicy = ttl().into();

    refused(
        rp::link(
            &pool,
            SCOPE,
            &member.token,
            &super::oidc::assertion_for("another", "link"),
            password(),
        )
        .await,
    );
    assert!(factor::remove_with_proof(&pool, &member.token, SCOPE, password()).await.is_err());

    // Federated, then passkey: {fed, hwk}.
    let PasswordLogin::MfaRequired(challenge) = rp::federated_login(
        &pool,
        SCOPE,
        ttl(),
        &super::oidc::assertion_for("member", "login"),
        &super::oidc::provider(false),
    )
    .await
    .expect("federated") else {
        panic!("a member with a passkey got a federated session without MFA")
    };
    let begun = begin_passkey_factor(&pool, SCOPE, policy, challenge.expose(), &rp)
        .await
        .expect("begin federated factor");
    let assertion = device.sign(&begun.options, None, true);
    let login = redeem(&pool, &challenge, &begun.ceremony, &assertion)
        .await
        .expect("federated passkey factor");
    let (amr, credential, _) = session_row(&pool, login.session_id).await;
    let federated: Uuid = sqlx::query_scalar("SELECT id FROM credentials WHERE identity_id = $1")
        .bind(identity)
        .fetch_one(&pool)
        .await
        .expect("federated credential");
    assert_eq!((amr, credential), (vec!["fed".to_owned(), "hwk".to_owned()], federated));

    // A passkey-only second factor still accepts a recovery code without a TOTP key.
    let challenge = mfa_challenge(&pool, "user@example.com").await;
    let login =
        redeem_mfa_code(&pool, Some(SCOPE), policy, None, challenge.expose(), &key.codes[0])
            .await
            .expect("recovery code");
    assert_eq!(session_row(&pool, login.session_id).await.0, ["pwd", "recovery"]);
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn passkey_factor_failures_lock_the_member_until_a_proof() {
    let (pool, schema) = seeded_database("pklock").await;
    let member = issue(&pool).await;
    let mut device = Device::new();
    register(&pool, &member.token, &mut device, password()).await;
    let rp = relying_party();
    let policy: LoginPolicy = ttl().into();
    let challenge = mfa_challenge(&pool, "user@example.com").await;
    // A garbage ceremony handle and a garbage assertion both count.
    let begun =
        begin_passkey_factor(&pool, SCOPE, policy, challenge.expose(), &rp).await.expect("begin");
    refused(redeem(&pool, &challenge, "nope", &json!({})).await);
    assert_eq!(mfa_failures(&pool, USER).await, Some(1));
    refused(redeem(&pool, &challenge, &begun.ceremony, &json!({"x": 1})).await);
    assert_eq!(mfa_failures(&pool, USER).await, Some(2));
    // Locked: a valid assertion begun before the lock is refused and not
    // counted, and no new ceremony starts while the lock holds.
    let challenge = mfa_challenge(&pool, "user@example.com").await;
    let begun = begin_passkey_factor(&pool, SCOPE, policy, challenge.expose(), &rp)
        .await
        .expect("begin before the lock");
    let assertion = device.sign(&begun.options, None, true);
    sqlx::query(
        "UPDATE mfa_login_locks SET failures = 10,
             expires_at = clock_timestamp() + interval '5 minutes' WHERE user_id = $1",
    )
    .bind(USER)
    .execute(&pool)
    .await
    .expect("lock");
    refused(redeem(&pool, &challenge, &begun.ceremony, &assertion).await);
    refused(begin_passkey_factor(&pool, SCOPE, policy, challenge.expose(), &rp).await);
    assert_eq!(mfa_failures(&pool, USER).await, Some(10));
    assert_eq!(event_count(&pool, "PasskeyUsedAsFactor").await, 0);
    sqlx::query("UPDATE mfa_login_locks SET failures = 9 WHERE user_id = $1")
        .bind(USER)
        .execute(&pool)
        .await
        .expect("unlock");
    // The refused-while-locked assertion was not burned.
    redeem(&pool, &challenge, &begun.ceremony, &assertion).await.expect("factor");
    assert_eq!(mfa_failures(&pool, USER).await, None);
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn recovery_codes_follow_the_first_and_last_second_factor() {
    let (pool, schema) = seeded_database("pkrecovery").await;
    let member = issue(&pool).await;
    let totp = TotpKey::new(&[7; 32]).expect("key");

    // Passkey first: codes. TOTP second: none, and the old ones stand.
    let mut device = Device::new();
    let key = register(&pool, &member.token, &mut device, password()).await;
    assert_eq!(key.codes.len(), 10);
    let (seed, step, codes) = super::oidc::enroll_through_api(&pool, &member.token, &totp).await;
    assert!(codes.is_empty(), "TOTP after a passkey must not regenerate codes");
    assert_eq!(active_recovery_codes(&pool, USER).await, 10);

    // Removing TOTP while the passkey remains keeps the codes.
    let code = super::mfa::totp(&seed, step + 1);
    factor::remove_with_proof(&pool, &member.token, SCOPE, with_code(Some(&code), &totp))
        .await
        .expect("remove TOTP");
    assert_eq!(active_recovery_codes(&pool, USER).await, 10, "the passkey still needs them");

    // Removing the last factor retires them.
    passkey::remove(
        &pool,
        SCOPE,
        &member.token,
        key.id,
        rp::StepUp { code: Some(&key.codes[0]), ..password() },
    )
    .await
    .expect("remove");
    assert_eq!(active_recovery_codes(&pool, USER).await, 0);
    // A password login now needs no second factor.
    assert_matches!(
        start_login(&pool, password_request("user@example.com"), ttl()).await,
        Ok(PasswordLogin::Session(_))
    );

    // TOTP first, then a passkey: still one set; removing the passkey leaves TOTP's.
    let (seed, step, codes) = super::oidc::enroll_through_api(&pool, &member.token, &totp).await;
    assert_eq!(codes.len(), 10);
    let code = super::mfa::totp(&seed, step + 1);
    let key =
        register(&pool, &member.token, &mut Device::new(), with_code(Some(&code), &totp)).await;
    assert_eq!(key.codes, Vec::<String>::new());
    // One step window: rewind the replay guard instead of waiting thirty seconds.
    sqlx::query("UPDATE credentials SET last_used_step = $2 WHERE user_id = $1 AND kind = 'totp' AND state = 'Active'")
        .bind(USER)
        .bind(step)
        .execute(&pool)
        .await
        .expect("rewind step");
    passkey::remove(&pool, SCOPE, &member.token, key.id, with_code(Some(&code), &totp))
        .await
        .expect("remove passkey");
    assert_eq!(active_recovery_codes(&pool, USER).await, 10, "TOTP still needs them");
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn passkey_removal_needs_step_up_and_revokes_only_its_sessions() {
    let (pool, schema) = seeded_database("pkremove").await;
    let member = issue(&pool).await;
    let mut device = Device::new();
    let key = register(&pool, &member.token, &mut device, password()).await;
    let hwk = login(&pool, &mut device, &key, USER, true).await.expect("passkey session");
    let (other, theirs) = second_member(&pool).await;

    for supplied in [None, Some("incorrect")] {
        let proof = rp::StepUp { password: supplied, code: None, key: None, passkey: None };
        refused(passkey::remove(&pool, SCOPE, &member.token, key.id, proof).await);
    }
    // Even a fresh passkey session must re-enter the password the member has.
    refused(passkey::remove(&pool, SCOPE, &hwk.token, key.id, no_proof()).await);
    // Another member cannot remove it, even with their own valid proof.
    refused(passkey::remove(&pool, SCOPE, &theirs.token, key.id, password()).await);
    assert_eq!(event_count(&pool, "PasskeyRemoved").await, 0);

    refused(passkey::remove(&pool, SCOPE, &member.token, key.id, password()).await);
    let rp = relying_party();
    let begun = passkey::begin_step_up(&pool, SCOPE, &rp, &member.token).await.expect("step-up");
    let assertion = device.sign(&begun.options, None, true);
    passkey::remove(
        &pool,
        SCOPE,
        &member.token,
        key.id,
        rp::StepUp {
            passkey: Some(rp::PasskeyProof {
                rp: &rp,
                ceremony: &begun.ceremony,
                assertion: &assertion,
            }),
            ..password()
        },
    )
    .await
    .expect("remove");
    let (state, raw): (String, Option<Vec<u8>>) =
        sqlx::query_as("SELECT state, webauthn_id FROM credentials WHERE id = $1")
            .bind(key.id)
            .fetch_one(&pool)
            .await
            .expect("credential");
    assert_eq!(state, "Revoked");
    assert!(raw.is_some(), "the credential id stays reserved");
    assert!(load_session(&pool, &hwk.token).await.is_err(), "its session is revoked");
    assert_eq!(session_row(&pool, hwk.session_id).await.2, "Revoked");
    assert_eq!(session_row(&pool, member.session_id).await.2, "Issued");
    load_session(&pool, &member.token).await.expect("the password session stays");
    load_session(&pool, &theirs.token).await.expect("other members are untouched");
    let removed: (Uuid, Uuid) = sqlx::query_as(
        "SELECT subject_id, user_id FROM events WHERE event_type = 'PasskeyRemoved'",
    )
    .fetch_one(&pool)
    .await
    .expect("removal event");
    assert_eq!(removed, (key.id, USER));
    let revoked: Vec<Uuid> = sqlx::query_scalar(
        "SELECT subject_id FROM events WHERE event_type = 'Revoke' AND user_id = $1",
    )
    .bind(USER)
    .fetch_all(&pool)
    .await
    .expect("revoke events");
    assert_eq!(revoked, [hwk.session_id]);
    refused(passkey::remove(&pool, SCOPE, &member.token, key.id, password()).await);
    refused(login(&pool, &mut device, &key, USER, true).await);
    let _ = other;
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn the_last_primary_login_cannot_be_removed() {
    let (pool, schema) = seeded_database("pklast").await;
    let member = federated_member(&pool, "passkey-only").await;
    let mut device = Device::new();
    let first = register(&pool, &member.token, &mut device, no_proof()).await;
    // The passkey is a primary login, so the OIDC link may go.
    let link: Uuid = sqlx::query_scalar(
        "SELECT identity_id FROM credentials WHERE user_id = $1 AND kind = 'federated'",
    )
    .bind(member.user_id)
    .fetch_one(&pool)
    .await
    .expect("link");
    refused(rp::unlink(&pool, SCOPE, &member.token, link, no_proof()).await);
    rp::unlink(
        &pool,
        SCOPE,
        &member.token,
        link,
        rp::StepUp { code: Some(&first.codes[0]), ..no_proof() },
    )
    .await
    .expect("unlink");
    assert!(load_session(&pool, &member.token).await.is_err(), "the federated session ended");

    let session = login(&pool, &mut device, &first, member.user_id, true).await.expect("login");
    refused(
        passkey::remove(
            &pool,
            SCOPE,
            &session.token,
            first.id,
            rp::StepUp { code: Some(&first.codes[1]), ..no_proof() },
        )
        .await,
    );
    let state: String = sqlx::query_scalar("SELECT state FROM credentials WHERE id = $1")
        .bind(first.id)
        .fetch_one(&pool)
        .await
        .expect("state");
    assert_eq!(state, "Active");
    assert_eq!(event_count(&pool, "PasskeyRemoved").await, 0);

    let mut spare = Device::new();
    let second = register(
        &pool,
        &session.token,
        &mut spare,
        rp::StepUp { code: Some(&first.codes[4]), ..no_proof() },
    )
    .await;
    let other_session =
        login(&pool, &mut spare, &second, member.user_id, true).await.expect("spare login");
    passkey::remove(
        &pool,
        SCOPE,
        &other_session.token,
        first.id,
        rp::StepUp { code: Some(&first.codes[2]), ..no_proof() },
    )
    .await
    .expect("another passkey remains");
    assert!(load_session(&pool, &session.token).await.is_err());
    load_session(&pool, &other_session.token).await.expect("kept");
    refused(
        passkey::remove(
            &pool,
            SCOPE,
            &other_session.token,
            second.id,
            rp::StepUp { code: Some(&first.codes[3]), ..no_proof() },
        )
        .await,
    );
    // A stale passwordless session cannot act at all.
    age_root(&pool, other_session.session_id, "11 minutes").await;
    refused(
        passkey::begin_registration(
            &pool,
            SCOPE,
            &relying_party(),
            &other_session.token,
            no_proof(),
        )
        .await,
    );
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn expired_ceremonies_are_pruned_in_bounded_batches() {
    let (pool, schema) = seeded_database("pkprune").await;
    let member = issue(&pool).await;
    let rp = relying_party();
    for _ in 0..4 {
        passkey::begin_login(&pool, SCOPE, &rp).await.expect("begin login");
    }
    passkey::begin_registration(&pool, SCOPE, &rp, &member.token, password())
        .await
        .expect("begin registration");
    sqlx::query("UPDATE tokens SET expires_at = clock_timestamp() - interval '1 second'")
        .execute(&pool)
        .await
        .expect("expire");
    // Live ceremonies and a recently expired verification link are not due.
    passkey::begin_registration(&pool, SCOPE, &rp, &member.token, password())
        .await
        .expect("live registration");
    let (_, identity) = seeded_binding(&pool).await;
    sqlx::query(
        "INSERT INTO tokens (user_id, org_id, app_id, identity_id, kind, state, token_digest,
                             expires_at)
         VALUES ($1, $2, $3, $4, 'verification', 'Issued', sha256('v'::bytea),
                 clock_timestamp() - interval '1 second')",
    )
    .bind(USER)
    .bind(ORG)
    .bind(APP)
    .bind(identity)
    .execute(&pool)
    .await
    .expect("expired link");
    let ceremonies = |pool: PgPool| async move {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM tokens
             WHERE kind IN ('webauthn_registration', 'webauthn_authentication')",
        )
        .fetch_one(&pool)
        .await
        .expect("ceremonies")
    };
    assert_eq!(ceremonies(pool.clone()).await, 6);
    let retention = strongroom_core::config::RetentionConfig::default();
    let prune = |pool: PgPool| async move {
        strongroom_core::db::prune::prune(
            &pool,
            retention,
            &strongroom_core::db::prune::DelegationRetention::default(),
            2,
        )
        .await
        .expect("prune")
        .tokens
    };
    assert_eq!(prune(pool.clone()).await, 2);
    assert_eq!(prune(pool.clone()).await, 2);
    assert_eq!(prune(pool.clone()).await, 1);
    assert_eq!(prune(pool.clone()).await, 0);
    assert_eq!(ceremonies(pool.clone()).await, 1, "the live ceremony stays");
    assert_eq!(
        count(&pool, "SELECT count(*) FROM tokens WHERE kind = 'verification'").await,
        1,
        "other links keep their retention window"
    );

    // Beginning a login also clears expired anonymous ceremonies of its app.
    for _ in 0..3 {
        passkey::begin_login(&pool, SCOPE, &rp).await.expect("begin login");
    }
    sqlx::query(
        "UPDATE tokens SET expires_at = clock_timestamp() - interval '1 second'
         WHERE kind = 'webauthn_authentication'",
    )
    .execute(&pool)
    .await
    .expect("expire");
    passkey::begin_login(&pool, SCOPE, &rp).await.expect("begin login");
    assert_eq!(
        count(&pool, "SELECT count(*) FROM tokens WHERE kind = 'webauthn_authentication'").await,
        1
    );
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn a_cloned_authenticator_cannot_pass_the_second_factor() {
    let (pool, schema) = seeded_database("pkfactorclone").await;
    let member = issue(&pool).await;
    let mut device = Device::new();
    let key = register(&pool, &member.token, &mut device, password()).await;
    let mut clone = device.clone();
    let rp = relying_party();
    let policy: LoginPolicy = ttl().into();
    let factor_login = |device: &mut Device| {
        let (pool, rp) = (&pool, &rp);
        let mut device = device.clone();
        async move {
            let challenge = mfa_challenge(pool, "user@example.com").await;
            let begun = begin_passkey_factor(pool, SCOPE, policy, challenge.expose(), rp)
                .await
                .expect("begin");
            let assertion = device.sign(&begun.options, None, true);
            let result = redeem_passkey_factor(
                pool,
                SCOPE,
                policy,
                challenge.expose(),
                rp,
                &begun.ceremony,
                &assertion,
            )
            .await;
            (result, device)
        }
    };
    let (first, advanced) = factor_login(&mut device).await;
    first.expect("original authenticator");
    let (second, advanced) = factor_login(&mut advanced.clone()).await;
    second.expect("original authenticator again");
    // The clone still holds the counter the original had at registration.
    let (cloned, _) = factor_login(&mut clone).await;
    refused(cloned);
    assert_eq!(event_count(&pool, "PasskeyCounterRegression").await, 1);
    assert_eq!(mfa_failures(&pool, USER).await, Some(1), "a regression is a failed proof");
    let subject: Uuid = sqlx::query_scalar(
        "SELECT subject_id FROM events WHERE event_type = 'PasskeyCounterRegression'",
    )
    .fetch_one(&pool)
    .await
    .expect("event");
    assert_eq!(subject, key.id);
    // The stored counter is authoritative here too, not only the serialized key.
    sqlx::query("UPDATE credentials SET sign_count = 1000 WHERE id = $1")
        .bind(key.id)
        .execute(&pool)
        .await
        .expect("advance stored counter");
    let (drifted, _) = factor_login(&mut advanced.clone()).await;
    refused(drifted);
    assert_eq!(event_count(&pool, "PasskeyCounterRegression").await, 2);
    assert_eq!(event_count(&pool, "PasskeyUsedAsFactor").await, 2);
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn racing_finishes_of_one_ceremony_issue_one_session() {
    let (pool, schema) = seeded_database("pkrace").await;
    let member = issue(&pool).await;
    let mut device = Device::new();
    let key = register(&pool, &member.token, &mut device, password()).await;
    let rp = relying_party();
    let sessions = count(&pool, "SELECT count(*) FROM sessions").await;
    let begun = passkey::begin_login(&pool, SCOPE, &rp).await.expect("begin");
    let assertion = device.sign(&begun.options, Some((&key.credential, USER)), true);
    let finish =
        || passkey::finish_login(&pool, SCOPE, &rp, ttl(), &begun.ceremony, assertion.clone());
    let (a, b) = tokio::join!(finish(), finish());
    assert_eq!(usize::from(a.is_ok()) + usize::from(b.is_ok()), 1, "{a:?} {b:?}");
    assert_eq!(count(&pool, "SELECT count(*) FROM sessions").await, sessions + 1);
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn anonymous_login_does_not_serialize_on_the_app_or_retain_finished_ceremonies() {
    let (pool, schema) = seeded_database("pkcap").await;
    let rp = relying_party();
    let mut lock = pool.begin().await.expect("transaction");
    sqlx::query("SELECT id FROM apps WHERE id = $1 FOR NO KEY UPDATE")
        .bind(APP)
        .execute(&mut *lock)
        .await
        .expect("app lock");
    let begun = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        passkey::begin_login(&pool, SCOPE, &rp),
    )
    .await
    .expect("begin does not wait on the app lock")
    .expect("begin");
    lock.rollback().await.expect("release app lock");
    refused(passkey::finish_login(&pool, SCOPE, &rp, ttl(), &begun.ceremony, json!({})).await);
    assert_eq!(
        count(&pool, "SELECT count(*) FROM tokens WHERE kind = 'webauthn_authentication'").await,
        0
    );
    cleanup(&pool, &schema).await;
}

/// The relying party library enforces user verification from the ceremony's
/// policy and from the credential's registration history. Relaxing both in
/// storage leaves the kernel's own check as the only guard, which must hold.
#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn the_kernel_requires_user_verification_even_when_the_library_would_not() {
    let (pool, schema) = seeded_database("pkuvguard").await;
    let member = issue(&pool).await;
    let mut device = Device::new();
    let key = register(&pool, &member.token, &mut device, password()).await;
    let rp = relying_party();
    sqlx::query(
        "UPDATE credentials SET passkey = jsonb_set(jsonb_set(passkey,
             '{cred,registration_policy}', '\"preferred\"'), '{cred,user_verified}', 'false')
         WHERE id = $1",
    )
    .bind(key.id)
    .execute(&pool)
    .await
    .expect("relax credential policy");
    let relax_ceremony = |pool: PgPool| async move {
        let relaxed = sqlx::query(
            "UPDATE tokens SET ceremony_state =
                 jsonb_set(ceremony_state, '{ast,policy}', '\"preferred\"')
             WHERE state = 'Issued' AND ceremony_state ? 'ast'",
        )
        .execute(&pool)
        .await
        .expect("relax ceremony policy");
        assert_eq!(relaxed.rows_affected(), 1);
    };

    let begun = passkey::begin_login(&pool, SCOPE, &rp).await.expect("begin");
    relax_ceremony(pool.clone()).await;
    let unverified = device.sign(&begun.options, Some((&key.credential, USER)), false);
    refused(passkey::finish_login(&pool, SCOPE, &rp, ttl(), &begun.ceremony, unverified).await);
    assert_eq!(event_count(&pool, "PasskeyLogin").await, 0);

    // The same for the second factor.
    let policy: LoginPolicy = ttl().into();
    let challenge = mfa_challenge(&pool, "user@example.com").await;
    let begun = begin_passkey_factor(&pool, SCOPE, policy, challenge.expose(), &rp)
        .await
        .expect("begin factor");
    relax_ceremony(pool.clone()).await;
    let unverified = device.sign(&begun.options, None, false);
    refused(redeem(&pool, &challenge, &begun.ceremony, &unverified).await);
    assert_eq!(event_count(&pool, "PasskeyUsedAsFactor").await, 0);
    cleanup(&pool, &schema).await;
}

/// A passkey step-up: the ceremony begun for one session and the device's
/// user-verified answer to it.
struct StepUpProof {
    rp: Webauthn,
    ceremony: String,
    assertion: Value,
}

impl StepUpProof {
    async fn new(pool: &PgPool, session: &SessionToken, device: &mut Device) -> Self {
        Self::signed(pool, session, device, true).await
    }

    async fn signed(
        pool: &PgPool,
        session: &SessionToken,
        device: &mut Device,
        verify: bool,
    ) -> Self {
        let rp = relying_party();
        let begun = passkey::begin_step_up(pool, SCOPE, &rp, session).await.expect("step-up");
        let assertion = device.sign(&begun.options, None, verify);
        Self { rp, ceremony: begun.ceremony.to_string(), assertion }
    }

    fn proof(&self) -> rp::StepUp<'_> {
        rp::StepUp {
            passkey: Some(rp::PasskeyProof {
                rp: &self.rp,
                ceremony: &self.ceremony,
                assertion: &self.assertion,
            }),
            ..no_proof()
        }
    }

    fn with_password(&self) -> rp::StepUp<'_> {
        rp::StepUp { password: Some("password123"), ..self.proof() }
    }
}

/// Begins a registration, the operation these step-up tests guard.
async fn begin_with(
    pool: &PgPool,
    token: &SessionToken,
    proof: rp::StepUp<'_>,
) -> Result<passkey::Ceremony, Error> {
    passkey::begin_registration(pool, SCOPE, &relying_party(), token, proof).await
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn refused_credential_change_still_spends_each_step_up_proof() {
    let (pool, schema) = seeded_database("pkburn").await;
    let member = issue(&pool).await;
    let key = TotpKey::new(&[7; 32]).expect("key");
    let (seed, step, codes) = super::oidc::enroll_through_api(&pool, &member.token, &key).await;
    let mut device = Device::new();
    register(&pool, &member.token, &mut device, with_code(Some(&codes[0]), &key)).await;
    let assertion = StepUpProof::new(&pool, &member.token, &mut device).await;
    let code = super::mfa::totp(&seed, step + 1);
    for (first, replay) in [
        (with_code(Some(&codes[1]), &key), with_code(Some(&codes[1]), &key)),
        (with_code(Some(&code), &key), with_code(Some(&code), &key)),
        (assertion.with_password(), assertion.with_password()),
    ] {
        refused(passkey::remove(&pool, SCOPE, &member.token, Uuid::nil(), first).await);
        refused(begin_with(&pool, &member.token, replay).await);
    }
    begin_with(&pool, &member.token, with_code(Some(&codes[2]), &key))
        .await
        .expect("fresh proof still works");
    cleanup(&pool, &schema).await;
}

async fn credential_state(pool: &PgPool, id: Uuid) -> String {
    sqlx::query_scalar("SELECT state FROM credentials WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("credential state")
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn a_passkey_only_member_proves_a_factor_for_every_credential_change() {
    let (pool, schema) = seeded_database("pkonly").await;
    let rp = relying_party();
    let member = federated_member(&pool, "passkey-only-proof").await;
    let user = member.user_id;
    let mut device = Device::new();
    let first = register(&pool, &member.token, &mut device, no_proof()).await;
    let federated: Uuid = sqlx::query_scalar(
        "SELECT identity_id FROM credentials WHERE user_id = $1 AND kind = 'federated'",
    )
    .bind(user)
    .fetch_one(&pool)
    .await
    .expect("federated identity");

    // Unlink: refused without a proof, then accepted with a step-up passkey.
    refused(rp::unlink(&pool, SCOPE, &member.token, federated, no_proof()).await);
    assert_eq!(mfa_failures(&pool, user).await, Some(1), "a missing proof counts");
    let step = StepUpProof::new(&pool, &member.token, &mut device).await;
    rp::unlink(&pool, SCOPE, &member.token, federated, step.proof()).await.expect("unlink");
    assert_eq!(mfa_failures(&pool, user).await, None, "a proof clears the budget");

    // Passkey-only now: a fresh passkey login is the only session.
    let session = login(&pool, &mut device, &first, user, true).await.expect("passkey login");
    let token = &session.token;
    let passkeys = || count(&pool, "SELECT count(*) FROM credentials WHERE kind = 'webauthn'");

    refused(passkey::begin_registration(&pool, SCOPE, &rp, token, no_proof()).await);
    let step = StepUpProof::new(&pool, token, &mut device).await;
    let begun = passkey::begin_registration(&pool, SCOPE, &rp, token, step.proof())
        .await
        .expect("register with a step-up");
    let mut spare = Device::new();
    let attestation = spare.register(&begun.options);
    let (second, codes) =
        finish(&pool, token, &begun.ceremony, &attestation, "spare").await.expect("finish");
    assert_eq!(codes.0.len(), 0, "a second passkey adds no recovery codes");
    assert_eq!(passkeys().await, 2);

    let proof = super::oidc::assertion_for("passkey-only-relink", "relink");
    refused(rp::link(&pool, SCOPE, token, &proof, no_proof()).await);
    let step = StepUpProof::new(&pool, token, &mut device).await;
    let linked = rp::link(&pool, SCOPE, token, &proof, step.proof()).await.expect("link");

    refused(rp::unlink(&pool, SCOPE, token, linked, no_proof()).await);
    let step = StepUpProof::new(&pool, token, &mut spare).await;
    rp::unlink(&pool, SCOPE, token, linked, step.proof()).await.expect("unlink with the spare");

    assert!(factor::remove_with_proof(&pool, token, SCOPE, no_proof()).await.is_err());
    let step = StepUpProof::new(&pool, token, &mut device).await;
    factor::remove_with_proof(&pool, token, SCOPE, step.proof()).await.expect("mfa remove");
    assert_eq!(active_recovery_codes(&pool, user).await, 10, "the passkeys still need them");

    refused(passkey::remove(&pool, SCOPE, token, second, no_proof()).await);
    assert_eq!(credential_state(&pool, second).await, "Active");
    let step = StepUpProof::new(&pool, token, &mut device).await;
    passkey::remove(&pool, SCOPE, token, second, step.proof()).await.expect("remove spare");
    assert_eq!(credential_state(&pool, second).await, "Revoked");
    // The last primary login stays, whatever the proof.
    let step = StepUpProof::new(&pool, token, &mut device).await;
    refused(passkey::remove(&pool, SCOPE, token, first.id, step.proof()).await);
    assert_eq!(credential_state(&pool, first.id).await, "Active");
    // Every refusal without a proof was counted; every proof cleared it.
    assert_eq!(mfa_failures(&pool, user).await, None);
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn a_step_up_ceremony_is_single_use_and_bound_to_its_session() {
    let (pool, schema) = seeded_database("pkstepbound").await;
    let rp = relying_party();
    let first = issue(&pool).await;
    let second = issue(&pool).await;
    let mut device = Device::new();
    register(&pool, &first.token, &mut device, password()).await;

    // The password alone no longer re-checks an enrolled member.
    refused(begin_with(&pool, &first.token, password()).await);
    // A ceremony of the first session does not serve the second, and is not spent by it.
    let step = StepUpProof::new(&pool, &first.token, &mut device).await;
    refused(begin_with(&pool, &second.token, step.with_password()).await);
    // Nor does it rescue a wrong password.
    refused(
        begin_with(&pool, &first.token, rp::StepUp { password: Some("nope"), ..step.proof() })
            .await,
    );
    begin_with(&pool, &first.token, step.with_password()).await.expect("its own session");
    // Spent at once, not merely guarded by the signature counter.
    let live: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM tokens WHERE step_up_session_id = $1 AND state = 'Issued'",
    )
    .bind(first.session_id)
    .fetch_one(&pool)
    .await
    .expect("live step-ups");
    assert_eq!(live, 0, "a used step-up ceremony is spent");
    refused(begin_with(&pool, &first.token, step.with_password()).await);

    // A newer step-up replaces the older one.
    let older = StepUpProof::new(&pool, &first.token, &mut device).await;
    let newer = StepUpProof::new(&pool, &first.token, &mut device).await;
    refused(begin_with(&pool, &first.token, older.with_password()).await);
    begin_with(&pool, &first.token, newer.with_password()).await.expect("newest ceremony");

    // Without user verification, or after five minutes: refused.
    let unverified = StepUpProof::signed(&pool, &first.token, &mut device, false).await;
    refused(begin_with(&pool, &first.token, unverified.with_password()).await);
    let late = StepUpProof::new(&pool, &first.token, &mut device).await;
    sqlx::query(
        "UPDATE tokens SET expires_at = clock_timestamp() - interval '1 second'
         WHERE step_up_session_id IS NOT NULL",
    )
    .execute(&pool)
    .await
    .expect("expire");
    refused(begin_with(&pool, &first.token, late.with_password()).await);

    // Other ceremonies cannot stand in: an MFA login factor ceremony, or another
    // member's step-up.
    let challenge = mfa_challenge(&pool, "user@example.com").await;
    let policy: LoginPolicy = ttl().into();
    let factor_ceremony = begin_passkey_factor(&pool, SCOPE, policy, challenge.expose(), &rp)
        .await
        .expect("factor ceremony");
    let factor_proof = StepUpProof {
        rp: relying_party(),
        ceremony: factor_ceremony.ceremony.to_string(),
        assertion: device.sign(&factor_ceremony.options, None, true),
    };
    refused(begin_with(&pool, &first.token, factor_proof.with_password()).await);
    let (_, theirs) = second_member(&pool).await;
    let mut their_device = Device::new();
    register(&pool, &theirs.token, &mut their_device, password()).await;
    let their_step = StepUpProof::new(&pool, &theirs.token, &mut their_device).await;
    refused(begin_with(&pool, &first.token, their_step.with_password()).await);
    // The session dies, its ceremony with it.
    let doomed = StepUpProof::new(&pool, &second.token, &mut device).await;
    assert!(
        strongroom_core::auth::session::revoke_session(&pool, &second.token).await.expect("revoke")
    );
    refused(begin_with(&pool, &second.token, doomed.with_password()).await);
    refused(passkey::begin_step_up(&pool, SCOPE, &rp, &second.token).await);
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn anonymous_login_has_no_per_app_cap_and_keeps_no_finished_ceremonies() {
    let (pool, schema) = seeded_database("pknocap").await;
    let member = issue(&pool).await;
    let mut device = Device::new();
    let key = register(&pool, &member.token, &mut device, password()).await;
    let rp = relying_party();
    // Far more live ceremonies than the old 4096 cap, as if from many clients.
    sqlx::query(
        "INSERT INTO tokens (org_id, app_id, kind, state, token_digest, expires_at, ceremony_state)
         SELECT $1, $2, 'webauthn_authentication', 'Issued', sha256(n::text::bytea),
                clock_timestamp() + interval '5 minutes', '{}'::jsonb
         FROM generate_series(1, 5000) AS n",
    )
    .bind(ORG)
    .bind(APP)
    .execute(&pool)
    .await
    .expect("ceremonies");
    for _ in 0..16 {
        passkey::begin_login(&pool, SCOPE, &rp).await.expect("no per-app count refuses a begin");
    }
    let anonymous =
        || count(&pool, "SELECT count(*) FROM tokens WHERE kind = 'webauthn_authentication'");
    assert_eq!(anonymous().await, 5016);

    // Finished, successful or not: the row is gone.
    let begun = passkey::begin_login(&pool, SCOPE, &rp).await.expect("begin");
    let assertion = device.sign(&begun.options, Some((&key.credential, USER)), true);
    passkey::finish_login(&pool, SCOPE, &rp, ttl(), &begun.ceremony, assertion)
        .await
        .expect("login");
    let begun = passkey::begin_login(&pool, SCOPE, &rp).await.expect("begin");
    let unverified = device.sign(&begun.options, Some((&key.credential, USER)), false);
    refused(passkey::finish_login(&pool, SCOPE, &rp, ttl(), &begun.ceremony, unverified).await);
    assert_eq!(anonymous().await, 5016);
    let leftovers: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM tokens WHERE kind = 'webauthn_authentication' AND state <> 'Issued'",
    )
    .fetch_one(&pool)
    .await
    .expect("finished rows");
    assert_eq!(leftovers, 0);
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn a_key_enrolled_as_a_second_factor_asks_for_no_resident_credential() {
    let (pool, schema) = seeded_database("pksf").await;
    let member = issue(&pool).await;
    let rp = relying_party();
    let start = |second_factor_only| {
        passkey::begin_registration_named(
            &pool,
            SCOPE,
            &rp,
            &member.token,
            password(),
            passkey::NewPasskey { second_factor_only, ..Default::default() },
        )
    };
    let selection = |begun: &passkey::Ceremony| {
        let selection = &begun.options["publicKey"]["authenticatorSelection"];
        (selection["residentKey"].clone(), selection["requireResidentKey"].clone())
    };
    assert_eq!(selection(&start(false).await.expect("begin")), (json!("required"), json!(true)));
    let begun = start(true).await.expect("begin");
    assert_eq!(selection(&begun), (json!("discouraged"), json!(false)));
    assert_eq!(begun.options["publicKey"]["hints"], json!(["security-key"]));

    // The server decides: a browser claiming residency does not promote the key.
    let mut device = Device::new();
    let mut attestation = device.register(&begun.options);
    attestation["extensions"]["credProps"] = json!({"rk": true});
    let (id, codes) = finish(&pool, &member.token, &begun.ceremony, &attestation, "YubiKey")
        .await
        .expect("finish");
    let key = Registered {
        id,
        credential: attestation["id"].as_str().expect("id").to_owned(),
        codes: Vec::new(),
    };
    refused(login(&pool, &mut device, &key, USER, true).await);

    let listed = passkey::list(&pool, SCOPE, USER).await.expect("list");
    let [only] = listed.as_slice() else { panic!("one key: {listed:?}") };
    assert_eq!((only.credential_id, only.label.as_str()), (id, "YubiKey"));
    assert!(only.second_factor_only && only.last_used_at.is_none());
    assert!(
        matches!(
            passkey::list(&pool, SCOPE, Uuid::from_u128(0xdead)).await,
            Err(strongroom_core::auth::account_control::AccountControlError::NotFound)
        ),
        "a stranger has no list"
    );

    // A member holds at most 64 active keys: what one factor prompt offers.
    sqlx::query(
        "WITH identity AS (
             INSERT INTO identities (org_id, user_id, kind, value, state)
             SELECT $1, $2, 'webauthn', uuidv7()::text, 'Verified' FROM generate_series(1, 63)
             RETURNING id
         )
         INSERT INTO credentials (user_id, identity_id, kind, state, secret_hash, passkey,
                                  webauthn_id, sign_count, backup_eligible, backup_state, label)
         SELECT $2, id, 'webauthn', 'Active', '', '{}'::jsonb, uuid_send(uuidv7()), 0, false,
                false, 'spare'
         FROM identity",
    )
    .bind(ORG)
    .bind(USER)
    .execute(&pool)
    .await
    .expect("63 more keys");
    assert_eq!(passkey::list(&pool, SCOPE, USER).await.expect("list").len(), 64);
    let code = Some(codes.0[0].as_str());
    let proof = rp::StepUp { code, ..password() };
    let begun = passkey::begin_registration(&pool, SCOPE, &rp, &member.token, proof).await;
    let begun = begun.expect("begin");
    let extra = Device::new().register(&begun.options);
    refused(finish(&pool, &member.token, &begun.ceremony, &extra, "one too many").await);
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn an_attested_registration_accepts_only_a_listed_model_under_its_root() {
    use webauthn_authenticator_rs::softtoken::AAGUID;
    use webauthn_rs::prelude::AttestationCaListBuilder;

    let (pool, schema) = seeded_database("pkat").await;
    let member = issue(&pool).await;
    let rp = relying_party();
    let (token, root) = SoftToken::new(true).expect("soft token");
    let mut device = Device(token);
    let listing = |aaguid| {
        let mut roots = AttestationCaListBuilder::new();
        roots
            .insert_device_x509(
                root.clone(),
                aaguid,
                "Soft token".into(),
                std::collections::BTreeMap::default(),
            )
            .expect("root");
        roots.build()
    };
    // Each later registration spends one of the first one's recovery codes.
    let mut codes: Vec<String> = Vec::new();
    let mut enroll = async |device: &mut Device, aaguid, label: &str| {
        let code = codes.pop();
        let proof = rp::StepUp { code: code.as_deref(), ..password() };
        let new = passkey::NewPasskey { attested_by: Some(listing(aaguid)), ..Default::default() };
        let begun = passkey::begin_registration_named(&pool, SCOPE, &rp, &member.token, proof, new)
            .await
            .expect("begin");
        assert_eq!(begun.options["publicKey"]["attestation"], "direct");
        let attestation = device.register(&begun.options);
        let done = finish(&pool, &member.token, &begun.ceremony, &attestation, label).await;
        if let Ok((_, issued)) = &done {
            codes.extend(issued.0.iter().map(|code| code.as_str().to_owned()));
        }
        done.map(|(id, _)| id)
    };

    let id = enroll(&mut device, AAGUID, "attested").await.expect("a listed model");
    let listed = passkey::list(&pool, SCOPE, USER).await.expect("list");
    assert_eq!(
        listed.iter().map(|key| (key.credential_id, key.aaguid)).collect::<Vec<_>>(),
        [(id, Some(AAGUID))]
    );
    // The right root, another model.
    refused(enroll(&mut device, Uuid::from_u128(7), "other model").await);
    // The right model, under a root the namespace does not list.
    let mut stranger = Device::new();
    refused(enroll(&mut stranger, AAGUID, "other root").await);
    assert_eq!(passkey::list(&pool, SCOPE, USER).await.expect("list").len(), 1);
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn a_non_resident_passkey_is_only_a_second_factor() {
    let (pool, schema) = seeded_database("pkrk").await;
    let member = issue(&pool).await;
    let rp = relying_party();
    let enroll = |rk: Option<bool>, code: Option<String>| {
        let (pool, rp, token) = (&pool, &rp, &member.token);
        async move {
            let mut device = Device::new();
            let proof = rp::StepUp { code: code.as_deref(), ..password() };
            let begun =
                passkey::begin_registration(pool, SCOPE, rp, token, proof).await.expect("begin");
            let mut attestation = device.register(&begun.options);
            // credProps is a client extension output: unsigned, set by the browser.
            if let Some(rk) = rk {
                attestation["extensions"]["credProps"] = json!({"rk": rk});
            }
            let (id, codes) =
                finish(pool, token, &begun.ceremony, &attestation, "key").await.expect("finish");
            let key = Registered {
                id,
                credential: attestation["id"].as_str().expect("id").to_owned(),
                codes: codes.0.iter().map(|code| code.as_str().to_owned()).collect(),
            };
            (device, key)
        }
    };
    let (mut roaming, roaming_key) = enroll(Some(false), None).await;
    assert_eq!(roaming_key.codes.len(), 10, "a second-factor-only key is a first factor too");
    let hint: Option<bool> =
        sqlx::query_scalar("SELECT discoverable FROM credentials WHERE id = $1")
            .bind(roaming_key.id)
            .fetch_one(&pool)
            .await
            .expect("hint");
    assert_eq!(hint, Some(false));
    refused(login(&pool, &mut roaming, &roaming_key, USER, true).await);
    assert_eq!(event_count(&pool, "PasskeyLogin").await, 0);
    // As the second factor it works.
    let challenge = mfa_challenge(&pool, "user@example.com").await;
    let policy: LoginPolicy = ttl().into();
    let begun =
        begin_passkey_factor(&pool, SCOPE, policy, challenge.expose(), &rp).await.expect("factor");
    let assertion = roaming.sign(&begun.options, None, true);
    let session = redeem(&pool, &challenge, &begun.ceremony, &assertion).await.expect("factor");
    assert_eq!(session_row(&pool, session.session_id).await.0, ["pwd", "hwk"]);
    // It does not count as a primary login either: a federated member whose only
    // other credential is a non-resident passkey cannot drop the federated link.
    let federated = federated_member(&pool, "roaming-only").await;
    let mut device = Device::new();
    let begun = passkey::begin_registration(&pool, SCOPE, &rp, &federated.token, no_proof())
        .await
        .expect("begin");
    let mut attestation = device.register(&begun.options);
    attestation["extensions"]["credProps"] = json!({"rk": false});
    let (_, codes) = finish(&pool, &federated.token, &begun.ceremony, &attestation, "roaming")
        .await
        .expect("finish");
    let link: Uuid = sqlx::query_scalar(
        "SELECT identity_id FROM credentials WHERE user_id = $1 AND kind = 'federated'",
    )
    .bind(federated.user_id)
    .fetch_one(&pool)
    .await
    .expect("link");
    let code = codes.0[0].as_str();
    refused(
        rp::unlink(
            &pool,
            SCOPE,
            &federated.token,
            link,
            rp::StepUp { code: Some(code), ..no_proof() },
        )
        .await,
    );

    // Resident and unhinted keys stay primary logins.
    for (rk, code) in [(Some(true), 1), (None, 2)] {
        let (mut device, key) = enroll(rk, Some(roaming_key.codes[code].clone())).await;
        let stored: Option<bool> =
            sqlx::query_scalar("SELECT discoverable FROM credentials WHERE id = $1")
                .bind(key.id)
                .fetch_one(&pool)
                .await
                .expect("hint");
        assert_eq!(stored, rk);
        login(&pool, &mut device, &key, USER, true).await.expect("primary login");
    }
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn registration_names_the_identity_and_validates_the_display_name() {
    let (pool, schema) = seeded_database("pkname").await;
    let member = issue(&pool).await;
    let rp = relying_party();
    let named = |name: Option<String>| {
        let (pool, rp, token) = (&pool, &rp, &member.token);
        async move {
            passkey::begin_registration_named(
                pool,
                SCOPE,
                rp,
                token,
                password(),
                passkey::NewPasskey { display_name: name.as_deref(), ..Default::default() },
            )
            .await
        }
    };
    for bad in ["", "   ", "tab\there", "bell\u{7}", "line\nbreak", &"x".repeat(129)] {
        refused(named(Some(bad.to_owned())).await);
    }
    assert_eq!(count(&pool, "SELECT count(*) FROM tokens").await, 0, "nothing begun");
    let edge = "é".repeat(64);
    for (supplied, shown) in [
        (None, "user@example.com"),
        (Some("Ada's laptop"), "Ada's laptop"),
        (Some(edge.as_str()), edge.as_str()),
    ] {
        let begun = named(supplied.map(str::to_owned)).await.expect("named");
        let user = &begun.options["publicKey"]["user"];
        assert_eq!(user["name"], "user@example.com");
        assert_eq!(user["displayName"], shown);
    }
    cleanup(&pool, &schema).await;
}
