use super::*;
use base64ct::{Base64UrlUnpadded, Encoding as _};
use ring::{rand::SystemRandom, signature, signature::KeyPair as _};
use serde_json::json;
use strongroom_core::auth::login::{LoginPolicy, PasswordLogin, redeem_mfa};
use strongroom_core::auth::{mfa as factor, oidc as rp, session::SessionScope, totp::TotpKey};
use strongroom_core::config::{OidcProvider, UnverifiedGrace};

fn assertion(nonce: &str) -> rp::VerifiedIdentity {
    assertion_for("member", nonce)
}

pub fn assertion_for(subject: &str, nonce: &str) -> rp::VerifiedIdentity {
    let rng = SystemRandom::new();
    let algorithm = &signature::ECDSA_P256_SHA256_FIXED_SIGNING;
    let key = signature::EcdsaKeyPair::generate_pkcs8(algorithm, &rng).expect("key");
    let key = signature::EcdsaKeyPair::from_pkcs8(algorithm, key.as_ref(), &rng).expect("key pair");
    let encode = Base64UrlUnpadded::encode_string;
    let point = key.public_key().as_ref();
    let keys = rp::Jwks::from_bytes(&serde_json::to_vec(&json!({"keys":[{
        "kid":"key", "kty":"EC", "crv":"P-256", "x":encode(&point[1..33]), "y":encode(&point[33..])
    }]})).expect("JWKS JSON")).expect("JWKS");
    let now = jiff::Timestamp::now().as_second();
    let claims = json!({"iss":"https://issuer.example","sub":subject,"aud":"client",
        "iat":now,"exp":now+300,"nonce":nonce});
    let input = format!(
        "{}.{}",
        encode(br#"{"alg":"ES256","kid":"key"}"#),
        encode(claims.to_string().as_bytes())
    );
    let sig = key.sign(&rng, input.as_bytes()).expect("signature");
    rp::verify(&provider(false), &keys, &format!("{input}.{}", encode(sig.as_ref())), nonce, now)
        .expect("verified")
}

pub fn provider(allow_signup: bool) -> OidcProvider {
    serde_json::from_value(json!({"name":"test","issuer":"https://issuer.example",
        "audiences":["client"],"algorithms":["ES256"],"allow_signup":allow_signup}))
    .expect("policy")
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn oidc_transactions_are_bound_expiring_and_single_use() {
    use strongroom_core::auth::oidc::transaction::Binding;
    use strongroom_core::config::AuthorizationCode;
    let (pool, schema) = seeded_database("oidctx").await;
    let flow = AuthorizationCode {
        client_id: "client".into(),
        redirect_uri: "https://app.example.com/callback".into(),
        client_secret_file: "unused".into(),
        scopes: vec!["openid".into()],
        authorization_endpoint: None,
        token_endpoint: None,
    };
    let binding = Binding {
        scope: SCOPE,
        namespace: "users",
        provider: "google",
        issuer: "https://accounts.google.com",
        flow: &flow,
    };
    let p = binding.begin(&pool).await.expect("begin");
    let other = Binding { namespace: "admins", ..binding };
    let changed = Binding { issuer: "https://other.example", ..binding };
    assert!(changed.consume(&pool, &p.transaction, &p.state).await.is_err());
    assert!(other.consume(&pool, &p.transaction, &p.state).await.is_err());
    assert!(binding.consume(&pool, &p.transaction, "wrong").await.is_err());
    let (nonce, verifier) =
        binding.consume(&pool, &p.transaction, &p.state).await.expect("consume");
    assert_eq!(nonce, p.nonce);
    assert_eq!(verifier.len(), 43);
    assert!(binding.consume(&pool, &p.transaction, &p.state).await.is_err());
    let p = binding.begin(&pool).await.expect("begin again");
    sqlx::query("UPDATE oidc_transactions SET expires_at = now()")
        .execute(&pool)
        .await
        .expect("expire");
    assert!(binding.consume(&pool, &p.transaction, &p.state).await.is_err());
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn oidc_links_once_and_unlink_revokes_bound_session() {
    let (pool, schema) = seeded_database("oidclink").await;
    let scope = SessionScope { org_id: ORG, app_id: APP, unverified_grace: UnverifiedGrace::NONE };
    let ttl = SessionTtl::from_secs(3600).expect("ttl");
    let password = issue(&pool).await;
    let proof = assertion("link");
    for supplied in [None, Some("incorrect")] {
        let bad = || rp::StepUp { password: supplied, code: None, key: None, passkey: None };
        assert!(rp::link(&pool, scope, &password.token, &proof, bad()).await.is_err());
    }
    assert!(rp::federated_login(&pool, scope, ttl, &proof, &provider(false)).await.is_err());
    let step_up =
        || rp::StepUp { password: Some("password123"), code: None, key: None, passkey: None };
    let identity = rp::link(&pool, scope, &password.token, &proof, step_up()).await.expect("link");
    assert!(rp::federated_login(&pool, scope, ttl, &proof, &provider(false)).await.is_err());
    let fresh = assertion("login");
    let PasswordLogin::Session(login) =
        rp::federated_login(&pool, scope, ttl, &fresh, &provider(false)).await.expect("login")
    else {
        panic!("not enrolled in MFA")
    };
    assert_eq!(login.user_id, USER);
    let amr: Vec<String> = sqlx::query_scalar("SELECT amr FROM sessions WHERE id = $1")
        .bind(login.session_id)
        .fetch_one(&pool)
        .await
        .expect("factors");
    assert_eq!(amr, ["fed"]);
    for supplied in [None, Some("incorrect")] {
        assert!(
            rp::unlink(
                &pool,
                scope,
                &password.token,
                identity,
                rp::StepUp { password: supplied, code: None, key: None, passkey: None }
            )
            .await
            .is_err()
        );
    }
    rp::unlink(&pool, scope, &password.token, identity, step_up()).await.expect("unlink");
    assert!(load_session(&pool, &login.token).await.is_err());
    load_session(&pool, &password.token).await.expect("password session unaffected");
    let relinked = rp::link(&pool, scope, &password.token, &assertion("relink"), step_up())
        .await
        .expect("relink same subject");
    assert_ne!(relinked, identity);
    rp::unlink(&pool, scope, &password.token, relinked, step_up()).await.expect("unlink again");
    let PasswordLogin::Session(signup) =
        rp::federated_login(&pool, scope, ttl, &assertion("signup"), &provider(true))
            .await
            .expect("reclaimed subject can sign up")
    else {
        panic!("new account has no MFA")
    };
    assert_ne!(signup.user_id, USER);
    let admitted: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM accounts a JOIN app_grants g USING (user_id)
         JOIN identities i USING (user_id) JOIN credentials c ON c.identity_id = i.id
         WHERE a.user_id = $1 AND a.org_id = $2 AND g.app_id = $3
         AND a.state = 'Active' AND g.state = 'Granted' AND i.state = 'Verified'
         AND c.state = 'Active' AND c.kind = 'federated')",
    )
    .bind(signup.user_id)
    .bind(ORG)
    .bind(APP)
    .fetch_one(&pool)
    .await
    .expect("signup state");
    assert!(admitted);
    let id = sqlx::query_scalar("SELECT identity_id FROM sessions WHERE id = $1")
        .bind(signup.session_id)
        .fetch_one(&pool)
        .await
        .expect("new identity");
    assert!(
        rp::unlink(
            &pool,
            scope,
            &signup.token,
            id,
            rp::StepUp { password: None, code: None, key: None, passkey: None }
        )
        .await
        .is_err()
    );
    cleanup(&pool, &schema).await;
}

const SCOPE: SessionScope =
    SessionScope { org_id: ORG, app_id: APP, unverified_grace: UnverifiedGrace::NONE };
const SEED: [u8; 20] = [7; 20];

fn ttl() -> SessionTtl {
    SessionTtl::from_secs(3600).expect("ttl")
}

/// A step-up proof: the seed password, an optional code and the TOTP key.
macro_rules! step_up {
    ($password:expr, $code:expr, $key:expr) => {
        rp::StepUp { password: $password, code: $code, key: $key, passkey: None }
    };
}

/// Signs a new passwordless member up through `subject` and returns the session.
async fn federated_member(pool: &PgPool, subject: &str) -> LoginResult {
    let PasswordLogin::Session(login) = rp::federated_login(
        pool,
        SCOPE,
        ttl(),
        &assertion_for(subject, &format!("signup-{subject}")),
        &provider(true),
    )
    .await
    .expect("signup") else {
        panic!("a new account has no MFA")
    };
    login
}

/// Row counts for every table a federated login or signup may write.
async fn footprint(pool: &PgPool) -> [i64; 8] {
    let row: (i64, i64, i64, i64, i64, i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM users), (SELECT count(*) FROM accounts),
                (SELECT count(*) FROM app_grants), (SELECT count(*) FROM identities),
                (SELECT count(*) FROM credentials), (SELECT count(*) FROM tokens),
                (SELECT count(*) FROM sessions), (SELECT count(*) FROM events)",
    )
    .fetch_one(pool)
    .await
    .expect("row counts");
    row.into()
}

pub async fn current_step(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()) / 30)::bigint")
        .fetch_one(pool)
        .await
        .expect("clock")
}

async fn mfa_failures(pool: &PgPool) -> Option<i32> {
    sqlx::query_scalar("SELECT failures FROM mfa_login_locks WHERE user_id = $1")
        .bind(USER)
        .fetch_optional(pool)
        .await
        .expect("lock row")
}

/// Enrolls the seed user in TOTP directly, with a known seed.
async fn enroll_totp(pool: &PgPool, key: &TotpKey) {
    let id: Uuid = sqlx::query_scalar("SELECT uuidv7()").fetch_one(pool).await.expect("id");
    let envelope = key.seal(id, USER, &SEED).expect("envelope");
    sqlx::query(
        "INSERT INTO credentials (id, user_id, kind, state, secret_hash, encrypted_secret, last_used_step)
         VALUES ($1, $2, 'totp', 'Active', '', $3, 0)",
    )
    .bind(id)
    .bind(USER)
    .bind(envelope)
    .execute(pool)
    .await
    .expect("active factor");
}

async fn identity_state(pool: &PgPool, id: Uuid) -> (Uuid, String, String) {
    sqlx::query_as("SELECT user_id, state, value FROM identities WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("identity")
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn oidc_subject_released_by_unlink_can_be_linked_by_another_member() {
    let (pool, schema) = seeded_database("oidcrelink").await;
    let first = issue(&pool).await;
    let password = || step_up!(Some("password123"), None, None);
    let original =
        rp::link(&pool, SCOPE, &first.token, &assertion_for("shared", "a-link"), password())
            .await
            .expect("first member links");
    let second = federated_member(&pool, "second-member").await;
    assert_ne!(second.user_id, USER);
    // Taken: the other member cannot claim it, and the assertion is not burned.
    let attempt = assertion_for("shared", "b-early");
    refused(rp::link(&pool, SCOPE, &second.token, &attempt, step_up!(None, None, None)).await);

    rp::unlink(&pool, SCOPE, &first.token, original, password()).await.expect("unlink");
    let (owner, state, value) = identity_state(&pool, original).await;
    assert_eq!((owner, state.as_str()), (USER, "Disabled"));
    assert_eq!(value, format!("unlinked:{original}"), "the subject is released");

    // A fresh passwordless session needs no password to link.
    let moved = rp::link(
        &pool,
        SCOPE,
        &second.token,
        &assertion_for("shared", "b-link"),
        step_up!(None, None, None),
    )
    .await
    .expect("second member links the released subject");
    assert_ne!(moved, original);
    assert_eq!(identity_state(&pool, moved).await.0, second.user_id);
    let PasswordLogin::Session(login) = rp::federated_login(
        &pool,
        SCOPE,
        ttl(),
        &assertion_for("shared", "b-login"),
        &provider(false),
    )
    .await
    .expect("login") else {
        panic!("no MFA")
    };
    assert_eq!(login.user_id, second.user_id, "the subject now signs the second member in");
    // The first member's old link stays dead: nothing of theirs is reachable.
    refused(rp::unlink(&pool, SCOPE, &first.token, original, password()).await);
    let live: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM credentials WHERE user_id = $1 AND kind = 'federated' AND state = 'Active'",
    )
    .bind(USER)
    .fetch_one(&pool)
    .await
    .expect("first member's federated credentials");
    assert_eq!(live, 0);
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn passwordless_member_needs_a_fresh_login_to_manage_links() {
    let (pool, schema) = seeded_database("oidcstale").await;
    let member = federated_member(&pool, "passwordless").await;
    let none = || step_up!(None, None, None);
    let second = rp::link(&pool, SCOPE, &member.token, &assertion_for("second", "fresh"), none())
        .await
        .expect("fresh passwordless session links");
    let age = |pool: PgPool, ago: &'static str| async move {
        sqlx::query(
            "UPDATE sessions SET root_issued_at = clock_timestamp() - $2::interval WHERE id = $1",
        )
        .bind(member.session_id)
        .bind(ago)
        .execute(&pool)
        .await
        .expect("age session");
    };
    age(pool.clone(), "10 minutes 5 seconds").await;
    let stale = assertion_for("third", "stale");
    refused(rp::link(&pool, SCOPE, &member.token, &stale, none()).await);
    refused(rp::unlink(&pool, SCOPE, &member.token, second, none()).await);
    // Supplying a password does not help a member who has none.
    refused(rp::unlink(&pool, SCOPE, &member.token, second, step_up!(Some("x"), None, None)).await);
    assert_eq!(identity_state(&pool, second).await.1, "Verified");
    let third: i64 =
        sqlx::query_scalar("SELECT count(*) FROM identities WHERE value LIKE '%|third'")
            .fetch_one(&pool)
            .await
            .expect("no third identity");
    assert_eq!(third, 0);
    // Inside the window the same session may act again.
    age(pool.clone(), "9 minutes").await;
    rp::unlink(&pool, SCOPE, &member.token, second, none()).await.expect("fresh enough");
    rp::link(&pool, SCOPE, &member.token, &stale, none())
        .await
        .expect("the refused assertion was not burned");
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn enrolled_member_must_prove_totp_to_link_and_unlink() {
    let (pool, schema) = seeded_database("oidctotp").await;
    let session = issue(&pool).await;
    let key = TotpKey::new(&[7; 32]).expect("key");
    enroll_totp(&pool, &key).await;
    let proof = assertion_for("guarded", "link");
    let step = current_step(&pool).await;
    let wrong = super::mfa::totp(&SEED, step + 40);
    let try_link = |code: Option<&'static str>| {
        let (pool, proof, token, key) = (&pool, &proof, &session.token, &key);
        async move {
            rp::link(pool, SCOPE, token, proof, step_up!(Some("password123"), code, Some(key)))
                .await
        }
    };
    // No server key: a supplied code cannot be checked. That is a configuration
    // fault, not the member's failure, and it neither counts nor burns the step.
    let good = super::mfa::totp(&SEED, step);
    let keyless = |code| {
        rp::link(&pool, SCOPE, &session.token, &proof, step_up!(Some("password123"), code, None))
    };
    assert_matches!(keyless(Some(&good)).await, Err(Error::MfaSecretUnreadable));
    assert_eq!(mfa_failures(&pool).await, None);
    refused(try_link(None).await);
    assert_eq!(mfa_failures(&pool).await, Some(1), "a missing code counts");
    // With no code there is nothing to check: a missing proof, key or not.
    refused(keyless(None).await);
    assert_eq!(mfa_failures(&pool).await, Some(2), "a missing proof counts without a key too");
    refused(
        rp::link(
            &pool,
            SCOPE,
            &session.token,
            &proof,
            step_up!(Some("password123"), Some(&wrong), Some(&key)),
        )
        .await,
    );
    assert_eq!(mfa_failures(&pool).await, Some(3), "a wrong code counts");
    // A correct code does not rescue a wrong password, and is not counted.
    refused(
        rp::link(
            &pool,
            SCOPE,
            &session.token,
            &proof,
            step_up!(Some("wrong"), Some(&good), Some(&key)),
        )
        .await,
    );
    let linked: i64 = sqlx::query_scalar("SELECT count(*) FROM identities WHERE kind = 'oidc'")
        .fetch_one(&pool)
        .await
        .expect("oidc identities");
    assert_eq!(linked, 0);
    let identity = rp::link(
        &pool,
        SCOPE,
        &session.token,
        &proof,
        step_up!(Some("password123"), Some(&good), Some(&key)),
    )
    .await
    .expect("password and code");
    assert_eq!(mfa_failures(&pool).await, None, "a proof clears the budget");

    let unlink = |code: Option<String>| {
        let (pool, token, key) = (&pool, &session.token, &key);
        async move {
            rp::unlink(
                pool,
                SCOPE,
                token,
                identity,
                step_up!(Some("password123"), code.as_deref(), Some(key)),
            )
            .await
        }
    };
    refused(unlink(None).await);
    assert_eq!(mfa_failures(&pool).await, Some(1));
    refused(unlink(Some(wrong.clone())).await);
    assert_eq!(mfa_failures(&pool).await, Some(2));
    // The step just used cannot be replayed.
    refused(unlink(Some(good.clone())).await);
    assert_eq!(mfa_failures(&pool).await, Some(3));
    assert_eq!(identity_state(&pool, identity).await.1, "Verified");
    // A locked budget refuses even the right code, without counting it.
    sqlx::query("UPDATE mfa_login_locks SET failures = 10 WHERE user_id = $1")
        .bind(USER)
        .execute(&pool)
        .await
        .expect("lock");
    let next = super::mfa::totp(&SEED, step + 1);
    refused(unlink(Some(next.clone())).await);
    assert_eq!(mfa_failures(&pool).await, Some(10));
    sqlx::query("DELETE FROM mfa_login_locks").execute(&pool).await.expect("unlock");
    unlink(Some(next)).await.expect("password and a fresh code");
    assert_eq!(identity_state(&pool, identity).await.1, "Disabled");
    cleanup(&pool, &schema).await;
}

/// Enrolls the seed user through the MFA API: the seed, the step its
/// confirmation used, and the recovery codes.
pub async fn enroll_through_api(
    pool: &PgPool,
    token: &SessionToken,
    key: &TotpKey,
) -> (Vec<u8>, i64, Vec<String>) {
    factor::begin(pool, token, SCOPE, key).await.expect("begin");
    let (id, encrypted): (Uuid, Vec<u8>) = sqlx::query_as(
        "SELECT id, encrypted_secret FROM credentials
         WHERE user_id = $1 AND kind = 'totp' AND state = 'Pending'",
    )
    .bind(USER)
    .fetch_one(pool)
    .await
    .expect("pending seed");
    let seed = key.open(id, USER, &encrypted).expect("seed")[..].to_vec();
    let step = current_step(pool).await;
    let codes = factor::confirm(pool, token, SCOPE, key, &super::mfa::totp(&seed, step))
        .await
        .expect("confirm");
    (seed, step, codes.0.iter().map(|code| code.as_str().to_owned()).collect())
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn federated_login_of_an_enrolled_member_requires_the_second_factor() {
    let (pool, schema) = seeded_database("oidcmfa").await;
    let session = issue(&pool).await;
    let identity = rp::link(
        &pool,
        SCOPE,
        &session.token,
        &assertion_for("enrolled", "link"),
        step_up!(Some("password123"), None, None),
    )
    .await
    .expect("link before enrolling");
    let key = TotpKey::new(&[7; 32]).expect("key");
    let (seed, step, codes) = enroll_through_api(&pool, &session.token, &key).await;
    let policy: LoginPolicy = ttl().into();
    let challenge = |nonce: &'static str| {
        let pool = &pool;
        async move {
            match rp::federated_login(
                pool,
                SCOPE,
                ttl(),
                &assertion_for("enrolled", nonce),
                &provider(false),
            )
            .await
            .expect("primary factor")
            {
                PasswordLogin::MfaRequired(challenge) => challenge,
                PasswordLogin::Session(_) => panic!("an enrolled member got a session without MFA"),
            }
        }
    };
    let sessions_before: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions")
        .fetch_one(&pool)
        .await
        .expect("sessions");
    let otp = challenge("otp").await;
    let after_challenge: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions")
        .fetch_one(&pool)
        .await
        .expect("sessions");
    assert_eq!(after_challenge, sessions_before, "no session before the second factor");
    refused(redeem_mfa(&pool, Some(SCOPE), policy, &key, otp.expose(), "bad").await);
    let login = redeem_mfa(
        &pool,
        Some(SCOPE),
        policy,
        &key,
        otp.expose(),
        &super::mfa::totp(&seed, step + 1),
    )
    .await
    .expect("TOTP");
    assert_eq!(login.user_id, USER);
    let bound = |id: Uuid| {
        let pool = &pool;
        async move {
            sqlx::query_as::<_, (Vec<String>, Uuid, String)>(
                "SELECT s.amr, s.identity_id, c.kind FROM sessions s
                 JOIN credentials c ON c.id = s.credential_id WHERE s.id = $1",
            )
            .bind(id)
            .fetch_one(pool)
            .await
            .expect("session binding")
        }
    };
    assert_eq!(
        bound(login.session_id).await,
        (vec!["fed".into(), "otp".into()], identity, "federated".into())
    );

    let recovery = challenge("recovery").await;
    let login = redeem_mfa(&pool, Some(SCOPE), policy, &key, recovery.expose(), &codes[0])
        .await
        .expect("recovery code");
    assert_eq!(
        bound(login.session_id).await,
        (vec!["fed".into(), "recovery".into()], identity, "federated".into())
    );
    // A recovery code is single use.
    let again = challenge("again").await;
    refused(redeem_mfa(&pool, Some(SCOPE), policy, &key, again.expose(), &codes[0]).await);
    // A pending challenge dies with its federated credential.
    let orphan = challenge("orphan").await;
    sqlx::query("UPDATE credentials SET state = 'Revoked' WHERE kind = 'federated'")
        .execute(&pool)
        .await
        .expect("revoke link");
    refused(redeem_mfa(&pool, Some(SCOPE), policy, &key, orphan.expose(), &codes[1]).await);
    let burned: String = sqlx::query_scalar(
        "SELECT state FROM credentials WHERE user_id = $1 AND kind = 'recovery_code'
         ORDER BY state LIMIT 1",
    )
    .bind(USER)
    .fetch_one(&pool)
    .await
    .expect("recovery codes");
    assert_eq!(burned, "Active");
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn suspended_accounts_and_revoked_grants_cannot_sign_in_or_fall_through_to_signup() {
    let (pool, schema) = seeded_database("oidcstate").await;
    let session = issue(&pool).await;
    rp::link(
        &pool,
        SCOPE,
        &session.token,
        &assertion_for("member", "link"),
        step_up!(Some("password123"), None, None),
    )
    .await
    .expect("link");
    let toggle = |sql: &'static str| {
        let pool = &pool;
        async move { sqlx::query(sql).bind(USER).execute(pool).await.expect("toggle") }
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
    ] {
        toggle(deny).await;
        let proof = assertion_for("member", deny);
        let before = footprint(&pool).await;
        // Signup is enabled: a refused member must not become a new account.
        refused(rp::federated_login(&pool, SCOPE, ttl(), &proof, &provider(true)).await);
        assert_eq!(footprint(&pool).await, before, "{deny}");
        toggle(restore).await;
        let PasswordLogin::Session(login) =
            rp::federated_login(&pool, SCOPE, ttl(), &proof, &provider(true))
                .await
                .expect("the refused assertion was not consumed")
        else {
            panic!("no MFA")
        };
        assert_eq!(login.user_id, USER, "{restore}");
    }
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn signup_creates_exactly_one_member_and_disabled_signup_writes_nothing() {
    let (pool, schema) = seeded_database("oidcsignup").await;
    let proof = assertion_for("newcomer", "signup");
    let before = footprint(&pool).await;
    refused(rp::federated_login(&pool, SCOPE, ttl(), &proof, &provider(false)).await);
    assert_eq!(footprint(&pool).await, before, "disabled signup wrote rows");

    let PasswordLogin::Session(login) =
        rp::federated_login(&pool, SCOPE, ttl(), &proof, &provider(true))
            .await
            .expect("signup with the same, unburned assertion")
    else {
        panic!("no MFA")
    };
    let after = footprint(&pool).await;
    let delta: Vec<i64> = after.iter().zip(before).map(|(a, b)| a - b).collect();
    // users, accounts, app_grants, identities, credentials, the replay token, the session.
    assert_eq!(delta[..7], [1, 1, 1, 1, 1, 1, 1]);
    let per_user: (i64, i64, i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM users WHERE id = $1),
                (SELECT count(*) FROM accounts WHERE user_id = $1 AND org_id = $2 AND state = 'Active'),
                (SELECT count(*) FROM app_grants WHERE user_id = $1 AND app_id = $3 AND state = 'Granted'),
                (SELECT count(*) FROM identities WHERE user_id = $1 AND kind = 'oidc'
                    AND value = 'https://issuer.example|newcomer' AND state = 'Verified'),
                (SELECT count(*) FROM credentials WHERE user_id = $1 AND kind = 'federated'
                    AND state = 'Active' AND secret_hash = '')",
    )
    .bind(login.user_id)
    .bind(ORG)
    .bind(APP)
    .fetch_one(&pool)
    .await
    .expect("member rows");
    assert_eq!(per_user, (1, 1, 1, 1, 1));
    let events: Vec<(String, Uuid)> = sqlx::query_as(
        "SELECT event_type, user_id FROM events WHERE event_type LIKE 'Oidc%' ORDER BY at, id",
    )
    .fetch_all(&pool)
    .await
    .expect("events");
    assert_eq!(
        events,
        [("OidcSignup".to_owned(), login.user_id), ("OidcLogin".to_owned(), login.user_id)]
    );
    // A second login reuses the member; it never signs up again.
    let PasswordLogin::Session(again) = rp::federated_login(
        &pool,
        SCOPE,
        ttl(),
        &assertion_for("newcomer", "again"),
        &provider(true),
    )
    .await
    .expect("login") else {
        panic!("no MFA")
    };
    assert_eq!(again.user_id, login.user_id);
    let signups: i64 =
        sqlx::query_scalar("SELECT count(*) FROM events WHERE event_type = 'OidcSignup'")
            .fetch_one(&pool)
            .await
            .expect("signup events");
    assert_eq!(signups, 1);
    cleanup(&pool, &schema).await;
}
