use super::*;
use strongroom_core::auth::login::{
    LoginPolicy, MfaChallenge, PasswordLogin, redeem_mfa, start_login,
};
use strongroom_core::auth::{mfa, session::SessionScope, totp::TotpKey};
use strongroom_core::config::UnverifiedGrace;

fn policy() -> LoginPolicy {
    SessionTtl::from_secs(3600).expect("ttl").into()
}

async fn challenge(pool: &PgPool) -> MfaChallenge {
    let PasswordLogin::MfaRequired(challenge) = start_login(
        pool,
        LoginRequest {
            org_id: ORG,
            app_id: APP,
            identity_kind: "email",
            identity: "user@example.com",
            password: "password123",
        },
        policy(),
    )
    .await
    .expect("password") else {
        panic!("MFA must be required")
    };
    challenge
}

pub fn totp(seed: &[u8], step: i64) -> String {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, seed);
    let tag = ring::hmac::sign(&key, &step.to_be_bytes());
    let bytes = tag.as_ref();
    let offset = usize::from(bytes[19] & 15);
    let value = u32::from_be_bytes(bytes[offset..offset + 4].try_into().expect("code bytes"));
    format!("{:06}", (value & 0x7fff_ffff) % 1_000_000)
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn second_factor_is_single_use_and_rotation_retains_amr() {
    let (pool, schema) = seeded_database("mfalogin").await;
    let session = issue(&pool).await;
    assert_amr(&pool, session.session_id, &["pwd"]).await;
    let scope = SessionScope { org_id: ORG, app_id: APP, unverified_grace: UnverifiedGrace::NONE };
    let key = TotpKey::new(&[7; 32]).expect("key");
    mfa::begin(&pool, &session.token, scope, &key).await.expect("begin");
    let (id, encrypted, step): (Uuid, Vec<u8>, i64) = sqlx::query_as(
        "SELECT id, encrypted_secret, floor(extract(epoch FROM clock_timestamp()) / 30)::bigint
         FROM credentials WHERE user_id = $1 AND kind = 'totp' AND state = 'Pending'",
    )
    .bind(USER)
    .fetch_one(&pool)
    .await
    .expect("pending seed");
    let seed = key.open(id, USER, &encrypted).expect("seed");
    let codes = mfa::confirm(&pool, &session.token, scope, &key, &totp(&seed[..], step))
        .await
        .expect("confirm");
    assert_eq!(codes.0.len(), 10);
    let first = challenge(&pool).await;
    let code = totp(&seed[..], step + 1);
    let mfa =
        redeem_mfa(&pool, Some(scope), policy(), &key, first.expose(), &code).await.expect("TOTP");
    assert_amr(&pool, mfa.session_id, &["pwd", "otp"]).await;
    assert!(
        redeem_mfa(&pool, Some(scope), policy(), &key, first.expose(), &codes.0[0]).await.is_err()
    );
    let rotated = rotated(rotate_session(&pool, &mfa.token, sessions()).await.expect("rotate"));
    assert_amr(&pool, rotated.session.session_id, &["pwd", "otp"]).await;
    let next = challenge(&pool).await;
    assert!(redeem_mfa(&pool, Some(scope), policy(), &key, next.expose(), &code).await.is_err());
    let recovery = redeem_mfa(&pool, Some(scope), policy(), &key, next.expose(), &codes.0[0])
        .await
        .expect("recovery");
    assert_amr(&pool, recovery.session_id, &["pwd", "recovery"]).await;
    let another = challenge(&pool).await;
    assert!(
        redeem_mfa(&pool, Some(scope), policy(), &key, another.expose(), &codes.0[0])
            .await
            .is_err()
    );
    mfa::remove_with_proof(
        &pool,
        &recovery.token,
        scope,
        strongroom_core::auth::oidc::StepUp {
            password: Some("password123"),
            code: Some(codes.0[1].as_str()),
            key: Some(&key),
            passkey: None,
        },
    )
    .await
    .expect("remove");
    load_session(&pool, &recovery.token).await.expect("removal preserves session");
    issue(&pool).await;
    cleanup(&pool, &schema).await;
}

async fn assert_amr(pool: &PgPool, id: Uuid, factors: &[&str]) {
    let amr: Vec<String> = sqlx::query_scalar("SELECT amr FROM sessions WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("session factors");
    assert_eq!(amr, factors);
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn mfa_failures_expiry_and_suspension_do_not_issue_sessions() {
    let (pool, schema) = seeded_database("mfalimits").await;
    let key = TotpKey::new(&[7; 32]).expect("key");
    let id: Uuid = sqlx::query_scalar("SELECT uuidv7()").fetch_one(&pool).await.expect("id");
    let envelope = key.seal(id, USER, &[7; 20]).expect("envelope");
    sqlx::query(
        "INSERT INTO credentials (id, user_id, kind, state, secret_hash, encrypted_secret, last_used_step)
         VALUES ($1, $2, 'totp', 'Active', '', $3, 0)",
    ).bind(id).bind(USER).bind(envelope).execute(&pool).await.expect("active factor");
    let expired = challenge(&pool).await;
    sqlx::query("UPDATE tokens SET expires_at = clock_timestamp() WHERE kind = 'mfa_challenge'")
        .execute(&pool)
        .await
        .expect("expire");
    deny_proof(&pool, &key, &expired).await;
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM mfa_login_locks")
        .fetch_one(&pool)
        .await
        .expect("no failures");
    assert_eq!(count, 0);
    for _ in 0..2 {
        let live = challenge(&pool).await;
        for _ in 0..6 {
            deny_proof(&pool, &key, &live).await;
        }
        let failures: i16 = sqlx::query_scalar(
            "SELECT max(mfa_failures) FROM tokens WHERE kind = 'mfa_challenge' AND state = 'Revoked'",
        ).fetch_one(&pool).await.expect("dead challenge");
        assert_eq!(failures, 5);
    }
    let blocked = challenge(&pool).await;
    deny_proof(&pool, &key, &blocked).await;
    let failures: i32 =
        sqlx::query_scalar("SELECT failures FROM mfa_login_locks WHERE user_id = $1")
            .bind(USER)
            .fetch_one(&pool)
            .await
            .expect("independent counters");
    assert_eq!(failures, 10);
    sqlx::query("UPDATE mfa_login_locks SET expires_at = clock_timestamp()")
        .execute(&pool)
        .await
        .expect("reset budget window");
    let valid_step: i64 =
        sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()) / 30)::bigint")
            .fetch_one(&pool)
            .await
            .expect("clock");
    sqlx::query("UPDATE accounts SET state = 'Suspended' WHERE user_id = $1 AND org_id = $2")
        .bind(USER)
        .bind(ORG)
        .execute(&pool)
        .await
        .expect("suspend");
    assert!(
        redeem_mfa(&pool, None, policy(), &key, blocked.expose(), &totp(&[7; 20], valid_step))
            .await
            .is_err()
    );
    let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions")
        .fetch_one(&pool)
        .await
        .expect("session count");
    assert_eq!(sessions, 0);
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn repeated_mfa_locks_grow_and_a_proof_clears_them() {
    let (pool, schema) = seeded_database("mfagrow").await;
    let key = TotpKey::new(&[7; 32]).expect("key");
    let id: Uuid = sqlx::query_scalar("SELECT uuidv7()").fetch_one(&pool).await.expect("id");
    let envelope = key.seal(id, USER, &[7; 20]).expect("envelope");
    sqlx::query(
        "INSERT INTO credentials (id, user_id, kind, state, secret_hash, encrypted_secret, last_used_step)
         VALUES ($1, $2, 'totp', 'Active', '', $3, 0)",
    ).bind(id).bind(USER).bind(envelope).execute(&pool).await.expect("active factor");
    let lock = |pool: PgPool| async move {
        sqlx::query_as::<_, (i32, i32, i64)>(
            "SELECT failures, strikes,
                    extract(epoch FROM expires_at - clock_timestamp())::bigint
             FROM mfa_login_locks WHERE user_id = $1",
        )
        .bind(USER)
        .fetch_one(&pool)
        .await
        .expect("lock row")
    };
    let expire = |pool: PgPool, ago: &'static str| async move {
        sqlx::query("UPDATE mfa_login_locks SET expires_at = clock_timestamp() - $1::interval")
            .bind(ago)
            .execute(&pool)
            .await
            .expect("expire lock");
    };
    // Each round: two challenges of five failures each reach the tenth.
    for (round, minutes) in [(1, 5), (2, 10), (3, 20)] {
        for _ in 0..2 {
            let live = challenge(&pool).await;
            for _ in 0..5 {
                deny_proof(&pool, &key, &live).await;
            }
        }
        let (failures, strikes, remaining) = lock(pool.clone()).await;
        assert_eq!((failures, strikes), (10, round));
        assert!((remaining - minutes * 60).abs() < 30, "round {round}: {remaining}s left");
        expire(pool.clone(), "0 seconds").await;
    }
    let events: Vec<i32> = sqlx::query_scalar(
        "SELECT (meta->>'strikes')::int FROM events WHERE event_type = 'MfaLocked' ORDER BY at",
    )
    .fetch_all(&pool)
    .await
    .expect("lock events");
    assert_eq!(events, [1, 2, 3]);

    expire(pool.clone(), "25 hours").await;
    deny_proof(&pool, &key, &challenge(&pool).await).await;
    let (failures, strikes, _) = lock(pool.clone()).await;
    assert_eq!((failures, strikes), (1, 0), "strikes forgiven after a quiet day");

    let step: i64 =
        sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()) / 30)::bigint")
            .fetch_one(&pool)
            .await
            .expect("clock");
    redeem_mfa(&pool, None, policy(), &key, challenge(&pool).await.expose(), &totp(&[7; 20], step))
        .await
        .expect("valid proof");
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM mfa_login_locks")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(rows, 0, "a successful proof clears the budget");
    cleanup(&pool, &schema).await;
}

async fn deny_proof(pool: &PgPool, key: &TotpKey, challenge: &MfaChallenge) {
    assert!(redeem_mfa(pool, None, policy(), key, challenge.expose(), "bad").await.is_err());
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn pending_totp_can_be_restarted_and_requires_password_to_remove() {
    let (pool, schema) = seeded_database("mfaenroll").await;
    let session = issue(&pool).await;
    let scope = SessionScope { org_id: ORG, app_id: APP, unverified_grace: UnverifiedGrace::NONE };
    let key = TotpKey::new(&[7; 32]).expect("key");
    let first = mfa::begin(&pool, &session.token, scope, &key).await.expect("begin");
    let second = mfa::begin(&pool, &session.token, scope, &key).await.expect("restart");
    assert_ne!(first.secret, second.secret);
    assert_eq!(second.secret.len(), 32);
    assert!(second.otpauth_uri.starts_with("otpauth://totp/Strongroom:"));
    assert!(matches!(
        mfa::confirm(&pool, &session.token, scope, &key, "bad-code").await,
        Err(mfa::EnrollmentError::Code)
    ));
    assert!(mfa::remove(&pool, &session.token, scope, "wrong-password").await.is_err());
    let state: String = sqlx::query_scalar(
        "SELECT state FROM credentials WHERE user_id = $1 AND kind = 'totp' AND state <> 'Revoked'",
    )
    .bind(USER)
    .fetch_one(&pool)
    .await
    .expect("pending credential remains");
    assert_eq!(state, "Pending");
    load_session(&pool, &session.token).await.expect("session remains live");
    issue(&pool).await;
    cleanup(&pool, &schema).await;
}
