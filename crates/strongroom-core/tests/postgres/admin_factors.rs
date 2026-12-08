//! `strongroom-admin factors`: operator listing, TOTP reset and revocation of
//! passkey and federated credentials, with previews that roll back.

use super::*;
use strongroom_core::auth::admin_factors::{
    AdminFactorError, RevokedLogin, list_factors, reset_mfa, revoke_credential,
};
use strongroom_core::auth::login::{LoginPolicy, PasswordLogin, start_login};
use strongroom_core::auth::{oidc as rp, session::SessionScope, totp::TotpKey};
use strongroom_core::config::UnverifiedGrace;
use strongroom_core::machines::credential::CredentialState;

const SCOPE: SessionScope =
    SessionScope { org_id: ORG, app_id: APP, unverified_grace: UnverifiedGrace::NONE };
const OTHER_ORG: Uuid = Uuid::from_u128(0x0000_0000_0000_7000_8000_0000_0000_0101);
const OTHER_APP: Uuid = Uuid::from_u128(0x0000_0000_0000_7000_8000_0000_0000_0102);
const OTHER_USER: Uuid = Uuid::from_u128(0x0000_0000_0000_7000_8000_0000_0000_0103);
const OTHER_SCOPE: SessionScope =
    SessionScope { org_id: OTHER_ORG, app_id: OTHER_APP, unverified_grace: UnverifiedGrace::NONE };

fn policy() -> LoginPolicy {
    SessionTtl::from_secs(3600).expect("ttl").into()
}

const fn password_request() -> LoginRequest<'static> {
    LoginRequest {
        org_id: ORG,
        app_id: APP,
        identity_kind: "email",
        identity: "user@example.com",
        password: "password123",
    }
}

const fn password_step_up() -> rp::StepUp<'static> {
    rp::StepUp { password: Some("password123"), code: None, key: None, passkey: None }
}

/// A member of another org and app, with an account there only.
async fn other_namespace_member(pool: &PgPool) {
    sqlx::query(
        "WITH org AS (INSERT INTO orgs (id, name) VALUES ($1, 'Other Org') RETURNING id),
         app AS (INSERT INTO apps (id, org_id, name, state)
                 SELECT $2, id, 'Other App', 'Active' FROM org RETURNING id),
         member AS (INSERT INTO users (id) VALUES ($3) RETURNING id),
         account AS (INSERT INTO accounts (user_id, org_id, state)
                     SELECT member.id, org.id, 'Active' FROM member, org)
         INSERT INTO app_grants (user_id, app_id, state)
         SELECT member.id, app.id, 'Granted' FROM member, app",
    )
    .bind(OTHER_ORG)
    .bind(OTHER_APP)
    .bind(OTHER_USER)
    .execute(pool)
    .await
    .expect("other namespace member");
}

/// Enrolls `user` in TOTP with ten recovery codes, directly.
async fn enroll_totp(pool: &PgPool, user: Uuid) -> Uuid {
    let key = TotpKey::new(&[7; 32]).expect("key");
    let id: Uuid = sqlx::query_scalar("SELECT uuidv7()").fetch_one(pool).await.expect("id");
    let envelope = key.seal(id, user, &[7; 20]).expect("envelope");
    sqlx::query(
        "WITH totp AS (
             INSERT INTO credentials
                 (id, user_id, kind, state, secret_hash, encrypted_secret, last_used_step)
             VALUES ($1, $2, 'totp', 'Active', '', $3, 0)
         )
         INSERT INTO credentials (user_id, kind, state, secret_hash)
         SELECT $2, 'recovery_code', 'Active', 'recovery-digest-' || n
         FROM generate_series(1, 10) n",
    )
    .bind(id)
    .bind(user)
    .bind(envelope)
    .execute(pool)
    .await
    .expect("TOTP and recovery codes");
    id
}

/// A discoverable passkey of `user` in `org`, inserted directly: its identity
/// and credential.
async fn add_passkey(pool: &PgPool, user: Uuid, org: Uuid, label: &str) -> (Uuid, Uuid) {
    sqlx::query_as(
        "WITH identity AS (
             INSERT INTO identities (org_id, user_id, kind, value, state)
             VALUES ($1, $2, 'webauthn', uuidv7()::text, 'Verified') RETURNING id
         )
         INSERT INTO credentials (user_id, identity_id, kind, state, secret_hash, passkey,
                                  webauthn_id, sign_count, backup_eligible, backup_state,
                                  label, discoverable)
         SELECT $2, id, 'webauthn', 'Active', '', '{}'::jsonb, uuid_send(uuidv7()), 0,
                false, false, $3, true
         FROM identity RETURNING identity_id, id",
    )
    .bind(org)
    .bind(user)
    .bind(label)
    .fetch_one(pool)
    .await
    .expect("passkey")
}

/// A live session issued by `credential`, bound as a passkey login binds it.
async fn passkey_session(pool: &PgPool, identity: Uuid, credential: Uuid) -> SessionToken {
    let token = SessionToken::generate().expect("token");
    sqlx::query(
        "INSERT INTO sessions (user_id, org_id, app_id, state, token_digest, credential_id,
                               identity_id, amr, expires_at)
         VALUES ($1, $2, $3, 'Issued', $4, $5, $6, ARRAY['hwk'],
                 clock_timestamp() + interval '1 hour')",
    )
    .bind(USER)
    .bind(ORG)
    .bind(APP)
    .bind(&token.digest().as_bytes()[..])
    .bind(credential)
    .bind(identity)
    .execute(pool)
    .await
    .expect("passkey session");
    token
}

/// Signs in through OIDC subject `subject`, signing up when `signup` allows.
async fn federated_login(pool: &PgPool, subject: &str, nonce: &str, signup: bool) -> LoginResult {
    let PasswordLogin::Session(login) = rp::federated_login(
        pool,
        SCOPE,
        SessionTtl::from_secs(3600).expect("ttl"),
        &super::oidc::assertion_for(subject, nonce),
        &super::oidc::provider(signup),
    )
    .await
    .expect("federated login") else {
        panic!("no second factor is enrolled")
    };
    login
}

/// Every row a factor change may write, in one comparable string.
async fn footprint(pool: &PgPool) -> String {
    sqlx::query_scalar(
        "SELECT concat_ws(' / ',
             (SELECT string_agg(id || ':' || state, ',' ORDER BY id) FROM credentials),
             (SELECT string_agg(id || ':' || state || ':' || value, ',' ORDER BY id)
              FROM identities),
             (SELECT string_agg(id || ':' || state, ',' ORDER BY id) FROM sessions),
             (SELECT string_agg(id || ':' || state, ',' ORDER BY id) FROM tokens),
             (SELECT string_agg(user_id || ':' || failures, ',') FROM mfa_login_locks),
             (SELECT count(*) FROM events)::text)",
    )
    .fetch_one(pool)
    .await
    .expect("footprint")
}

/// `(actor_type, subject_type, subject_id, meta)` of each event of `kind`.
async fn events_of(pool: &PgPool, kind: &str) -> Vec<(String, String, Uuid, serde_json::Value)> {
    let rows: Vec<(String, String, Uuid, String)> = sqlx::query_as(
        "SELECT actor_type, subject_type, subject_id, meta::text FROM events
         WHERE event_type = $1 ORDER BY at, id",
    )
    .bind(kind)
    .fetch_all(pool)
    .await
    .expect("events");
    rows.into_iter()
        .map(|(actor, subject, id, meta)| {
            (actor, subject, id, serde_json::from_str(&meta).expect("event meta"))
        })
        .collect()
}

async fn state_of(pool: &PgPool, credential: Uuid) -> CredentialState {
    sqlx::query_scalar("SELECT state FROM credentials WHERE id = $1")
        .bind(credential)
        .fetch_one(pool)
        .await
        .expect("credential state")
}

async fn active_recovery_codes(pool: &PgPool) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM credentials
         WHERE user_id = $1 AND kind = 'recovery_code' AND state = 'Active'",
    )
    .bind(USER)
    .fetch_one(pool)
    .await
    .expect("recovery codes")
}

async fn mfa_required(pool: &PgPool) -> bool {
    matches!(
        start_login(pool, password_request(), policy()).await.expect("password login"),
        PasswordLogin::MfaRequired(_)
    )
}

async fn lock_out(pool: &PgPool, user: Uuid) {
    sqlx::query(
        "INSERT INTO mfa_login_locks (user_id, failures, expires_at, strikes)
         VALUES ($1, 10, clock_timestamp() + interval '5 minutes', 1)",
    )
    .bind(user)
    .execute(pool)
    .await
    .expect("second-factor lock");
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn list_shows_each_factor_without_secrets_or_subjects() {
    let (pool, schema) = seeded_database("adminlist").await;
    other_namespace_member(&pool).await;
    let empty = list_factors(&pool, SCOPE, USER).await.expect("list");
    assert_eq!(
        (empty.user_id, empty.totp, empty.recovery_codes, empty.mfa_locked_until, empty.password),
        (USER, None, 0, None, true)
    );
    assert!(empty.passkeys.is_empty() && empty.oidc_links.is_empty());

    let session = issue(&pool).await;
    let assertion = super::oidc::assertion_for("subject-42", "link");
    let identity =
        rp::link(&pool, SCOPE, &session.token, &assertion, password_step_up()).await.expect("link");
    let totp = enroll_totp(&pool, USER).await;
    let (_, passkey) = add_passkey(&pool, USER, ORG, "YubiKey \"blue\"").await;
    let (_, revoked) = add_passkey(&pool, USER, ORG, "old phone").await;
    sqlx::query("UPDATE credentials SET state = 'Revoked' WHERE id = $1")
        .bind(revoked)
        .execute(&pool)
        .await
        .expect("revoke one passkey");
    // Another org's passkey of the same user belongs to another namespace.
    add_passkey(&pool, USER, OTHER_ORG, "elsewhere").await;
    sqlx::query(
        "UPDATE credentials SET state = 'Revoked' WHERE id IN (
             SELECT id FROM credentials WHERE kind = 'recovery_code' ORDER BY id LIMIT 3)",
    )
    .execute(&pool)
    .await
    .expect("spend three codes");
    lock_out(&pool, USER).await;

    let report = list_factors(&pool, SCOPE, USER).await.expect("list");
    let enrolled = report.totp.expect("TOTP");
    assert_eq!((enrolled.credential_id, enrolled.state), (totp, CredentialState::Active));
    assert_eq!(report.recovery_codes, 7);
    assert!(report.mfa_locked_until.is_some());
    assert!(report.password);
    let keys: Vec<_> = report
        .passkeys
        .iter()
        .map(|key| (key.credential_id, key.label.as_str(), key.state, key.discoverable))
        .collect();
    assert_eq!(
        keys,
        [
            (passkey, "YubiKey \"blue\"", CredentialState::Active, Some(true)),
            (revoked, "old phone", CredentialState::Revoked, Some(true)),
        ]
    );
    assert!(report.passkeys.iter().all(|key| key.last_used_at.is_none()));
    assert_eq!(report.oidc_links.len(), 1);
    let link = &report.oidc_links[0];
    assert_eq!(link.identity_id, identity);
    assert_eq!(link.issuer, "https://issuer.example");
    let shown = format!("{report:?}");
    for secret in ["subject-42", "recovery-digest", "|"] {
        assert!(!shown.contains(secret), "{secret} leaked: {shown}");
    }
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn reset_mfa_previews_then_lets_the_next_login_skip_the_second_factor() {
    let (pool, schema) = seeded_database("adminreset").await;
    let totp = enroll_totp(&pool, USER).await;
    assert!(mfa_required(&pool).await, "an outstanding challenge");
    lock_out(&pool, USER).await;
    let session = issue_session_before_reset(&pool).await;

    let before = footprint(&pool).await;
    let preview = reset_mfa(&pool, SCOPE, USER, false).await.expect("preview");
    assert_eq!(preview.totp, Some((totp, CredentialState::Active)));
    assert_eq!((preview.recovery_codes, preview.challenges, preview.lock_cleared), (10, 1, true));
    assert_eq!(preview.remaining_passkeys, 0);
    assert!(preview.changed());
    assert_eq!(footprint(&pool).await, before, "a preview writes nothing");

    let applied = reset_mfa(&pool, SCOPE, USER, true).await.expect("apply");
    assert_eq!(applied, preview);
    assert_eq!(state_of(&pool, totp).await, CredentialState::Revoked);
    assert_eq!(active_recovery_codes(&pool).await, 0);
    let locks: i64 = sqlx::query_scalar("SELECT count(*) FROM mfa_login_locks")
        .fetch_one(&pool)
        .await
        .expect("locks");
    assert_eq!(locks, 0);
    let challenges: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM tokens WHERE kind = 'mfa_challenge' AND state = 'Issued'",
    )
    .fetch_one(&pool)
    .await
    .expect("challenges");
    assert_eq!(challenges, 0);
    let events = events_of(&pool, "MfaReset").await;
    assert_eq!(events.len(), 1);
    let (actor, subject, subject_id, meta) = &events[0];
    assert_eq!((actor.as_str(), subject.as_str(), *subject_id), ("operator", "user", USER));
    assert_eq!(meta["totp_credential_id"], totp.to_string());
    assert_eq!(
        (meta["recovery_codes"].as_i64(), meta["lock_cleared"].as_bool()),
        (Some(10), Some(true))
    );

    // As with the member's own removal, existing sessions stay.
    load_session(&pool, &session).await.expect("session kept");
    assert!(!mfa_required(&pool).await, "the next login skips the second factor");

    let again = reset_mfa(&pool, SCOPE, USER, true).await.expect("repeat");
    assert!(!again.changed());
    assert_eq!(events_of(&pool, "MfaReset").await.len(), 1, "nothing changed, nothing logged");
    cleanup(&pool, &schema).await;
}

/// A session issued straight to the seeded password credential, standing for
/// one the member signed in with before losing the phone.
async fn issue_session_before_reset(pool: &PgPool) -> SessionToken {
    let (credential, identity) = seeded_binding(pool).await;
    preexisting_bound_session(pool, USER, identity, credential).await
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn reset_mfa_burns_recovery_codes_but_leaves_passkeys_to_answer_the_prompt() {
    let (pool, schema) = seeded_database("adminresetkey").await;
    let member = issue(&pool).await;
    enroll_totp(&pool, USER).await;
    let (_, passkey) = add_passkey(&pool, USER, ORG, "laptop").await;
    let reset = reset_mfa(&pool, SCOPE, USER, true).await.expect("reset");
    assert_eq!((reset.recovery_codes, reset.remaining_passkeys), (10, 1));
    assert_eq!(state_of(&pool, passkey).await, CredentialState::Active);
    assert!(mfa_required(&pool).await, "the passkey is still a second factor");
    // The reset burned the codes the passkey had: the next enrollment must
    // hand out a fresh set rather than assume one exists.
    let key = TotpKey::new(&[7; 32]).expect("key");
    let (_, _, codes) = super::oidc::enroll_through_api(&pool, &member.token, &key).await;
    assert_eq!(codes.len(), 10);
    assert_eq!(active_recovery_codes(&pool).await, 10);
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn revoking_a_passkey_ends_its_sessions_and_retires_the_last_factors_codes() {
    let (pool, schema) = seeded_database("adminpasskey").await;
    let password = issue(&pool).await;
    let (identity, passkey) = add_passkey(&pool, USER, ORG, "laptop").await;
    sqlx::query(
        "INSERT INTO credentials (user_id, kind, state, secret_hash)
         SELECT $1, 'recovery_code', 'Active', 'recovery-digest-' || n
         FROM generate_series(1, 10) n",
    )
    .bind(USER)
    .execute(&pool)
    .await
    .expect("codes of the passkey");
    let token = passkey_session(&pool, identity, passkey).await;
    load_session(&pool, &token).await.expect("passkey session");

    let before = footprint(&pool).await;
    let preview = revoke_credential(&pool, SCOPE, USER, passkey, false).await.expect("preview");
    assert_eq!(preview.login, RevokedLogin::Passkey { label: "laptop".to_owned() });
    assert_eq!((preview.identity_id, preview.sessions, preview.recovery_codes), (identity, 1, 10));
    assert!(!preview.last_login, "the password remains");
    assert_eq!(footprint(&pool).await, before, "a preview writes nothing");
    load_session(&pool, &token).await.expect("preview keeps the session");

    let applied = revoke_credential(&pool, SCOPE, USER, passkey, true).await.expect("apply");
    assert_eq!(applied, preview);
    assert_eq!(state_of(&pool, passkey).await, CredentialState::Revoked);
    assert!(load_session(&pool, &token).await.is_err(), "its session ended");
    load_session(&pool, &password.token).await.expect("other sessions stay");
    assert_eq!(active_recovery_codes(&pool).await, 0);
    let removed = events_of(&pool, "PasskeyRemoved").await;
    assert_eq!(removed.len(), 1);
    let (actor, subject, subject_id, meta) = &removed[0];
    assert_eq!(
        (actor.as_str(), subject.as_str(), *subject_id),
        ("operator", "credential", passkey)
    );
    assert_eq!((meta["sessions"].as_i64(), meta["last_login"].as_bool()), (Some(1), Some(false)));
    let revokes: Vec<_> = events_of(&pool, "Revoke").await;
    assert!(
        revokes
            .iter()
            .any(|(actor, _, _, meta)| actor == "operator" && meta["reason"] == "operator")
    );

    assert!(matches!(
        revoke_credential(&pool, SCOPE, USER, passkey, true).await,
        Err(AdminFactorError::AlreadyRevoked(id)) if id == passkey
    ));
    cleanup(&pool, &schema).await;
}

const ROTATE: &str = "SELECT outcome FROM rotate_session($1, $2, 3600, 7200, 0, 0)";

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn revoking_a_passkey_ends_the_sessions_it_answered_mfa_for_even_mid_rotation() {
    let (pool, schema) = seeded_database("adminfactor").await;
    let (password, identity) = seeded_binding(&pool).await;
    let bystander = issue(&pool).await;
    let (_, passkey) = add_passkey(&pool, USER, ORG, "laptop").await;
    // A password login whose second factor was the passkey.
    let first = SessionToken::generate().expect("token");
    sqlx::query(
        "INSERT INTO sessions (user_id, org_id, app_id, state, token_digest, credential_id,
                               identity_id, amr, factor_credential_id, expires_at)
         VALUES ($1, $2, $3, 'Issued', $4, $5, $6, ARRAY['pwd', 'hwk'], $7,
                 clock_timestamp() + interval '1 hour')",
    )
    .bind(USER)
    .bind(ORG)
    .bind(APP)
    .bind(&first.digest().as_bytes()[..])
    .bind(password)
    .bind(identity)
    .bind(passkey)
    .execute(&pool)
    .await
    .expect("password-and-passkey session");
    // Rotation hands the factor on to the successor.
    let second = SessionToken::generate().expect("token");
    let outcome: String = sqlx::query_scalar(ROTATE)
        .bind(&first.digest().as_bytes()[..])
        .bind(&second.digest().as_bytes()[..])
        .fetch_one(&pool)
        .await
        .expect("rotate");
    assert_eq!(outcome, "rotated");
    let inherited: Option<Uuid> =
        sqlx::query_scalar("SELECT factor_credential_id FROM sessions WHERE token_digest = $1")
            .bind(&second.digest().as_bytes()[..])
            .fetch_one(&pool)
            .await
            .expect("successor");
    assert_eq!(inherited, Some(passkey));

    // A rotation in flight when the operator revokes: its successor must end
    // too. The successor's foreign key share-locks the user row, which the
    // revocation locks for update, so the revocation waits for the commit.
    let mut held = pool.begin().await.expect("rotation transaction");
    let third = SessionToken::generate().expect("token");
    let outcome: String = sqlx::query_scalar(ROTATE)
        .bind(&second.digest().as_bytes()[..])
        .bind(&third.digest().as_bytes()[..])
        .fetch_one(&mut *held)
        .await
        .expect("held rotation");
    assert_eq!(outcome, "rotated");
    let revoking = tokio::spawn({
        let pool = pool.clone();
        async move { revoke_credential(&pool, SCOPE, USER, passkey, true).await }
    });
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let waiting: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity
                            WHERE application_name = $1 AND wait_event_type = 'Lock')",
        )
        .bind(schema.to_string())
        .fetch_one(&pool)
        .await
        .expect("lock waits");
        if waiting {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "the revocation never waited");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    held.commit().await.expect("commit rotation");
    let revoked = revoking.await.expect("join").expect("revoke");
    assert_eq!(revoked.sessions, 3, "both predecessors and the late successor");
    for token in [&first, &second, &third] {
        let state: String =
            sqlx::query_scalar("SELECT state FROM sessions WHERE token_digest = $1")
                .bind(&token.digest().as_bytes()[..])
                .fetch_one(&pool)
                .await
                .expect("session");
        assert_eq!(state, "Revoked");
    }
    assert!(load_session(&pool, &third).await.is_err());
    assert_eq!(events_of(&pool, "Revoke").await.len(), 3, "one event per session");
    load_session(&pool, &bystander.token).await.expect("a password-only session stays");
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn revoking_an_oidc_link_ends_its_sessions_and_releases_the_subject() {
    let (pool, schema) = seeded_database("adminoidc").await;
    let password = issue(&pool).await;
    let assertion = super::oidc::assertion_for("shared", "link");
    let identity = rp::link(&pool, SCOPE, &password.token, &assertion, password_step_up())
        .await
        .expect("link");
    let federated = federated_login(&pool, "shared", "login", false).await;
    let credential: Uuid = sqlx::query_scalar(
        "SELECT id FROM credentials WHERE identity_id = $1 AND kind = 'federated'",
    )
    .bind(identity)
    .fetch_one(&pool)
    .await
    .expect("federated credential");
    // A federated login waiting for its second factor.
    let challenge: Uuid = sqlx::query_scalar(
        "INSERT INTO tokens (user_id, org_id, app_id, identity_id, mfa_credential_id, kind,
                             state, token_digest, expires_at)
         VALUES ($1, $2, $3, $4, $5, 'mfa_challenge', 'Issued',
                 uuid_send(uuidv7()) || uuid_send(uuidv7()),
                 clock_timestamp() + interval '5 minutes')
         RETURNING id",
    )
    .bind(USER)
    .bind(ORG)
    .bind(APP)
    .bind(identity)
    .bind(credential)
    .fetch_one(&pool)
    .await
    .expect("pending challenge");

    let before = footprint(&pool).await;
    let preview = revoke_credential(&pool, SCOPE, USER, credential, false).await.expect("preview");
    assert_eq!(preview.login, RevokedLogin::Federated { issuer: "https://issuer.example".into() });
    assert_eq!((preview.identity_id, preview.sessions, preview.last_login), (identity, 1, false));
    assert_eq!(footprint(&pool).await, before, "a preview writes nothing");

    revoke_credential(&pool, SCOPE, USER, credential, true).await.expect("apply");
    assert!(load_session(&pool, &federated.token).await.is_err(), "its session ended");
    let challenge_state: String = sqlx::query_scalar("SELECT state FROM tokens WHERE id = $1")
        .bind(challenge)
        .fetch_one(&pool)
        .await
        .expect("challenge");
    assert_eq!(challenge_state, "Revoked", "its waiting login is cancelled");
    load_session(&pool, &password.token).await.expect("password session stays");
    let (state, value): (String, String) =
        sqlx::query_as("SELECT state, value FROM identities WHERE id = $1")
            .bind(identity)
            .fetch_one(&pool)
            .await
            .expect("tombstone");
    assert_eq!((state.as_str(), value), ("Disabled", format!("unlinked:{identity}")));
    let unlinked = events_of(&pool, "OidcUnlinked").await;
    let (actor, subject, subject_id, _) = unlinked.last().expect("unlink event");
    assert_eq!((actor.as_str(), subject.as_str(), *subject_id), ("operator", "identity", identity));

    // The subject no longer signs in, and can be linked again.
    assert!(
        rp::federated_login(
            &pool,
            SCOPE,
            SessionTtl::from_secs(3600).expect("ttl"),
            &super::oidc::assertion_for("shared", "stale"),
            &super::oidc::provider(false),
        )
        .await
        .is_err()
    );
    let relinked = rp::link(
        &pool,
        SCOPE,
        &password.token,
        &super::oidc::assertion_for("shared", "relink"),
        password_step_up(),
    )
    .await
    .expect("relink");
    assert_ne!(relinked, identity);
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn an_operator_may_remove_the_last_login_and_is_told_so() {
    let (pool, schema) = seeded_database("adminlast").await;
    let member = federated_login(&pool, "only-login", "signup", true).await;
    let (identity, credential): (Uuid, Uuid) =
        sqlx::query_as("SELECT identity_id, credential_id FROM sessions WHERE id = $1")
            .bind(member.session_id)
            .fetch_one(&pool)
            .await
            .expect("binding");
    // The member path refuses: no other login remains.
    assert!(
        rp::unlink(
            &pool,
            SCOPE,
            &member.token,
            identity,
            rp::StepUp { password: None, code: None, key: None, passkey: None }
        )
        .await
        .is_err()
    );
    let revoked =
        revoke_credential(&pool, SCOPE, member.user_id, credential, true).await.expect("revoke");
    assert!(revoked.last_login);
    assert_eq!(revoked.sessions, 1);
    let unlinked = events_of(&pool, "OidcUnlinked").await;
    assert_eq!(unlinked.last().expect("event").3["last_login"], true);
    let links = list_factors(&pool, SCOPE, member.user_id).await.expect("list").oidc_links;
    assert_eq!(links.len(), 0, "{links:?}");
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn users_and_credentials_outside_the_namespace_are_refused() {
    let (pool, schema) = seeded_database("adminscope").await;
    other_namespace_member(&pool).await;
    enroll_totp(&pool, OTHER_USER).await;
    let (_, foreign) = add_passkey(&pool, OTHER_USER, OTHER_ORG, "theirs").await;
    // The seeded user's own passkey, but registered in the other org.
    let (_, elsewhere) = add_passkey(&pool, USER, OTHER_ORG, "elsewhere").await;
    let (password, _) = seeded_binding(&pool).await;
    let before = footprint(&pool).await;

    let unknown = |result: Result<_, AdminFactorError>| {
        assert!(matches!(result, Err(AdminFactorError::UnknownUser(_))), "{result:?}");
    };
    unknown(list_factors(&pool, SCOPE, OTHER_USER).await.map(|_| ()));
    unknown(reset_mfa(&pool, SCOPE, OTHER_USER, true).await.map(|_| ()));
    unknown(revoke_credential(&pool, SCOPE, OTHER_USER, foreign, true).await.map(|_| ()));
    unknown(list_factors(&pool, OTHER_SCOPE, USER).await.map(|_| ()));
    unknown(reset_mfa(&pool, SCOPE, Uuid::nil(), true).await.map(|_| ()));
    for credential in [foreign, elsewhere, password, Uuid::nil()] {
        let result = revoke_credential(&pool, SCOPE, USER, credential, true).await;
        assert!(
            matches!(result, Err(AdminFactorError::UnknownCredential(id)) if id == credential),
            "{result:?}"
        );
    }
    assert_eq!(footprint(&pool).await, before, "refusals write nothing");
    cleanup(&pool, &schema).await;
}
