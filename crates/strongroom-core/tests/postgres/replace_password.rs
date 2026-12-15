use super::*;
use strongroom_core::auth::provision::{
    ProvisionError, ProvisionReceipt, ProvisionRequest, provision_password,
};
use strongroom_core::auth::replacement::{
    PasswordReplacement, ReplacementError, ReplacementOutcome, replace_password,
};

use super::passwords::{LEGACY, attempt, wait_for_login};
use super::provision::{FIXTURE as IMPORT, counts, import};
use super::session_access::denied;

const REPLACEMENT: &str = include_str!("../fixtures/replace_password.toml");
/// Ruby bcrypt 3.1.22 fixture for "replaced-pässword", as in the document.
const REPLACED: &str = "$2a$04$rIBiYCHOK6JVlpcC0UDRDuZ82BnD1p6V8uXxMg7KeIme1UV5MLlxi";
const IMPORTED: &str = "imported@example.test";
const OLD_PASSWORD: &str = "legacy-pässword";
const NEW_PASSWORD: &str = "replaced-pässword";
/// A well-formed bcrypt record for no password in particular.
const OTHER_BCRYPT: &str = "$2a$04$rIBiYCHOK6JVlpcC0UDRDuZ82BnD1p6V8uXxMg7KeIme1UV5MLlxa";

/// Actor and subject types, subject, revoked credential, org and app.
type AuditRow = (String, String, Option<Uuid>, Option<Uuid>, Option<Uuid>, Option<Uuid>);

async fn replace(
    pool: &PgPool,
    document: &str,
    apply: bool,
) -> Result<ReplacementOutcome, ReplacementError> {
    let request = PasswordReplacement::from_toml(document).expect("replacement request");
    replace_password(pool, &request, apply).await
}

/// Row counts plus every credential's ID, state and creating transaction: equal
/// snapshots mean no row was inserted, updated or deleted.
async fn snapshot(pool: &PgPool) -> ((i64, i64, i64, i64, i64, i64), Vec<(Uuid, String, String)>) {
    let credentials = sqlx::query_as("SELECT id, state, xmin::text FROM credentials ORDER BY id")
        .fetch_all(pool)
        .await
        .expect("credential rows");
    (counts(pool).await, credentials)
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn replacement_retires_the_old_password_and_every_session_it_issued() {
    assert!(REPLACEMENT.contains(REPLACED));
    let (pool, schema) = seeded_database("replace").await;
    let receipt = import(&pool, IMPORT, true).await;
    let first = attempt(&pool, IMPORTED, OLD_PASSWORD).await.expect("imported password");
    // A rotated successor and a second login: both bound to the same credential.
    let successor = rotated(rotate_session(&pool, &first.token, sessions()).await.expect("rotate"));
    let second = attempt(&pool, IMPORTED, OLD_PASSWORD).await.expect("second login");
    let before = snapshot(&pool).await;

    let preview = replace(&pool, REPLACEMENT, false).await.expect("preview");
    assert_matches!(
        preview,
        ReplacementOutcome::Replaced { user_id, identity_id, revoked_credential_id, .. }
            if user_id == receipt.user_id && identity_id == receipt.identity_id
                && revoked_credential_id == receipt.credential_id
    );
    assert_eq!(snapshot(&pool).await, before, "a preview rolls back every write");
    load_session(&pool, &successor.token).await.expect("a preview keeps sessions");

    let applied = replace(&pool, REPLACEMENT, true).await.expect("apply");
    let ReplacementOutcome::Replaced { user_id, identity_id, credential_id, revoked_credential_id } =
        applied
    else {
        panic!("expected a replacement, got {applied:?}");
    };
    assert_eq!(
        (user_id, identity_id, revoked_credential_id),
        (receipt.user_id, receipt.identity_id, receipt.credential_id)
    );
    assert_ne!(credential_id, receipt.credential_id);
    let slot: Vec<(Uuid, Uuid, String, bool)> = sqlx::query_as(
        "SELECT id, identity_id, state, secret_hash = $2 FROM credentials
         WHERE user_id = $1 ORDER BY created_at, id",
    )
    .bind(receipt.user_id)
    .bind(REPLACED)
    .fetch_all(&pool)
    .await
    .expect("password slot");
    assert_eq!(
        slot,
        [
            (receipt.credential_id, receipt.identity_id, "Revoked".to_owned(), false),
            (credential_id, receipt.identity_id, "Active".to_owned(), true),
        ]
    );

    // Revocation alone ends them: the session rows are not written, and every
    // read and rotation refuses them because their credential is not Active.
    for token in [&successor.token, &second.token] {
        denied(&pool, token).await;
    }
    let untouched: Vec<String> =
        sqlx::query_scalar("SELECT state FROM sessions WHERE id = ANY($1) ORDER BY id")
            .bind(vec![successor.session.session_id, second.session_id])
            .fetch_all(&pool)
            .await
            .expect("session states");
    assert_eq!(untouched, ["Issued", "Issued"]);
    assert_matches!(
        attempt(&pool, IMPORTED, OLD_PASSWORD).await,
        Err(Error::Auth(AuthError::InvalidCredentials))
    );
    let fresh = attempt(&pool, IMPORTED, NEW_PASSWORD).await.expect("new password logs in");
    assert_eq!(fresh.user_id, receipt.user_id);
    load_session(&pool, &fresh.token).await.expect("its session resolves");

    let audit: Vec<AuditRow> = sqlx::query_as(
        "SELECT actor_type, subject_type, subject_id, (meta->>'revoked_credential_id')::uuid,
                    org_id, app_id
             FROM events WHERE event_type = 'PasswordReplace'",
    )
    .fetch_all(&pool)
    .await
    .expect("replacement audit");
    assert_eq!(
        audit,
        [(
            "provisioner".to_owned(),
            "credential".to_owned(),
            Some(credential_id),
            Some(receipt.credential_id),
            Some(ORG),
            Some(APP),
        )]
    );
    let leaked: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM events WHERE meta::text LIKE '%$2%' OR meta::text LIKE '%argon%'",
    )
    .fetch_one(&pool)
    .await
    .expect("secret-free audit");
    assert_eq!(leaked, 0);
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn same_hash_is_unchanged_and_refusals_write_nothing() {
    let (pool, schema) = seeded_database("replacenoop").await;
    let receipt = import(&pool, IMPORT, true).await;
    // The hash the import stored, before any login upgraded it.
    let imported = REPLACEMENT.replace(REPLACED, LEGACY);
    let before = snapshot(&pool).await;
    for apply in [false, true] {
        assert_eq!(
            replace(&pool, &imported, apply).await.expect("same hash"),
            ReplacementOutcome::Unchanged {
                user_id: receipt.user_id,
                identity_id: receipt.identity_id,
                credential_id: receipt.credential_id,
            }
        );
        assert_eq!(snapshot(&pool).await, before);
    }
    let ReplacementOutcome::Replaced { credential_id, .. } =
        replace(&pool, REPLACEMENT, true).await.expect("replace")
    else {
        panic!("a new hash must replace");
    };
    let replaced = snapshot(&pool).await;
    for apply in [false, true] {
        assert_eq!(
            replace(&pool, REPLACEMENT, apply).await.expect("retry"),
            ReplacementOutcome::Unchanged {
                user_id: receipt.user_id,
                identity_id: receipt.identity_id,
                credential_id,
            },
            "a retry is idempotent"
        );
        assert_eq!(snapshot(&pool).await, replaced);
    }

    // The binding is the only locator: no fallback through the identity, and the
    // seeded principal, which was never imported, cannot be reached at all.
    for document in [
        REPLACEMENT.replace("user-42", "user-43"),
        REPLACEMENT.replace("source = \"fixture\"", "source = \"other\""),
        REPLACEMENT.replace("000000000001\"", "000000000099\""),
        REPLACEMENT.replace("000000000002\"", "000000000099\""),
    ] {
        assert_matches!(
            replace(&pool, &document, true).await,
            Err(ReplacementError::UnknownBinding),
            "{document}"
        );
        assert_eq!(snapshot(&pool).await, replaced);
    }

    // An import whose credential started revoked has nothing to replace, and a
    // replacement must not quietly enable password login for it.
    let revoked = IMPORT
        .replace("user-42", "user-43")
        .replace("imported@", "revoked@")
        .replace("credential_state = \"Active\"", "credential_state = \"Revoked\"");
    import(&pool, &revoked, true).await;
    let before = snapshot(&pool).await;
    for apply in [false, true] {
        assert_matches!(
            replace(&pool, &REPLACEMENT.replace("user-42", "user-43"), apply).await,
            Err(ReplacementError::NoActiveCredential)
        );
        assert_eq!(snapshot(&pool).await, before);
    }
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn replaying_the_original_import_after_a_replacement_writes_nothing() {
    let (pool, schema) = seeded_database("replacereplay").await;
    let receipt = import(&pool, IMPORT, true).await;
    replace(&pool, REPLACEMENT, true).await.expect("replace");
    let replaced = snapshot(&pool).await;
    // The original receipt, still naming the credential it created, now revoked.
    for apply in [false, true] {
        assert_eq!(
            import(&pool, IMPORT, apply).await,
            ProvisionReceipt { created: false, ..receipt }
        );
        assert_eq!(snapshot(&pool).await, replaced, "a replay neither writes nor resurrects");
    }
    // An import carrying the new hash still conflicts: it is never a second way
    // to replace a password.
    let changed = ProvisionRequest::from_toml(&IMPORT.replace(LEGACY, REPLACED)).expect("request");
    assert_matches!(
        provision_password(&pool, &changed, true).await,
        Err(ProvisionError::BindingConflict)
    );
    assert_eq!(snapshot(&pool).await, replaced);
    assert_matches!(
        attempt(&pool, IMPORTED, OLD_PASSWORD).await,
        Err(Error::Auth(AuthError::InvalidCredentials))
    );
    attempt(&pool, IMPORTED, NEW_PASSWORD).await.expect("the replacement survives the replay");
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn replacement_and_login_serialize_on_the_user_in_either_order() {
    let (pool, schema) = seeded_database("replacelocks").await;
    let receipt = import(&pool, IMPORT, true).await;

    // A replacement holding its locks: the login verified the old password from
    // a lock-free snapshot, waits, and must then refuse it rather than issue.
    let mut replacement = pool.begin().await.expect("replacement");
    let blocker: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *replacement)
        .await
        .expect("replacement PID");
    sqlx::query(
        "SELECT * FROM replace_provisioned_password($1, $2, 'fixture', 'user-42', $3, NULL)",
    )
    .bind(ORG)
    .bind(APP)
    .bind(REPLACED)
    .execute(&mut *replacement)
    .await
    .expect("held replacement");
    let (login, ()) = tokio::join!(attempt(&pool, IMPORTED, OLD_PASSWORD), async {
        wait_for_login(&pool, blocker).await;
        replacement.commit().await.expect("commit replacement");
    });
    assert_matches!(login, Err(Error::Auth(AuthError::InvalidCredentials)));

    // A login between login_context's two statements: it holds the user row and
    // has yet to lock the credential. The replacement must queue on the user,
    // holding nothing the login needs next; taking the credential first would
    // make this a deadlock.
    let mut login = pool.begin().await.expect("login");
    let blocker: i32 =
        sqlx::query_scalar("SELECT pg_backend_pid()").fetch_one(&mut *login).await.expect("PID");
    sqlx::query(
        "SELECT u.id FROM identities i JOIN users u ON u.id = i.user_id
         WHERE i.org_id = $1 AND i.kind = 'email' AND i.value = $2 FOR UPDATE OF u",
    )
    .bind(ORG)
    .bind(IMPORTED)
    .execute(&mut *login)
    .await
    .expect("login's user lock");
    let token = SessionToken::generate().expect("token");
    let back = PasswordReplacement::from_toml(&REPLACEMENT.replace(REPLACED, LEGACY))
        .expect("another replacement");
    let (replaced, credential) = tokio::join!(replace_password(&pool, &back, true), async {
        wait_for_login(&pool, blocker).await;
        let (credential, identity): (Uuid, Uuid) = sqlx::query_as(
            "SELECT credential_id, identity_id FROM login_context($1, $2, 'email', $3)",
        )
        .bind(ORG)
        .bind(APP)
        .bind(IMPORTED)
        .fetch_one(&mut *login)
        .await
        .expect("the login's credential lock is free while the replacement waits");
        sqlx::query(
            "INSERT INTO sessions (user_id, org_id, app_id, state, token_digest, credential_id,
                                   identity_id, expires_at)
             VALUES ($1, $2, $3, 'Issued', $4, $5, $6, clock_timestamp() + interval '1 hour')",
        )
        .bind(receipt.user_id)
        .bind(ORG)
        .bind(APP)
        .bind(&token.digest().as_bytes()[..])
        .bind(credential)
        .bind(identity)
        .execute(&mut *login)
        .await
        .expect("issue while the replacement waits");
        login.commit().await.expect("commit login");
        credential
    });
    assert_matches!(
        replaced,
        Ok(ReplacementOutcome::Replaced { revoked_credential_id, .. })
            if revoked_credential_id == credential
    );
    denied(&pool, &token).await;
    attempt(&pool, IMPORTED, OLD_PASSWORD).await.expect("replaced back");
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn a_failed_audit_rolls_back_the_whole_replacement() {
    let (pool, schema) = seeded_database("replaceaudit").await;
    import(&pool, IMPORT, true).await;
    sqlx::raw_sql(AssertSqlSafe(format!(
        "CREATE FUNCTION {schema}.fail_replace() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN RAISE EXCEPTION 'injected audit failure'; END $$;
         CREATE TRIGGER fail_replace BEFORE INSERT ON {schema}.events
         FOR EACH ROW WHEN (NEW.event_type = 'PasswordReplace')
         EXECUTE FUNCTION {schema}.fail_replace()"
    )))
    .execute(&pool)
    .await
    .expect("audit failure injection");
    let before = snapshot(&pool).await;
    for apply in [false, true] {
        assert_matches!(
            replace(&pool, REPLACEMENT, apply).await,
            Err(ReplacementError::Database(_))
        );
        assert_eq!(snapshot(&pool).await, before);
    }
    attempt(&pool, IMPORTED, OLD_PASSWORD).await.expect("the old password still holds");
    cleanup(&pool, &schema).await;
}

/// The service API's replacement: conditional on the hash the importer last set.
async fn replace_expecting(
    pool: &PgPool,
    expected: &str,
    hash: &str,
) -> Result<ReplacementOutcome, ReplacementError> {
    let fields = serde_json::from_value(serde_json::json!({
        "source": "fixture", "external_id": "user-42",
        "expected_password_hash": expected, "password_hash": hash,
    }))
    .expect("replacement fields");
    let request = PasswordReplacement::scoped(ORG, APP, fields).expect("scoped replacement");
    replace_password(pool, &request, true).await
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn a_conditional_replacement_never_overwrites_a_password_the_kernel_took_over() {
    let (pool, schema) = seeded_database("replacecas").await;
    let receipt = import(&pool, IMPORT, true).await;
    let before = snapshot(&pool).await;
    // The importer believes another hash is current: nothing is written.
    assert_matches!(
        replace_expecting(&pool, REPLACED, OTHER_BCRYPT).await,
        Err(ReplacementError::CredentialChanged)
    );
    assert_eq!(snapshot(&pool).await, before);
    assert_matches!(
        replace_expecting(&pool, REPLACED, LEGACY).await,
        Ok(ReplacementOutcome::Unchanged { .. }),
        "the hash already active is unchanged whatever was expected"
    );
    assert_eq!(snapshot(&pool).await, before);

    let ReplacementOutcome::Replaced { credential_id, revoked_credential_id, .. } =
        replace_expecting(&pool, LEGACY, REPLACED).await.expect("replace")
    else {
        panic!("the expected hash must be replaced");
    };
    assert_eq!(revoked_credential_id, receipt.credential_id);
    // A retry after a lost answer finds its own hash active.
    assert_eq!(
        replace_expecting(&pool, LEGACY, REPLACED).await.expect("retry"),
        ReplacementOutcome::Unchanged {
            user_id: receipt.user_id,
            identity_id: receipt.identity_id,
            credential_id,
        }
    );

    // A login upgrades the bcrypt hash to Argon2id: the kernel owns the
    // password now, and the importer's older hash never comes back.
    attempt(&pool, IMPORTED, NEW_PASSWORD).await.expect("login upgrades the hash");
    let upgraded = snapshot(&pool).await;
    assert_matches!(
        replace_expecting(&pool, REPLACED, LEGACY).await,
        Err(ReplacementError::CredentialChanged)
    );
    assert_eq!(snapshot(&pool).await, upgraded);
    attempt(&pool, IMPORTED, NEW_PASSWORD).await.expect("the kernel's password still logs in");
    // The unconditional operator replacement still overrides it.
    assert_matches!(
        replace(&pool, &REPLACEMENT.replace(REPLACED, LEGACY), true).await,
        Ok(ReplacementOutcome::Replaced { .. })
    );
    attempt(&pool, IMPORTED, OLD_PASSWORD).await.expect("the operator's hash");
    assert!(
        !publicly_executable(&pool, "replace_provisioned_password(uuid,uuid,text,text,text,text)")
            .await
    );
    cleanup(&pool, &schema).await;
}

/// A replacement document naming the member by username.
fn by_username(username: &str, hash: &str) -> String {
    format!(
        "org_id = \"{ORG}\"\napp_id = \"{APP}\"\nusername = \"{username}\"\n\
         password_hash = \"{hash}\"\n"
    )
}

async fn named_login(pool: &PgPool, username: &str, password: &str) -> Result<LoginResult, Error> {
    login_with_password(
        pool,
        LoginRequest {
            org_id: ORG,
            app_id: APP,
            identity_kind: "username",
            identity: username,
            password,
        },
        SessionTtl::from_secs(3600).expect("ttl"),
    )
    .await
}

/// A username account has no address for a recovery link and no provisioning
/// binding: the operator names it by the username, and only by a live one.
#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn a_registered_username_gets_a_new_password_from_the_operator() {
    use strongroom_core::auth::account_control::change_username;
    use strongroom_core::auth::registration::{RegistrationRequest, register_username};
    use strongroom_core::config::PasswordPolicy;

    use super::registration::{NEW_USER_PASSWORD, scope};

    let (pool, schema) = seeded_database("replaceusername").await;
    let request = RegistrationRequest {
        external_id: "app-user-30",
        identity_kind: "username",
        identity: "mac-mini-2012",
        password: Some(NEW_USER_PASSWORD),
    };
    let receipt = register_username(&pool, scope(0), request, &PasswordPolicy::default())
        .await
        .expect("registered");
    let session = named_login(&pool, "mac-mini-2012", NEW_USER_PASSWORD).await.expect("login");
    let before = snapshot(&pool).await;

    // Nobody holds the name, the name is not one, or the document names two.
    assert_matches!(
        replace(&pool, &by_username("mac-mini-2013", REPLACED), true).await,
        Err(ReplacementError::UnknownUsername)
    );
    for document in [
        by_username("Mac-Mini-2012", REPLACED),
        by_username("ab", REPLACED),
        format!("{}source = \"fixture\"\n", by_username("mac-mini-2012", REPLACED)),
        format!(
            "{}source = \"fixture\"\nexternal_id = \"user-42\"\n",
            by_username("mac-mini-2012", REPLACED)
        ),
    ] {
        assert_matches!(
            PasswordReplacement::from_toml(&document),
            Err(ReplacementError::InvalidDocument),
            "{document}"
        );
    }
    // Another namespace's app does not reach the member.
    let foreign =
        by_username("mac-mini-2012", REPLACED).replace(&APP.to_string(), &ORG.to_string());
    assert_matches!(replace(&pool, &foreign, true).await, Err(ReplacementError::UnknownUsername));

    let preview =
        replace(&pool, &by_username("mac-mini-2012", REPLACED), false).await.expect("preview");
    assert_matches!(
        preview,
        ReplacementOutcome::Replaced { user_id, identity_id, .. }
            if user_id == receipt.user_id && identity_id == receipt.identity_id
    );
    assert_eq!(snapshot(&pool).await, before, "a preview rolls back");

    let applied =
        replace(&pool, &by_username("mac-mini-2012", REPLACED), true).await.expect("applied");
    let ReplacementOutcome::Replaced { user_id, identity_id, credential_id, .. } = applied else {
        panic!("expected a replacement, got {applied:?}");
    };
    assert_eq!((user_id, identity_id), (receipt.user_id, receipt.identity_id));
    // The old password and the session it issued are gone; the new one logs in.
    assert_matches!(
        named_login(&pool, "mac-mini-2012", NEW_USER_PASSWORD).await,
        Err(Error::Auth(AuthError::InvalidCredentials))
    );
    assert!(load_session(&pool, &session.token).await.is_err());
    let fresh = named_login(&pool, "mac-mini-2012", NEW_PASSWORD).await.expect("new password");
    assert_eq!(fresh.user_id, receipt.user_id);
    let audit: Vec<AuditRow> = sqlx::query_as(
        "SELECT actor_type, subject_type, subject_id, (meta->>'revoked_credential_id')::uuid,
                org_id, app_id
         FROM events WHERE event_type = 'PasswordReplace'",
    )
    .fetch_all(&pool)
    .await
    .expect("replacement audit");
    assert_matches!(
        audit.as_slice(),
        [(actor, subject, Some(new), Some(_), Some(ORG), Some(APP))]
            if actor == "provisioner" && subject == "credential" && *new == credential_id
    );

    // After a rename the new name finds the member; the name left behind is
    // reserved for them and selects nobody.
    change_username(&pool, scope(0), receipt.user_id, "mac-mini-2018").await.expect("renamed");
    assert_matches!(
        replace(&pool, &by_username("mac-mini-2012", LEGACY), true).await,
        Err(ReplacementError::UnknownUsername)
    );
    assert_matches!(
        replace(&pool, &by_username("mac-mini-2018", LEGACY), true).await,
        Ok(ReplacementOutcome::Replaced { user_id, .. }) if user_id == receipt.user_id
    );
    named_login(&pool, "mac-mini-2018", OLD_PASSWORD).await.expect("the operator's hash");
    assert!(
        !publicly_executable(&pool, "replace_username_password(uuid,uuid,text,text,text)").await
    );
    cleanup(&pool, &schema).await;
}
