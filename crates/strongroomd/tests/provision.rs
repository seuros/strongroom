//! Real local CLI preview/apply/retry, using synthetic disposable data only.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

use sqlx::types::Uuid;
use sqlx::{AssertSqlSafe, PgPool};
use strongroom_core::auth::registration::{RegistrationRequest, register};
use strongroom_core::auth::session::SessionScope;
use strongroom_core::config::Config;
use strongroom_core::config::{PasswordPolicy, UnverifiedGrace};
use strongroom_core::db::{migrations, pool};
use tempfile::NamedTempFile;

const CONFIG: &str = include_str!("fixtures/provision_config.toml");
const IMPORT: &str = include_str!("fixtures/provision.toml");
const REPLACEMENT: &str = include_str!("fixtures/replace_password.toml");
const SCOPE: &str = include_str!("fixtures/provision_scope.sql");

/// The kernel owns the original documents; this crate ships copies so its tests
/// build from a packaged tarball. Skipped when only the package is present.
#[test]
fn the_document_copies_match_the_kernel_fixtures() {
    for (name, copy) in [("provision.toml", IMPORT), ("replace_password.toml", REPLACEMENT)] {
        let original =
            format!("{}/../strongroom-core/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
        let Ok(kernel) = std::fs::read_to_string(original) else {
            return;
        };
        assert_eq!(kernel, copy, "crates/strongroomd/tests/fixtures/{name} drifted");
    }
}

fn private_file(contents: &str) -> NamedTempFile {
    let mut file = NamedTempFile::new().expect("private fixture");
    file.write_all(contents.as_bytes()).expect("write synthetic fixture");
    file
}

fn cli(config: &Path, subcommand: &str, document: &Path, apply: bool) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_strongroom-admin"));
    command
        .env("STRONGROOM_CONFIG", config)
        // Operator commands must ignore daemon-only listener and pepper settings.
        .env("STRONGROOM_ADMIN_LISTEN", "must-not-be-used")
        .env("STRONGROOM_LEGACY_HMAC_PEPPER", "must-not-be-used")
        .env("STRONGROOM_LEGACY_HMAC_PEPPER_FILE", config.join("missing-pepper"))
        .env("RUST_LOG", "off")
        .arg(subcommand)
        .arg(document);
    if apply {
        command.arg("--apply");
    }
    command.output().expect("launch real CLI")
}

fn secret_free(text: &str) {
    for secret in ["$2a$", "$argon2", "imported@example.test"] {
        assert!(!text.contains(secret), "{text}");
    }
}

fn stdout(output: &Output) -> &str {
    assert!(output.status.success(), "synthetic CLI command failed: {output:?}");
    let text = std::str::from_utf8(&output.stdout).expect("CLI text");
    secret_free(text);
    assert!(output.stderr.is_empty(), "success must not emit diagnostics");
    text.trim()
}

/// The diagnostic of a refused command, which must print no receipt.
fn refused(output: &Output) -> &str {
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty(), "a refused command must not print a receipt");
    let diagnostic = std::str::from_utf8(&output.stderr).expect("safe error");
    secret_free(diagnostic);
    diagnostic
}

/// `key=value` tokens of one receipt line.
fn tokens(line: &str) -> BTreeMap<&str, &str> {
    line.split(' ').map(|token| token.split_once('=').expect("key=value token")).collect()
}

async fn snapshot(pool: &PgPool) -> (i64, i64, i64, i64, i64, i64, i64, i64) {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM users), (SELECT count(*) FROM accounts),
                (SELECT count(*) FROM app_grants), (SELECT count(*) FROM identities),
                (SELECT count(*) FROM credentials), (SELECT count(*) FROM provisioning_bindings),
                (SELECT count(*) FROM events), (SELECT count(*) FROM sessions)",
    )
    .fetch_one(pool)
    .await
    .expect("non-secret snapshot")
}

async fn exercise(pool: PgPool, config_text: String) {
    let config_file = private_file(&config_text);
    let document = private_file(IMPORT);
    let preview = cli(config_file.path(), "provision", document.path(), false);
    assert_eq!(stdout(&preview), "dry-run: would-create; transaction rolled back");
    assert_eq!(snapshot(&pool).await, (0, 0, 0, 0, 0, 0, 0, 0));

    let applied = cli(config_file.path(), "provision", document.path(), true);
    let ids = stdout(&applied).strip_prefix("created ").expect("created receipt");
    assert!(
        ids.contains("user_id=") && ids.contains("identity_id=") && ids.contains("credential_id=")
    );
    assert_eq!(snapshot(&pool).await, (1, 1, 1, 1, 1, 1, 1, 0));

    let retry = cli(config_file.path(), "provision", document.path(), true);
    assert_eq!(stdout(&retry).strip_prefix("already-present ").expect("retry receipt"), ids);
    let preview = cli(config_file.path(), "provision", document.path(), false);
    assert_eq!(stdout(&preview), "dry-run: already-present; transaction rolled back");

    let changed = private_file(&IMPORT.replace("user-42", "user-43"));
    let denied = cli(config_file.path(), "provision", changed.path(), true);
    assert!(refused(&denied).contains("refusing to merge"));
    assert_eq!(snapshot(&pool).await, (1, 1, 1, 1, 1, 1, 1, 0));
}

async fn exercise_replacement(pool: PgPool, config_text: String) {
    let config_file = private_file(&config_text);
    let config = config_file.path();
    let import = private_file(IMPORT);
    let created = cli(config, "provision", import.path(), true);
    let receipt_line = stdout(&created).strip_prefix("created ").expect("created receipt");
    let receipt = tokens(receipt_line);
    let (user, identity, original) =
        (receipt["user_id"], receipt["identity_id"], receipt["credential_id"]);
    let document = private_file(REPLACEMENT);
    let imported = snapshot(&pool).await;

    let preview = cli(config, "replace-password", document.path(), false);
    assert_eq!(stdout(&preview), format!("would-replace: user_id={user} identity_id={identity}"));
    assert_eq!(snapshot(&pool).await, imported, "a preview rolls back");

    let applied = cli(config, "replace-password", document.path(), true);
    let report_line = stdout(&applied).strip_prefix("replaced: ").expect("replaced report");
    let report = tokens(report_line);
    assert_eq!(
        report.keys().copied().collect::<Vec<_>>(),
        ["credential_id", "identity_id", "revoked_credential_id", "user_id"]
    );
    assert_eq!(
        (report["user_id"], report["identity_id"], report["revoked_credential_id"]),
        (user, identity, original)
    );
    let replacement = report["credential_id"];
    assert_ne!(replacement, original);
    assert_eq!(replacement.parse::<sqlx::types::Uuid>().expect("uuid").to_string(), replacement);
    let (users, accounts, grants, identities, credentials, bindings, events, sessions) = imported;
    let replaced =
        (users, accounts, grants, identities, credentials + 1, bindings, events + 1, sessions);
    assert_eq!(snapshot(&pool).await, replaced);

    let unchanged =
        format!("unchanged: user_id={user} identity_id={identity} credential_id={replacement}");
    for apply in [true, false] {
        let retry = cli(config, "replace-password", document.path(), apply);
        assert_eq!(stdout(&retry), unchanged, "apply={apply}");
    }
    // The original import replays as already present, naming the credential it
    // created (now revoked), and writes nothing.
    let replay = cli(config, "provision", import.path(), true);
    assert_eq!(
        stdout(&replay),
        format!("already-present user_id={user} identity_id={identity} credential_id={original}")
    );
    assert_eq!(snapshot(&pool).await, replaced);

    let unknown = private_file(&REPLACEMENT.replace("user-42", "user-43"));
    let denied = cli(config, "replace-password", unknown.path(), true);
    assert!(refused(&denied).contains("no provisioning binding"), "{denied:?}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        // A document that would replace the password back, were it ever read.
        let exposed = private_file(&REPLACEMENT.replace(
            "$2a$04$rIBiYCHOK6JVlpcC0UDRDuZ82BnD1p6V8uXxMg7KeIme1UV5MLlxi",
            "$2a$04$jM0YqAwAWqfbqYRKh4gvG.jwpNuYHxS6OeC/BTT7FGjhk1NxjzfW6",
        ));
        exposed
            .as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o644))
            .expect("world-readable document");
        let denied = cli(config, "replace-password", exposed.path(), true);
        assert!(refused(&denied).contains("must not grant group or other permissions"));
    }
    assert_eq!(snapshot(&pool).await, replaced);

    // A member named by the username they sign in with, binding or not.
    let named = private_file(
        &IMPORT
            .replace("user-42", "user-44")
            .replace("identity_kind = \"email\"", "identity_kind = \"username\"")
            .replace("imported@example.test", "mac-mini-2012"),
    );
    let created = cli(config, "provision", named.path(), true);
    let receipt = tokens(stdout(&created).strip_prefix("created ").expect("created receipt"));
    let (user, identity) = (receipt["user_id"], receipt["identity_id"]);
    let by_username = |name: &str| {
        private_file(
            &REPLACEMENT
                .replace("source = \"fixture\"\n", "")
                .replace("external_id = \"user-42\"", &format!("username = \"{name}\"")),
        )
    };
    let document = by_username("mac-mini-2012");
    let preview = cli(config, "replace-password", document.path(), false);
    assert_eq!(stdout(&preview), format!("would-replace: user_id={user} identity_id={identity}"));
    let applied = cli(config, "replace-password", document.path(), true);
    let report = tokens(stdout(&applied).strip_prefix("replaced: ").expect("replaced report"));
    assert_eq!(
        (report["user_id"], report["identity_id"], report["revoked_credential_id"]),
        (user, identity, receipt["credential_id"])
    );
    let unknown = by_username("mac-mini-2013");
    let denied = cli(config, "replace-password", unknown.path(), true);
    assert!(refused(&denied).contains("holds this username"), "{denied:?}");
}

/// An account the application registered, named by its `external_id` alone.
async fn exercise_registered_replacement(pool: PgPool, config_text: String) {
    let config_file = private_file(&config_text);
    let config = config_file.path();
    // An email-only account the application registered has no provisioning
    // binding and no username: its external_id alone names it.
    let registered = register(
        &pool,
        SessionScope {
            org_id: Uuid::from_u128(0x0000_0000_0000_7000_8000_0000_0000_0001),
            app_id: Uuid::from_u128(0x0000_0000_0000_7000_8000_0000_0000_0002),
            unverified_grace: UnverifiedGrace::try_from(0).expect("grace"),
        },
        RegistrationRequest {
            external_id: "app-user-31",
            identity_kind: "email",
            identity: "admin@example.test",
            password: Some("correct horse battery"),
        },
        &PasswordPolicy::default(),
    )
    .await
    .expect("registered");
    let by_external = |id: &str| {
        private_file(
            &REPLACEMENT
                .replace("source = \"fixture\"\n", "")
                .replace("external_id = \"user-42\"", &format!("external_id = \"{id}\"")),
        )
    };
    let document = by_external("app-user-31");
    let preview = cli(config, "replace-password", document.path(), false);
    assert_eq!(
        stdout(&preview),
        format!(
            "would-replace: user_id={} identity_id={}",
            registered.user_id, registered.identity_id
        )
    );
    let applied = cli(config, "replace-password", document.path(), true);
    let report = tokens(stdout(&applied).strip_prefix("replaced: ").expect("replaced report"));
    assert_eq!(report["user_id"].to_string(), registered.user_id.to_string());
    let retry = cli(config, "replace-password", document.path(), true);
    assert!(stdout(&retry).starts_with("unchanged: "), "{retry:?}");
    let unregistered = by_external("app-user-32");
    let denied = cli(config, "replace-password", unregistered.path(), true);
    assert!(refused(&denied).contains("no registration binds"), "{denied:?}");
}

/// Runs `work` against a fresh migrated schema with the synthetic org/app,
/// dropping the schema even when `work` panics.
async fn in_disposable_schema<Work, Done>(label: &str, work: Work)
where
    Work: FnOnce(PgPool, String) -> Done + Send + 'static,
    Done: Future<Output = ()> + Send + 'static,
{
    let url = std::env::var("STRONGROOM_TEST_DATABASE_URL").expect("disposable DB URL");
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).expect("clock").as_nanos();
    let schema = format!("strongroom_cli_{label}_{}_{nonce}", std::process::id());
    let config_text = CONFIG
        .replace("\"__DATABASE_URL__\"", &serde_json::to_string(&url).expect("escape URL"))
        .replace("__SCHEMA__", &schema);
    let config: Config = config_text.parse().expect("synthetic config");
    let pool = pool::connect(&config.database).await.expect("connect");
    migrations::run(&pool, &config.database.schema).await.expect("migrate");
    let work_pool = pool.clone();
    let result = tokio::spawn(async move {
        sqlx::raw_sql(SCOPE).execute(&work_pool).await.expect("synthetic org/app");
        work(work_pool, config_text).await;
    })
    .await;
    sqlx::raw_sql(AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
        .execute(&pool)
        .await
        .expect("drop disposable CLI schema");
    pool.close().await;
    result.expect("CLI smoke regression");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs disposable PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn postgres_cli_provision_preview_apply_and_retry() {
    in_disposable_schema("provision", exercise).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs disposable PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn postgres_cli_replace_password_preview_apply_retry_and_refusals() {
    in_disposable_schema("replace", exercise_replacement).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs disposable PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn postgres_cli_replace_password_reaches_a_registered_account() {
    in_disposable_schema("replacereg", exercise_registered_replacement).await;
}

/// `strongroom-admin <args>` with `config`, like an operator types it.
fn admin(config: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_strongroom-admin"))
        .env("STRONGROOM_CONFIG", config)
        .env("RUST_LOG", "off")
        .args(args)
        .output()
        .expect("launch real CLI")
}

async fn exercise_delegation_clients(pool: PgPool, config_text: String) {
    let delegating =
        config_text.replacen("[server]\n", "[server]\nservice_listen = \"127.0.0.1:8082\"\n", 1)
            + "\n[accounts.users]\ntable = \"users\"\n\
         org_id = \"00000000-0000-7000-8000-000000000001\"\n\
         app_id = \"00000000-0000-7000-8000-000000000002\"\n\
         service_key_env = \"STRONGROOM_USERS_SERVICE_KEY\"\n\
         [accounts.users.delegation]\nresources = [\"https://rog.usaid.com/mcp\"]\n";
    let config_file = private_file(&delegating);
    let config = config_file.path();
    let listed = admin(config, &["delegation-client", "list", "--namespace", "users"]);
    assert_eq!(stdout(&listed), "no clients");

    let added = admin(
        config,
        &[
            "delegation-client",
            "add",
            "--namespace",
            "users",
            "--name",
            "Claude Code",
            "--redirect-uri",
            "http://127.0.0.1/callback",
        ],
    );
    let receipt = stdout(&added).strip_prefix("registered ").expect("registered").to_owned();
    let client_id = receipt
        .split(' ')
        .find_map(|token| token.strip_prefix("client_id="))
        .expect("client id")
        .to_owned();
    assert!(receipt.contains("origin=preregistered"), "{receipt}");
    let origin: String = sqlx::query_scalar("SELECT origin FROM delegated_clients")
        .fetch_one(&pool)
        .await
        .expect("stored client");
    assert_eq!(origin, "preregistered");

    let listed = admin(config, &["delegation-client", "list", "--namespace", "users"]);
    assert_eq!(
        stdout(&listed),
        format!("{client_id} preregistered active \"Claude Code\" http://127.0.0.1/callback")
    );
    let removed =
        admin(config, &["delegation-client", "remove", "--namespace", "users", &client_id]);
    assert!(stdout(&removed).starts_with(&format!("retired client_id={client_id}")));
    assert!(stdout(&removed).contains("prune"));
    let again = admin(config, &["delegation-client", "remove", "--namespace", "users", &client_id]);
    assert!(stdout(&again).starts_with("unchanged:"));
    let listed = admin(config, &["delegation-client", "list", "--namespace", "users"]);
    assert!(stdout(&listed).contains(" retired "));

    for (args, needle) in [
        (
            &[
                "delegation-client",
                "add",
                "--namespace",
                "users",
                "--name",
                "Bad",
                "--redirect-uri",
                "http://evil.test/cb",
            ][..],
            "invalid delegation request",
        ),
        (&["delegation-client", "remove", "--namespace", "users", "not-a-uuid"], "UUID"),
        (
            &[
                "delegation-client",
                "remove",
                "--namespace",
                "users",
                "00000000-0000-7000-8000-00000000ffff",
            ],
            "no client",
        ),
        (&["delegation-client", "list", "--namespace", "nope"], "no namespace"),
    ] {
        let output = admin(config, args);
        assert!(refused(&output).contains(needle), "{args:?}: {output:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs disposable PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn postgres_cli_delegation_clients_add_list_and_retire() {
    in_disposable_schema("delegation", exercise_delegation_clients).await;
}

const MEMBER: &str = "00000000-0000-7000-8000-000000000011";

/// A member of the synthetic org with a password, TOTP, ten recovery codes,
/// a passkey and a live session issued by the passkey. Returns the passkey
/// credential ID.
async fn seed_factors(pool: &PgPool) -> String {
    sqlx::raw_sql(AssertSqlSafe(format!(
        "INSERT INTO users (id) VALUES ('{MEMBER}');
         INSERT INTO accounts (user_id, org_id, state)
         VALUES ('{MEMBER}', '00000000-0000-7000-8000-000000000001', 'Active');
         INSERT INTO app_grants (user_id, app_id, state)
         VALUES ('{MEMBER}', '00000000-0000-7000-8000-000000000002', 'Granted');
         WITH identity AS (
             INSERT INTO identities (org_id, user_id, kind, value, state)
             VALUES ('00000000-0000-7000-8000-000000000001', '{MEMBER}', 'email',
                     'factors@example.test', 'Verified') RETURNING id
         )
         INSERT INTO credentials (user_id, identity_id, kind, state, secret_hash)
         SELECT '{MEMBER}', id, 'password', 'Active', 'synthetic-password-hash' FROM identity;
         INSERT INTO credentials (user_id, kind, state, secret_hash, encrypted_secret,
                                  last_used_step)
         VALUES ('{MEMBER}', 'totp', 'Active', '', decode(repeat('ab', 48), 'hex'), 0);
         INSERT INTO credentials (user_id, kind, state, secret_hash)
         SELECT '{MEMBER}', 'recovery_code', 'Active', 'synthetic-digest-' || n
         FROM generate_series(1, 10) n;"
    )))
    .execute(pool)
    .await
    .expect("synthetic member");
    let member = uuid::Uuid::parse_str(MEMBER).expect("member");
    let (identity, passkey): (uuid::Uuid, uuid::Uuid) = sqlx::query_as(
        "WITH identity AS (
             INSERT INTO identities (org_id, user_id, kind, value, state)
             VALUES ('00000000-0000-7000-8000-000000000001', $1, 'webauthn', uuidv7()::text,
                     'Verified') RETURNING id
         )
         INSERT INTO credentials (user_id, identity_id, kind, state, secret_hash, passkey,
                                  webauthn_id, sign_count, backup_eligible, backup_state, label,
                                  discoverable)
         SELECT $1, id, 'webauthn', 'Active', '', '{}'::jsonb, uuid_send(uuidv7()), 0,
                false, false, 'laptop', true
         FROM identity RETURNING identity_id, id",
    )
    .bind(member)
    .fetch_one(pool)
    .await
    .expect("synthetic passkey");
    sqlx::query(
        "INSERT INTO sessions (user_id, org_id, app_id, state, token_digest, credential_id,
                               identity_id, amr, expires_at)
         VALUES ($1, '00000000-0000-7000-8000-000000000001',
                 '00000000-0000-7000-8000-000000000002', 'Issued', $2, $3, $4, ARRAY['hwk'],
                 clock_timestamp() + interval '1 hour')",
    )
    .bind(member)
    .bind(&[7_u8; 32][..])
    .bind(passkey)
    .bind(identity)
    .execute(pool)
    .await
    .expect("passkey session");
    passkey.to_string()
}

/// Credential and session states plus the event count: what a factor write
/// changes.
async fn factor_state(pool: &PgPool) -> String {
    sqlx::query_scalar(
        "SELECT concat_ws(' / ',
             (SELECT string_agg(kind || ':' || state, ',' ORDER BY id) FROM credentials),
             (SELECT string_agg(state, ',' ORDER BY id) FROM sessions),
             (SELECT count(*) FROM events)::text)",
    )
    .fetch_one(pool)
    .await
    .expect("factor state")
}

async fn exercise_factors(pool: PgPool, config_text: String) {
    let namespaced = config_text
        + "\n[accounts.users]\ntable = \"users\"\n\
           org_id = \"00000000-0000-7000-8000-000000000001\"\n\
           app_id = \"00000000-0000-7000-8000-000000000002\"\n";
    let config_file = private_file(&namespaced);
    let config = config_file.path();
    let passkey = seed_factors(&pool).await;
    let run = |command: &str, extra: &[&str]| {
        let mut args = vec!["factors", command, "--namespace", "users", "--user", MEMBER];
        args.extend_from_slice(extra);
        admin(config, &args)
    };

    let listed = run("list", &[]);
    let listing = stdout(&listed);
    for needle in [
        "totp: active credential_id=",
        "recovery_codes: 10 unused",
        "mfa_lock: none",
        "password: active",
        "passkeys: 1",
        &format!("credential_id={passkey} state=active label=\"laptop\""),
        "oidc_links: 0",
    ] {
        assert!(listing.contains(needle), "{needle}: {listing}");
    }
    for secret in ["synthetic-digest", "synthetic-password", "factors@"] {
        assert!(!listing.contains(secret), "{listing}");
    }

    let before = factor_state(&pool).await;
    let preview = run("reset-mfa", &[]);
    let line = stdout(&preview);
    assert!(line.starts_with(&format!("would-reset-mfa: user_id={MEMBER} totp=active ")), "{line}");
    assert!(line.contains(" recovery_codes=10 challenges=0 lock_cleared=no"), "{line}");
    assert!(line.contains("note: 1 active passkey(s)"), "{line}");
    assert_eq!(factor_state(&pool).await, before, "a preview writes nothing");
    let applied = run("reset-mfa", &["--apply"]);
    assert!(stdout(&applied).starts_with("reset-mfa: "), "{applied:?}");
    assert_ne!(factor_state(&pool).await, before);
    let again = run("reset-mfa", &["--apply"]);
    assert!(stdout(&again).starts_with("unchanged: "), "{again:?}");

    let before = factor_state(&pool).await;
    let preview = run("revoke", &["--credential", &passkey]);
    assert_eq!(
        stdout(&preview),
        format!(
            "would-revoke: user_id={MEMBER} credential_id={passkey} kind=passkey \
             label=\"laptop\" sessions=1 recovery_codes=0"
        )
    );
    assert_eq!(factor_state(&pool).await, before, "a preview writes nothing");
    let applied = run("revoke", &["--credential", &passkey, "--apply"]);
    assert!(stdout(&applied).starts_with("revoked: "), "{applied:?}");
    let issued: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions WHERE state = 'Issued'")
        .fetch_one(&pool)
        .await
        .expect("sessions");
    assert_eq!(issued, 0);

    let unknown = "00000000-0000-7000-8000-00000000ffff";
    for (args, needle) in [
        (
            &[
                "factors",
                "revoke",
                "--namespace",
                "users",
                "--user",
                MEMBER,
                "--credential",
                &passkey,
            ][..],
            "already revoked",
        ),
        (&["factors", "list", "--namespace", "nope", "--user", MEMBER], "no namespace"),
        (&["factors", "list", "--namespace", "users", "--user", "me"], "--user must be a UUID"),
        (&["factors", "reset-mfa", "--namespace", "users", "--user", unknown], "no user"),
        (
            &[
                "factors",
                "revoke",
                "--namespace",
                "users",
                "--user",
                MEMBER,
                "--credential",
                unknown,
            ],
            "no passkey or federated credential",
        ),
    ] {
        let output = admin(config, args);
        assert!(refused(&output).contains(needle), "{args:?}: {output:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs disposable PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn postgres_cli_factors_list_reset_and_revoke() {
    in_disposable_schema("factors", exercise_factors).await;
}
