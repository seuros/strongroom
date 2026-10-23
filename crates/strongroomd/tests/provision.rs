//! Real local CLI preview/apply/retry, using synthetic disposable data only.

use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

use sqlx::{AssertSqlSafe, PgPool};
use strongroom_core::config::Config;
use strongroom_core::db::{migrations, pool};
use tempfile::NamedTempFile;

const CONFIG: &str = include_str!("fixtures/provision_config.toml");
const IMPORT: &str = include_str!("fixtures/provision.toml");
const SCOPE: &str = include_str!("fixtures/provision_scope.sql");

/// The kernel owns the original document; this crate ships a copy so its tests
/// build from a packaged tarball. Skipped when only the package is present.
#[test]
fn the_import_copy_matches_the_kernel_fixture() {
    let original =
        concat!(env!("CARGO_MANIFEST_DIR"), "/../strongroom-core/tests/fixtures/provision.toml");
    let Ok(kernel) = std::fs::read_to_string(original) else {
        return;
    };
    assert_eq!(kernel, IMPORT, "crates/strongroomd/tests/fixtures/provision.toml drifted");
}

fn private_file(contents: &str) -> NamedTempFile {
    let mut file = NamedTempFile::new().expect("private fixture");
    file.write_all(contents.as_bytes()).expect("write synthetic fixture");
    file
}

fn cli(config: &Path, document: &Path, apply: bool) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_strongroom-admin"));
    command
        .env("STRONGROOM_CONFIG", config)
        // A provisioning command must not even parse a listener configuration.
        .env("STRONGROOM_ADMIN_LISTEN", "must-not-be-used")
        .env("RUST_LOG", "off")
        .arg("provision")
        .arg(document);
    if apply {
        command.arg("--apply");
    }
    command.output().expect("launch real CLI")
}

fn stdout(output: &Output) -> &str {
    assert!(output.status.success(), "synthetic CLI command failed");
    let text = std::str::from_utf8(&output.stdout).expect("CLI text");
    assert!(!text.contains("$2a$") && !text.contains("imported@example.test"));
    assert!(output.stderr.is_empty(), "success must not emit diagnostics");
    text.trim()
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
    let preview = cli(config_file.path(), document.path(), false);
    assert_eq!(stdout(&preview), "dry-run: would-create; transaction rolled back");
    assert_eq!(snapshot(&pool).await, (0, 0, 0, 0, 0, 0, 0, 0));

    let applied = cli(config_file.path(), document.path(), true);
    let ids = stdout(&applied).strip_prefix("created ").expect("created receipt");
    assert!(
        ids.contains("user_id=") && ids.contains("identity_id=") && ids.contains("credential_id=")
    );
    assert_eq!(snapshot(&pool).await, (1, 1, 1, 1, 1, 1, 1, 0));

    let retry = cli(config_file.path(), document.path(), true);
    assert_eq!(stdout(&retry).strip_prefix("already-present ").expect("retry receipt"), ids);
    let preview = cli(config_file.path(), document.path(), false);
    assert_eq!(stdout(&preview), "dry-run: already-present; transaction rolled back");

    let changed = private_file(&IMPORT.replace("user-42", "user-43"));
    let denied = cli(config_file.path(), changed.path(), true);
    assert!(!denied.status.success());
    assert!(denied.stdout.is_empty(), "refused import must not print a receipt");
    let diagnostic = std::str::from_utf8(&denied.stderr).expect("safe error");
    assert!(diagnostic.contains("refusing to merge"));
    assert!(!diagnostic.contains("$2a$") && !diagnostic.contains("imported@example.test"));
    assert_eq!(snapshot(&pool).await, (1, 1, 1, 1, 1, 1, 1, 0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs disposable PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn postgres_cli_provision_preview_apply_and_retry() {
    let url = std::env::var("STRONGROOM_TEST_DATABASE_URL").expect("disposable DB URL");
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).expect("clock").as_nanos();
    let schema = format!("strongroom_cli_{}_{}", std::process::id(), nonce);
    let config_text = CONFIG
        .replace("\"__DATABASE_URL__\"", &serde_json::to_string(&url).expect("escape URL"))
        .replace("__SCHEMA__", &schema);
    let config: Config = config_text.parse().expect("synthetic config");
    let pool = pool::connect(&config.database).await.expect("connect");
    migrations::run(&pool, &config.database.schema).await.expect("migrate");
    let work_pool = pool.clone();
    let result = tokio::spawn(async move {
        sqlx::raw_sql(SCOPE).execute(&work_pool).await.expect("synthetic org/app");
        exercise(work_pool, config_text).await;
    })
    .await;
    sqlx::raw_sql(AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
        .execute(&pool)
        .await
        .expect("drop disposable CLI schema");
    pool.close().await;
    result.expect("CLI smoke regression");
}
