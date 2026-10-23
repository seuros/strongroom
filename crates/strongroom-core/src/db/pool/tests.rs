use super::*;
use crate::config::SchemaName;
use sqlx::Connection as _;
use std::assert_matches;
use std::pin::pin;
use std::task::Poll;

fn disposable(max_connections: u32) -> DatabaseConfig {
    DatabaseConfig::new(
        std::env::var("STRONGROOM_TEST_DATABASE_URL").expect("disposable database URL"),
        SchemaName::new("public").expect("schema"),
        max_connections,
    )
}

#[test]
fn sessions_start_with_bounded_waits() {
    let mut config = DatabaseConfig::new(
        "postgres://strongroom@localhost/strongroom",
        SchemaName::new("strongroom").expect("schema"),
        1,
    );
    let serving = options(&config, Timeouts::serving(&config)).expect("options");
    let rendered = serving.get_options().expect("startup options");
    for expected in [
        "search_path=strongroom",
        "client_min_messages=error",
        "statement_timeout=15000",
        "lock_timeout=10000",
        "idle_in_transaction_session_timeout=60000",
    ] {
        assert!(rendered.contains(expected), "{expected} missing from {rendered}");
    }
    let acquire = Timeouts::serving(&config).acquire;
    assert!((Duration::from_secs(2)..=Duration::from_secs(5)).contains(&acquire));
    let maintenance = options(&config, Timeouts::MAINTENANCE).expect("options");
    assert!(maintenance.get_options().expect("startup").contains("statement_timeout=0"));

    // Deployments can tighten or relax the serving bounds without a rebuild.
    config.statement_timeout_seconds = 7;
    config.lock_timeout_seconds = 4;
    config.idle_in_transaction_timeout_seconds = 11;
    config.acquire_timeout_seconds = 2;
    let tuned = options(&config, Timeouts::serving(&config)).expect("options");
    let rendered = tuned.get_options().expect("startup options");
    for expected in
        ["statement_timeout=7000", "lock_timeout=4000", "idle_in_transaction_session_timeout=11000"]
    {
        assert!(rendered.contains(expected), "{expected} missing from {rendered}");
    }
    assert_eq!(Timeouts::serving(&config).acquire, Duration::from_secs(2));
}

/// `config` with `parameters` appended to its connection URL.
fn with_parameters(max_connections: u32, parameters: &str) -> DatabaseConfig {
    let mut config = disposable(max_connections);
    let separator = if config.url.contains('?') { '&' } else { '?' };
    config.url = format!("{}{separator}{parameters}", config.url);
    config
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn a_tls_requirement_in_the_url_fails_closed() {
    // `sslmode`/`sslrootcert` come from the URL, which is the deployment's own
    // requirement. A build without a TLS implementation can never satisfy it,
    // so this also asserts the reason is the server, not a missing feature.
    let offered: String = {
        let pool = connect(&disposable(1)).await.expect("plaintext connect");
        let ssl = sqlx::query_scalar("SHOW ssl").fetch_one(&pool).await.expect("server setting");
        pool.close().await;
        ssl
    };
    let refused = connect(&with_parameters(1, "sslmode=require")).await;
    if offered == "on" {
        refused.expect("a TLS server must satisfy sslmode=require").close().await;
    } else {
        let error = refused.expect_err("a plaintext server must be refused, not accepted");
        let reason = error.to_string();
        assert_matches!(error, sqlx::Error::Tls(_), "{reason}");
        assert!(
            !reason.contains("without TLS support"),
            "sqlx is built without TLS: no deployment could require it ({reason})",
        );
    }
    // Verification must also fail closed on a root certificate it cannot read.
    let unverifiable =
        connect(&with_parameters(1, "sslmode=verify-full&sslrootcert=/nonexistent/root.pem")).await;
    assert!(unverifiable.is_err(), "an unreadable root certificate must refuse the connection");
}

/// Sleeps server-side, then reports whether the next statement started its own
/// transaction rather than running inside one left open on the connection.
async fn fresh_transaction(pool: &PgPool) -> bool {
    sqlx::query("SELECT pg_sleep(0.05)").execute(pool).await.expect("server-side pause");
    sqlx::query_scalar("SELECT transaction_timestamp() > clock_timestamp() - interval '25 ms'")
        .fetch_one(pool)
        .await
        .expect("transaction age")
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn a_cancelled_begin_never_leaks_a_transaction_into_the_pool() {
    let pool = connect(&disposable(1)).await.expect("connect");
    for round in 0..5 {
        let mut conn = pool.acquire().await.expect("the only connection");
        {
            // One poll writes BEGIN; its reply cannot have arrived yet.
            let mut begin = pin!(conn.begin());
            let first = std::future::poll_fn(|cx| Poll::Ready(begin.as_mut().poll(cx))).await;
            assert!(first.is_pending(), "BEGIN answered within one poll");
        }
        drop(conn);
        assert!(fresh_transaction(&pool).await, "round {round}: session left in a transaction");
    }
    pool.close().await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn statements_lock_waits_and_pool_waits_give_up() {
    let short = Timeouts {
        statement: Duration::from_millis(300),
        lock: Duration::from_millis(100),
        idle_in_transaction: Duration::from_secs(5),
        acquire: Duration::from_millis(200),
    };
    let pool = connect_with(&disposable(2), short).await.expect("connect");
    let code = |error: sqlx::Error| {
        error
            .as_database_error()
            .and_then(sqlx::error::DatabaseError::code)
            .map(std::borrow::Cow::into_owned)
    };

    let slow =
        sqlx::query("SELECT pg_sleep(5)").execute(&pool).await.expect_err("statement timeout");
    assert_eq!(code(slow).as_deref(), Some("57014"));

    let mut holder = pool.begin().await.expect("lock holder");
    sqlx::query("SELECT pg_advisory_xact_lock(7731)").execute(&mut *holder).await.expect("lock");
    let waited = sqlx::query("SELECT pg_advisory_xact_lock(7731)").execute(&pool).await;
    assert_eq!(code(waited.expect_err("lock timeout")).as_deref(), Some("55P03"));
    holder.rollback().await.expect("release");

    let first = pool.acquire().await.expect("first");
    let second = pool.acquire().await.expect("second");
    let started = std::time::Instant::now();
    assert_matches!(pool.acquire().await, Err(sqlx::Error::PoolTimedOut));
    assert!(started.elapsed() < Duration::from_secs(2), "{:?}", started.elapsed());
    drop((first, second));
    pool.close().await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn schema_version_reads_the_migration_ledger() {
    let nonce = jiff::Timestamp::now().as_nanosecond();
    let mut config = disposable(2);
    config.schema = SchemaName::new(format!("strongroom_pool_{nonce}")).expect("schema");
    let pool = connect(&config).await.expect("connect");
    assert_eq!(schema_version(&pool, &config.schema).await.expect("probe"), None);
    crate::db::migrations::run(&pool, &config.schema).await.expect("migrate");
    let version = schema_version(&pool, &config.schema).await.expect("probe");
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DROP SCHEMA {} CASCADE", config.schema)))
        .execute(&pool)
        .await
        .expect("drop schema");
    pool.close().await;
    assert_eq!(version, Some(crate::db::migrations::LATEST_VERSION));
}
