//! Opt-in, bounded load validation (run alone, with `--release`).
//! No production database: every run provisions an isolated test schema.

use super::*;
use sqlx::Connection as _;
use sqlx::postgres::PgConnection;
use std::time::Instant;
use tokio::task::JoinSet;

mod metrics;
mod network;

use metrics::{Memory, report, rss_kib};
use network::{Server, Slots, call, wait_idle, wait_slots, write_request};

const SAMPLES: usize = 5;
const CLIENTS: usize = 64;
/// Whole-run budget: a slow machine fails the run instead of hanging it.
const DEADLINE: Duration = Duration::from_secs(420);
const LOAD_CONFIG: &str = include_str!("../../../tests/fixtures/load.toml");
const USERS_SQL: &str = include_str!("../../../tests/fixtures/load_users.sql");

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "opt-in optimized load validation; disposable PostgreSQL and loopback required"]
async fn postgres_login_load_validation() {
    let config: Config = LOAD_CONFIG.parse().expect("load fixture");
    let (config, pool, body) = prepared_database_with(config).await;
    let work_pool = pool.clone();
    let work_config = config.clone();
    let started = Instant::now();
    let mut task = tokio::spawn(async move { run(&work_config, &work_pool, &body).await });
    let result = tokio::time::timeout(DEADLINE, &mut task).await;
    if result.is_err() {
        task.abort();
        let aborted = tokio::time::timeout(Duration::from_secs(10), task).await;
        assert!(aborted.is_ok(), "aborted load task did not stop");
    }
    println!(
        "LOAD {}",
        serde_json::json!({ "phase": "total", "elapsed_s": started.elapsed().as_secs_f64() })
    );
    // Cleanup also runs after a panic or overall timeout in the owned task.
    let closed = tokio::time::timeout(Duration::from_secs(10), pool.close()).await;
    drop_schema(&config).await;
    result.expect("overall load deadline").expect("load assertions");
    closed.expect("pool connections released");
}

/// Drops the run's schema from a fresh connection that cannot wait forever. If an
/// aborted run left sessions holding locks, it ends exactly those sessions.
async fn drop_schema(config: &Config) {
    let mut conn = PgConnection::connect(&config.database.url).await.expect("cleanup connection");
    let drop = format!("DROP SCHEMA IF EXISTS {} CASCADE", config.database.schema);
    sqlx::raw_sql("SET lock_timeout = '5s'").execute(&mut conn).await.expect("cleanup timeout");
    if let Err(error) = sqlx::raw_sql(sqlx::AssertSqlSafe(drop.clone())).execute(&mut conn).await {
        let ended: Vec<i32> = sqlx::query_scalar(
            "SELECT pid FROM pg_stat_activity
             WHERE application_name = $1 AND pid <> pg_backend_pid() AND pg_terminate_backend(pid)",
        )
        .bind(application_name(config))
        .fetch_all(&mut conn)
        .await
        .expect("end leftover load sessions");
        println!(
            "LOAD {}",
            serde_json::json!({
                "phase": "cleanup", "first_drop": error.to_string(), "ended_sessions": ended.len(),
            })
        );
        sqlx::raw_sql(sqlx::AssertSqlSafe(drop))
            .execute(&mut conn)
            .await
            .expect("drop load schema");
    }
    conn.close().await.expect("close cleanup connection");
}

async fn run(config: &Config, pool: &PgPool, body: &str) {
    println!(
        "LOAD {}",
        serde_json::json!({
            "profile": if cfg!(debug_assertions) { "debug-NOT-capacity-evidence" } else { "optimized" },
            "os": std::env::consts::OS, "arch": std::env::consts::ARCH,
            "available_parallelism": std::thread::available_parallelism().expect("CPU count").get(),
            "runtime_threads": 2, "pool_connections": config.database.max_connections,
            "samples_per_serial_case": SAMPLES, "concurrent_clients": CLIENTS,
            "rss_scope": "test client + server + runtime; sampled at 100ms, excludes PostgreSQL",
        })
    );
    early_refusals(config, pool).await;
    let identities = seed_users(pool, body).await;
    let default_hash: String = sqlx::query_scalar("SELECT secret_hash FROM credentials LIMIT 1")
        .fetch_one(pool)
        .await
        .expect("default PHC");
    serial(config, pool, body, &default_hash, "argon2_default_wrong", SAMPLES, false).await;
    serial(config, pool, body, &default_hash, "missing_identity_dummy", SAMPLES, true).await;
    serial(config, pool, body, "malformed", "malformed_hash_dummy", SAMPLES, false).await;
    // Cost 12 is the highest the kernel accepts for imported bcrypt.
    let mut bcrypt12 = String::new();
    for cost in [10, 12] {
        let hash = tokio::task::spawn_blocking(move || bcrypt::hash("password123", cost))
            .await
            .expect("bcrypt fixture worker")
            .expect("bcrypt fixture");
        serial(config, pool, body, &hash, &format!("bcrypt_{cost}_wrong"), SAMPLES, false).await;
        if cost == 12 {
            serial(config, pool, body, &hash, "bcrypt_12_upgrade", 1, false).await;
            bcrypt12 = hash;
        }
    }
    let imported = tokio::task::spawn_blocking(|| {
        use argon2::{Algorithm, Argon2, Params, PasswordHasher, Version};
        Argon2::new(
            Algorithm::Argon2id,
            Version::V0x13,
            Params::new(65_536, 10, 4, None).expect("maximum accepted params"),
        )
        .hash_password_with_salt(b"password123", b"load-validation-salt")
        .expect("imported Argon2 fixture")
        .to_string()
    })
    .await
    .expect("fixture worker");
    serial(config, pool, body, &imported, "argon2_max_wrong", SAMPLES, false).await;
    // The same records as the first two phases, measured after a bcrypt-12 row
    // has been seen: an already-upgraded principal and an unknown identity must
    // both cost about that class, not their own. Compare these three p50s:
    // `padded_argon2_default_wrong`, `padded_missing_identity_dummy` and
    // `bcrypt_12_wrong` above.
    serial(config, pool, body, &default_hash, "padded_argon2_default_wrong", SAMPLES, false).await;
    serial(config, pool, body, &default_hash, "padded_missing_identity_dummy", SAMPLES, true).await;
    burst(config, pool, body, &identities, &default_hash, "baseline_argon2_burst").await;
    burst(config, pool, body, &identities, &bcrypt12, "baseline_bcrypt12_burst").await;
    paced(
        config,
        pool,
        body,
        &[],
        &default_hash,
        Pacing::stress("baseline_dummy_4_per_second_10s"),
    )
    .await;
    paced(
        config,
        pool,
        body,
        &identities,
        &bcrypt12,
        Pacing::stress("baseline_bcrypt12_4_per_second_10s"),
    )
    .await;
    candidate_policy(config, pool, body, &identities, &bcrypt12).await;
    spray(config, pool);
    slow_disconnects(config, pool).await;
    database_disconnects(config, pool, body, &identities, &default_hash).await;
}

async fn candidate_policy(
    config: &Config,
    pool: &PgPool,
    body: &str,
    identities: &[String],
    hash: &str,
) {
    let mut candidate = config.clone();
    candidate.login_limits = LoginLimits::default();
    let limits = candidate.login_limits;
    println!(
        "LOAD {}",
        serde_json::json!({
            "phase": "candidate_policy",
            "max_in_flight": limits.max_in_flight.get(),
            "max_body_readers": limits.max_body_readers.get(),
            "client_attempts": limits.client_attempts.get(),
            "client_period_seconds": limits.client_period_seconds.get(),
            "client_burst": limits.client_burst.get(),
            "global_attempts": limits.global_attempts.get(),
            "global_period_seconds": limits.global_period_seconds.get(),
            "global_burst": limits.global_burst.get(),
            "clients": "one simulated client per request (X-Forwarded-For)",
        })
    );
    burst(&candidate, pool, body, identities, hash, "candidate_bcrypt12_burst").await;
    paced(
        &candidate,
        pool,
        body,
        identities,
        hash,
        Pacing::stress("candidate_bcrypt12_overdriven_4_per_second"),
    )
    .await;
    paced(
        &candidate,
        pool,
        body,
        identities,
        hash,
        Pacing {
            name: "candidate_bcrypt12_sustained_half_per_second",
            requests: 10,
            interval: Duration::from_secs(2),
            require_all_admitted: true,
        },
    )
    .await;
}

struct Pacing {
    name: &'static str,
    requests: usize,
    interval: Duration,
    require_all_admitted: bool,
}

impl Pacing {
    const fn stress(name: &'static str) -> Self {
        Self {
            name,
            requests: 40,
            interval: Duration::from_millis(250),
            require_all_admitted: false,
        }
    }
}

async fn seed_users(pool: &PgPool, body: &str) -> Vec<String> {
    let login: LoginBody<'_> = serde_json::from_str(body).expect("seed payload");
    let hash: String = sqlx::query_scalar("SELECT secret_hash FROM credentials LIMIT 1")
        .fetch_one(pool)
        .await
        .expect("hash");
    sqlx::query_scalar(USERS_SQL)
        .bind(login.org_id)
        .bind(login.app_id)
        .bind(hash)
        .fetch_all(pool)
        .await
        .expect("independent load users")
}

async fn set_hash(pool: &PgPool, hash: &str) {
    sqlx::query("UPDATE credentials SET secret_hash = $1")
        .bind(hash)
        .execute(pool)
        .await
        .expect("set isolated credentials");
}

fn payload(body: &str, identity: Option<&str>, correct: bool) -> String {
    let mut value: serde_json::Value = serde_json::from_str(body).expect("payload");
    if let Some(identity) = identity {
        value["identity"] = identity.into();
    }
    if !correct {
        value["password"] = "incorrect".into();
    }
    value.to_string()
}

async fn serial(
    config: &Config,
    pool: &PgPool,
    body: &str,
    hash: &str,
    name: &str,
    samples: usize,
    missing: bool,
) {
    set_hash(pool, hash).await;
    let mut isolated = config.clone();
    // Isolate verifier cost; ordinary-policy phases below do not bypass budgets.
    isolated.login_limits.client_burst = u16::MAX.try_into().expect("nonzero");
    isolated.login_limits.global_burst = u16::MAX.try_into().expect("nonzero");
    isolated.login_limits.identity_burst = u16::MAX.try_into().expect("nonzero");
    let state = Arc::new(PublicState::new(pool.clone(), &isolated).expect("state"));
    let server = Server::start(Arc::clone(&state), config).await;
    let memory = Memory::start(Arc::clone(&state));
    let start = Instant::now();
    let mut observations = Vec::new();
    for _ in 0..samples {
        let upgrade = name == "bcrypt_12_upgrade";
        let request = payload(body, missing.then_some("missing@example.test"), upgrade);
        let observation = call(server.addr, request, 0).await;
        assert_eq!(observation.0, if upgrade { 200 } else { 401 }, "{name}");
        observations.push(observation);
    }
    wait_idle(&state, config).await;
    report(name, start.elapsed(), &observations, &memory);
}

async fn burst(
    config: &Config,
    pool: &PgPool,
    body: &str,
    identities: &[String],
    hash: &str,
    name: &str,
) {
    set_hash(pool, hash).await;
    let before = snapshot(pool).await;
    let state = Arc::new(PublicState::new(pool.clone(), config).expect("state"));
    let server = Server::start(Arc::clone(&state), config).await;
    let memory = Memory::start(Arc::clone(&state));
    let start = Instant::now();
    let barrier = Arc::new(tokio::sync::Barrier::new(CLIENTS));
    let mut clients = JoinSet::new();
    for index in 0..CLIENTS {
        let addr = server.addr;
        let request = payload(body, Some(&identities[index % identities.len()]), false);
        let barrier = Arc::clone(&barrier);
        clients.spawn(async move {
            barrier.wait().await;
            call(addr, request, index).await
        });
    }
    let observations = collect_refusals(clients).await;
    wait_idle(&state, config).await;
    assert!(snapshot(pool).await == before, "unexpected credential/session/audit mutation");
    report(name, start.elapsed(), &observations, &memory);
}

async fn paced(
    config: &Config,
    pool: &PgPool,
    body: &str,
    identities: &[String],
    hash: &str,
    pacing: Pacing,
) {
    set_hash(pool, hash).await;
    let before = snapshot(pool).await;
    let state = Arc::new(PublicState::new(pool.clone(), config).expect("state"));
    let server = Server::start(Arc::clone(&state), config).await;
    let memory = Memory::start(Arc::clone(&state));
    let start = Instant::now();
    let mut clients = JoinSet::new();
    for index in 0..pacing.requests {
        let identity = if identities.is_empty() {
            format!("missing-paced-{index}@example.test")
        } else {
            identities[index % identities.len()].clone()
        };
        let request = payload(body, Some(&identity), false);
        let addr = server.addr;
        clients.spawn(async move { call(addr, request, index).await });
        tokio::time::sleep(pacing.interval).await;
    }
    let observations = collect_refusals(clients).await;
    wait_idle(&state, config).await;
    if pacing.require_all_admitted {
        assert!(
            observations.iter().all(|(status, _)| *status == 401),
            "the intended low-rate workload must complete credential refusals, not look fast by shedding"
        );
    }
    assert!(snapshot(pool).await == before, "unexpected credential/session/audit mutation");
    report(pacing.name, start.elapsed(), &observations, &memory);
}

async fn collect_refusals(mut clients: JoinSet<(u16, Duration)>) -> Vec<(u16, Duration)> {
    let mut observations = Vec::new();
    while let Some(result) = clients.join_next().await {
        let observation = result.expect("load client");
        assert!([401, 429, 503].contains(&observation.0));
        observations.push(observation);
    }
    observations
}

fn spray(config: &Config, pool: &PgPool) {
    let state = PublicState::new(pool.clone(), config).expect("state");
    let mut body: LoginBody<'_> = serde_json::from_str(LOGIN_BODY).expect("body");
    let start = Instant::now();
    let cap = 16 * usize::from(config.login_limits.identity_keys_per_shard.get());
    let mut admitted = 0;
    // Isolate the keyed store, deliberately bypassing the outer global budget.
    for batch in 0..10 {
        for index in 0..20_000 {
            body.identity = format!("spray-{batch}-{index}@example.test").into();
            if state.login.check_identity(&body).is_ok() {
                admitted += 1;
            }
        }
        assert!(state.login.identities.len() <= cap);
        println!(
            "LOAD {}",
            serde_json::json!({
                "phase": "identity_store_only", "attempts": (batch + 1) * 20_000,
                "tracked_keys": state.login.identities.len(), "admitted": admitted,
                "process_rss_kib": rss_kib(), "elapsed_s": start.elapsed().as_secs_f64(),
            })
        );
    }
}

async fn early_refusals(config: &Config, pool: &PgPool) {
    let state = Arc::new(PublicState::new(pool.clone(), config).expect("state"));
    let slots = u32::from(config.login_limits.max_body_readers.get());
    let held = state.login.readers.try_acquire_many(slots).expect("hold all readers");
    let server = Server::start(Arc::clone(&state), config).await;
    for index in 0..16 {
        assert_eq!(call(server.addr, "x".repeat(MAX_BODY_BYTES), index).await.0, 503);
    }
    drop(held);
    println!(
        "LOAD {}",
        serde_json::json!({
            "phase": "early_refusal_framing", "completed_503": 16,
        })
    );
}

/// Incomplete bodies hold reader slots only; closing the socket frees them well
/// before the body deadline would.
async fn slow_disconnects(config: &Config, pool: &PgPool) {
    let slots = usize::from(config.login_limits.max_body_readers.get());
    for round in 0..3 {
        let state = Arc::new(PublicState::new(pool.clone(), config).expect("state"));
        let server = Server::start(Arc::clone(&state), config).await;
        let mut clients = Vec::new();
        for index in 0..slots {
            clients.push(write_request(server.addr, "{", MAX_BODY_BYTES, index).await);
        }
        wait_slots(&state, Slots::Readers, 0).await;
        assert_eq!(call(server.addr, "{}".into(), slots).await.0, 503);
        let workers = state.login.workers.available_permits();
        assert_eq!(workers, usize::from(config.login_limits.max_in_flight.get()));
        let start = Instant::now();
        drop(clients);
        wait_slots(&state, Slots::Readers, slots).await;
        println!(
            "LOAD {}",
            serde_json::json!({
                "phase": "slow_body_disconnect", "round": round,
                "slots_recovered": slots, "reclaim_ms": start.elapsed().as_secs_f64() * 1000.0,
            })
        );
    }
}

async fn snapshot(pool: &PgPool) -> (i64, i64, Vec<String>) {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM sessions), (SELECT count(*) FROM events),
                ARRAY(SELECT secret_hash FROM credentials ORDER BY id)",
    )
    .fetch_one(pool)
    .await
    .expect("load mutation snapshot")
}

/// Complete requests parked on row locks hold work slots. A client disconnect
/// cancels the handler (the server sees EOF mid-message); unlock must also free them.
async fn database_disconnects(
    config: &Config,
    pool: &PgPool,
    body: &str,
    identities: &[String],
    hash: &str,
) {
    set_hash(pool, hash).await;
    let before = snapshot(pool).await;
    let slots = usize::from(config.login_limits.max_in_flight.get());
    let mut generous = config.clone();
    generous.login_limits.global_burst = u16::MAX.try_into().expect("nonzero");
    let state = Arc::new(PublicState::new(pool.clone(), &generous).expect("state"));
    let server = Server::start(Arc::clone(&state), config).await;
    // Unpooled: dropping it closes the socket, so the server ends the transaction
    // and its locks even if this task is aborted mid-phase.
    let mut blocker = PgConnection::connect(&config.database.url).await.expect("blocker");
    let mut locks = blocker.begin().await.expect("blocker transaction");
    // No pool startup options here: qualify the table with the run's schema.
    let lock_users = format!("SELECT id FROM {}.users FOR UPDATE", config.database.schema);
    sqlx::raw_sql(sqlx::AssertSqlSafe(lock_users))
        .execute(&mut *locks)
        .await
        .expect("hold user locks");
    let mut clients = Vec::new();
    for (index, identity) in identities.iter().take(slots).enumerate() {
        let request = payload(body, Some(identity), false);
        clients.push(write_request(server.addr, &request, request.len(), index).await);
    }
    wait_slots(&state, Slots::Workers, 0).await;
    let extra = payload(body, Some(&identities[0]), false);
    assert_eq!(call(server.addr, extra, slots).await.0, 503);
    drop(clients);
    tokio::time::sleep(Duration::from_millis(250)).await;
    let after_disconnect = state.login.workers.available_permits();
    let start = Instant::now();
    locks.rollback().await.expect("release user locks");
    blocker.close().await.expect("close blocker");
    wait_slots(&state, Slots::Workers, slots).await;
    assert!(snapshot(pool).await == before, "unexpected credential/session/audit mutation");
    println!(
        "LOAD {}",
        serde_json::json!({
            "phase": "db_wait_disconnect", "slots": slots,
            "available_250ms_after_disconnect": after_disconnect,
            "all_slots_available_after_unlock_ms": start.elapsed().as_secs_f64() * 1000.0,
        })
    );
}
