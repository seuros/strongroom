//! The real `strongroomd` binary against a disposable schema: startup, readiness and a
//! SIGTERM drain. Synthetic configuration only; the schema is dropped afterwards.

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sqlx::{AssertSqlSafe, Connection as _, PgConnection};
use strongroom_core::db::migrations::LATEST_VERSION;
use tempfile::NamedTempFile;

struct Daemon {
    child: Child,
    listen: SocketAddr,
    admin: SocketAddr,
    service: SocketAddr,
    config: NamedTempFile,
}

/// A registering namespace whose service key comes from `SERVICE_KEY_ENV`.
const NAMESPACE: &str = "
[accounts.users]
table = \"users\"
register = true
org_id = \"00000000-0000-7000-8000-000000000001\"
app_id = \"00000000-0000-7000-8000-000000000002\"
service_key_env = \"STRONGROOM_TEST_USERS_SERVICE_KEY\"
";
const SERVICE_KEY_ENV: &str = "STRONGROOM_TEST_USERS_SERVICE_KEY";
const SERVICE_KEY: &str = "srk1_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").expect("probe").local_addr().expect("port").port()
}

fn start(schema: &str, extra_args: &[&str]) -> Daemon {
    start_with(schema, extra_args, "", &[])
}

/// Starts the daemon with `accounts` appended to its config and `env` set.
fn start_with(schema: &str, extra_args: &[&str], accounts: &str, env: &[(&str, &str)]) -> Daemon {
    let listen = SocketAddr::from(([127, 0, 0, 1], free_port()));
    let admin = SocketAddr::from(([127, 0, 0, 1], free_port()));
    let service = SocketAddr::from(([127, 0, 0, 1], free_port()));
    let mut config = NamedTempFile::new().expect("private config");
    write!(
        config,
        "[server]\nlisten = \"{listen}\"\nservice_listen = \"{service}\"\n\n\
         [database]\nschema = \"{schema}\"\nmax_connections = 2\n\n\
         [sessions]\nttl_seconds = 3600\n{accounts}"
    )
    .expect("write config");
    let child = Command::new(env!("CARGO_BIN_EXE_strongroomd"))
        .args(extra_args)
        .envs(env.iter().copied())
        .env("STRONGROOM_CONFIG", config.path())
        .env("STRONGROOM_DATABASE_URL", database_url())
        .env("STRONGROOM_ADMIN_LISTEN", admin.to_string())
        .env("RUST_LOG", "info")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("launch strongroomd");
    Daemon { child, listen, admin, service, config }
}

/// One `Connection: close` request; the whole response as text.
fn get(addr: SocketAddr, path: &str) -> String {
    get_with(addr, path, "")
}

/// [`get`] with extra header lines, each ending in `\r\n`.
fn get_with(addr: SocketAddr, path: &str, headers: &str) -> String {
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream.set_read_timeout(Some(Duration::from_secs(10))).expect("read timeout");
    let head =
        format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n{headers}Connection: close\r\n\r\n");
    stream.write_all(head.as_bytes()).expect("request");
    let mut response = String::new();
    stream.read_to_string(&mut response).expect("response");
    response
}

fn database_url() -> String {
    std::env::var("STRONGROOM_TEST_DATABASE_URL").expect("disposable database URL")
}

fn schema(label: &str) -> String {
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).expect("clock").as_nanos();
    format!("strongroom_daemon_{label}_{}_{nonce}", std::process::id())
}

impl Daemon {
    fn wait_ready(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(15);
        while TcpStream::connect(self.listen).is_err() {
            assert!(self.child.try_wait().expect("poll").is_none(), "{}", self.stderr());
            assert!(Instant::now() < deadline, "daemon never listened");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn signal(&self, name: &str) {
        let status = Command::new("kill")
            .args([&format!("-{name}"), &self.child.id().to_string()])
            .status()
            .expect("kill");
        assert!(status.success(), "kill -{name}");
    }

    /// Exit status and log, waiting a bounded time.
    fn exit(&mut self) -> (bool, String) {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if let Some(status) = self.child.try_wait().expect("wait") {
                return (status.success(), self.stderr());
            }
            if Instant::now() > deadline {
                self.child.kill().expect("kill stuck daemon");
                panic!("daemon did not exit: {}", self.stderr());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn stderr(&mut self) -> String {
        let mut log = String::new();
        if self.child.try_wait().ok().flatten().is_some()
            && let Some(stderr) = self.child.stderr.as_mut()
        {
            stderr.read_to_string(&mut log).expect("daemon log");
        }
        log
    }
}

/// A test that fails mid-way must not leave its daemon running.
impl Drop for Daemon {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            // Best effort: the test is already over, and a daemon that has
            // just exited makes `kill` fail harmlessly.
            self.child.kill().ok();
            self.child.wait().ok();
        }
    }
}

async fn drop_schema(schema: &str) {
    let mut conn = PgConnection::connect(&database_url()).await.expect("cleanup connection");
    sqlx::raw_sql(AssertSqlSafe(format!("DROP SCHEMA IF EXISTS {schema} CASCADE")))
        .execute(&mut conn)
        .await
        .expect("drop disposable schema");
    conn.close().await.expect("close cleanup connection");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs disposable PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn sigterm_stops_accepting_drains_and_exits_cleanly() {
    let schema = schema("term");
    let mut daemon = start(&schema, &["--migrate"]);
    daemon.wait_ready();
    let live = get(daemon.admin, "/admin/live");
    assert!(live.starts_with("HTTP/1.1 200"), "{live}");
    let ready = get(daemon.admin, "/admin/ready");
    assert!(ready.starts_with("HTTP/1.1 200"), "{ready}");
    let expected = format!(r#"{{"schema_version":{LATEST_VERSION},"status":"ready"}}"#);
    assert!(ready.ends_with(&expected), "{ready}");
    let mut idle = TcpStream::connect(daemon.listen).expect("keep-alive client");
    idle.write_all(b"GET /me HTTP/1.1\r\nHost: localhost\r\n\r\n").expect("request");
    let mut first = [0; 12];
    idle.read_exact(&mut first).expect("response");
    assert_eq!(&first, b"HTTP/1.1 401");

    daemon.signal("TERM");
    let (clean, log) = daemon.exit();
    drop_schema(&schema).await;
    assert!(clean, "exit status: {log}");
    for needle in ["SIGTERM received", "drained; shutting down"] {
        assert!(log.contains(needle), "missing {needle:?} in {log}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs disposable PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn the_public_daemon_never_migrates_unless_asked() {
    let schema = schema("gate");
    let mut refused = start(&schema, &[]);
    let config = refused.config.path().to_owned();
    let (clean, log) = refused.exit();
    assert!(!clean, "an unmigrated schema must stop startup: {log}");
    assert!(log.contains("run `strongroom-admin migrate` first"), "{log}");
    let mut conn = PgConnection::connect(&database_url()).await.expect("inspect");
    let created: bool = sqlx::query_scalar("SELECT to_regnamespace($1) IS NOT NULL")
        .bind(&schema)
        .fetch_one(&mut conn)
        .await
        .expect("namespace lookup");
    assert!(!created, "the serving process created schema objects");

    let migrate = || {
        let output = Command::new(env!("CARGO_BIN_EXE_strongroom-admin"))
            .arg("migrate")
            .env("STRONGROOM_CONFIG", &config)
            .env("STRONGROOM_DATABASE_URL", database_url())
            .env("RUST_LOG", "off")
            .output()
            .expect("strongroom-admin migrate");
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout).expect("utf-8")
    };
    assert_eq!(migrate(), format!("applied: schema created at version {LATEST_VERSION}\n"));
    assert_eq!(migrate(), format!("unchanged: already at version {LATEST_VERSION}\n"));

    let mut daemon = start(&schema, &[]);
    daemon.wait_ready();
    let ready = get(daemon.admin, "/admin/ready");
    daemon.signal("INT");
    let (clean, log) = daemon.exit();
    drop_schema(&schema).await;
    conn.close().await.expect("close");
    assert!(ready.starts_with("HTTP/1.1 200"), "{ready}");
    assert!(clean, "{log}");
    assert!(log.contains("SIGINT received"), "{log}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs disposable PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn the_service_api_listens_apart_and_needs_its_key_to_boot() {
    let schema = schema("service");
    // No key in the environment: the daemon must not start at all.
    let mut refused = start_with(&schema, &["--migrate"], NAMESPACE, &[]);
    let (clean, log) = refused.exit();
    assert!(!clean, "a registering namespace without its key must stop the boot: {log}");
    assert!(log.contains("`users`") && log.contains(SERVICE_KEY_ENV), "{log}");
    let mut weak = start_with(&schema, &["--migrate"], NAMESPACE, &[(SERVICE_KEY_ENV, "hunter2")]);
    let (clean, log) = weak.exit();
    assert!(!clean && log.contains("must hold `srk1_`"), "{log}");
    assert!(!log.contains("hunter2"), "the key never reaches the log: {log}");

    let mut daemon =
        start_with(&schema, &["--migrate"], NAMESPACE, &[(SERVICE_KEY_ENV, SERVICE_KEY)]);
    daemon.wait_ready();
    let events = "/accounts/users/service/events";
    let feed =
        get_with(daemon.service, events, &format!("X-Strongroom-Service-Key: {SERVICE_KEY}\r\n"));
    assert!(feed.starts_with("HTTP/1.1 200"), "{feed}");
    assert!(feed.ends_with(r#"{"events":[],"next":null,"oldest_at":null}"#), "{feed}");
    let anonymous = get(daemon.service, events);
    assert!(anonymous.starts_with("HTTP/1.1 401"), "{anonymous}");
    let browser = get_with(
        daemon.service,
        events,
        &format!("X-Strongroom-Service-Key: {SERVICE_KEY}\r\nSec-Fetch-Site: same-origin\r\n"),
    );
    assert!(browser.starts_with("HTTP/1.1 403"), "{browser}");
    // The public listener never serves the service API.
    let public =
        get_with(daemon.listen, events, &format!("X-Strongroom-Service-Key: {SERVICE_KEY}\r\n"));
    assert!(public.starts_with("HTTP/1.1 404"), "{public}");
    daemon.signal("TERM");
    let (clean, log) = daemon.exit();
    drop_schema(&schema).await;
    assert!(clean, "{log}");
    assert!(!log.contains(&SERVICE_KEY[5..]), "the key never reaches the log: {log}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs disposable PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn sigterm_still_stops_a_daemon_whose_log_reader_went_away() {
    let schema = schema("logless");
    let mut daemon = start(&schema, &["--migrate"]);
    daemon.wait_ready();
    // A supervisor that closed its end of the log pipe: every write now fails.
    drop(daemon.child.stderr.take());
    daemon.signal("TERM");
    let (clean, _) = daemon.exit();
    drop_schema(&schema).await;
    assert!(clean, "the SIGTERM handler's own log line must not stop the shutdown");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs disposable PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn a_sweeping_daemon_says_so_and_still_drains_at_once() {
    let schema = schema("sweep");
    let retention = "\n[retention]\nprune_interval_minutes = 60\n";
    let mut daemon = start_with(&schema, &["--migrate"], retention, &[]);
    daemon.wait_ready();
    daemon.signal("TERM");
    let started = Instant::now();
    let (clean, log) = daemon.exit();
    drop_schema(&schema).await;
    assert!(clean, "{log}");
    assert!(log.contains("sweeping retired sessions, links and events"), "{log}");
    assert!(log.contains("drained; shutting down"), "{log}");
    assert!(started.elapsed() < Duration::from_secs(5), "waiting for a sweep interval: {log}");
}
