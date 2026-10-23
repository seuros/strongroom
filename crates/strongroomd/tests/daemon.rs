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
    config: NamedTempFile,
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").expect("probe").local_addr().expect("port").port()
}

fn start(schema: &str, extra_args: &[&str]) -> Daemon {
    let listen = SocketAddr::from(([127, 0, 0, 1], free_port()));
    let admin = SocketAddr::from(([127, 0, 0, 1], free_port()));
    let mut config = NamedTempFile::new().expect("private config");
    write!(
        config,
        "[server]\nlisten = \"{listen}\"\n\n[database]\nschema = \"{schema}\"\nmax_connections = 2\n\n\
         [sessions]\nttl_seconds = 3600\n"
    )
    .expect("write config");
    let child = Command::new(env!("CARGO_BIN_EXE_strongroomd"))
        .args(extra_args)
        .env("STRONGROOM_CONFIG", config.path())
        .env("STRONGROOM_DATABASE_URL", database_url())
        .env("STRONGROOM_ADMIN_LISTEN", admin.to_string())
        .env("RUST_LOG", "info")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("launch strongroomd");
    Daemon { child, listen, admin, config }
}

/// One `Connection: close` request; the whole response as text.
fn get(addr: SocketAddr, path: &str) -> String {
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream.set_read_timeout(Some(Duration::from_secs(10))).expect("read timeout");
    let head = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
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
