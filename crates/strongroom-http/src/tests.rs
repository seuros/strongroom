use super::*;
use std::assert_matches;

use crate::test_support::{reply, request};
use rama::http::Method;
use rama::http::service::web::response::IntoResponse;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Notify, oneshot};

/// MOCKED: an endpoint that parks until released, announcing when it has started.
#[derive(Debug, Clone, Default)]
struct Gate {
    entered: Arc<Notify>,
    release: Arc<Notify>,
}

impl Service<Request> for Gate {
    type Output = Response;
    type Error = Infallible;

    async fn serve(&self, _req: Request) -> Result<Response, Infallible> {
        self.entered.notify_one();
        self.release.notified().await;
        Ok("released".into_response())
    }
}

struct Running {
    addr: SocketAddr,
    gate: Gate,
    scope: Scope,
    trigger: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<Result<(), ServeError>>,
}

async fn start(limits: Limits) -> Running {
    let gate = Gate::default();
    let router = Router::new().with_get("/ok", "ok").with_get("/slow", gate.clone());
    let listener = bind(SocketAddr::from(([127, 0, 0, 1], 0))).await.expect("bind loopback");
    let addr = listener.local_addr().expect("bound address");
    let (trigger, signal) = oneshot::channel::<()>();
    let scope = Scope::new().with_signal(async move {
        let _closed_or_sent = signal.await;
    });
    let metrics = Arc::new(Metrics::default());
    let task = tokio::spawn(serve(listener, service(router), limits, scope.clone_weak(), metrics));
    Running { addr, gate, scope, trigger, task }
}

async fn send(addr: SocketAddr, path: &str) -> TcpStream {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    let head = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream.write_all(head.as_bytes()).await.expect("request");
    stream
}

/// Everything the server sends until it closes, within a bounded wait.
async fn drain(mut stream: TcpStream) -> String {
    let mut received = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut received))
        .await
        .expect("server closes within the deadline")
        .expect("read");
    String::from_utf8(received).expect("ascii response")
}

const LONG: Limits = Limits {
    max_connections: 64,
    header_timeout: Duration::from_secs(30),
    request_timeout: Duration::from_secs(30),
};

#[tokio::test]
async fn connections_beyond_the_cap_are_closed_on_accept() {
    let server = start(Limits { max_connections: 1, ..LONG }).await;
    let parked = send(server.addr, "/slow").await;
    server.gate.entered.notified().await;

    let over_cap = drain(TcpStream::connect(server.addr).await.expect("connect")).await;
    assert_eq!(over_cap, "", "an over-cap connection is closed without a response");

    server.gate.release.notify_one();
    assert!(drain(parked).await.ends_with("released"));
    let after = drain(send(server.addr, "/ok").await).await;
    assert!(after.starts_with("HTTP/1.1 200"), "slot is free again: {after}");
    server.task.abort();
}

#[tokio::test]
async fn idle_connections_close_after_the_header_timeout() {
    let limits = Limits { header_timeout: Duration::from_millis(200), ..LONG };
    let server = start(limits).await;
    let started = std::time::Instant::now();
    let silent = TcpStream::connect(server.addr).await.expect("connect");
    let mut slow = TcpStream::connect(server.addr).await.expect("connect");
    slow.write_all(b"GET /ok HTTP/1.1\r\nHost: loc").await.expect("partial headers");
    assert_eq!(drain(silent).await, "");
    let partial = drain(slow).await;
    assert!(!partial.contains("200"), "incomplete headers are never served: {partial}");
    assert!(started.elapsed() < Duration::from_secs(3), "{:?}", started.elapsed());
    server.task.abort();
}

#[tokio::test]
async fn responses_are_dated_by_the_adapter() {
    let server = start(LONG).await;
    let answer = drain(send(server.addr, "/ok").await).await.to_ascii_lowercase();
    assert!(answer.starts_with("http/1.1 200"), "{answer}");
    assert_eq!(answer.matches("\r\ndate: ").count(), 1, "one Date header: {answer}");
    assert!(!answer.contains("\r\nserver:"), "no Server header: {answer}");
    server.task.abort();
}

/// A request head of `fields` header fields, `Host` and `Connection` included.
fn head_with(fields: usize) -> String {
    use std::fmt::Write as _;

    let mut head = String::from("GET /ok HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n");
    for index in 2..fields {
        write!(head, "X-Filler-{index}: 1\r\n").expect("formatting into a String cannot fail");
    }
    head.push_str("\r\n");
    head
}

#[tokio::test]
async fn request_heads_keep_their_field_and_size_bounds() {
    let server = start(LONG).await;
    let ask = async |head: String| {
        let mut stream = TcpStream::connect(server.addr).await.expect("connect");
        stream.write_all(head.as_bytes()).await.expect("request");
        drain(stream).await
    };
    let at_the_bound = ask(head_with(MAX_HEADERS)).await;
    assert!(at_the_bound.starts_with("HTTP/1.1 200"), "{at_the_bound}");
    let one_more = ask(head_with(MAX_HEADERS + 1)).await;
    assert!(one_more.starts_with("HTTP/1.1 431"), "{one_more}");

    let oversized = format!(
        "GET /ok HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nX-Filler: {}\r\n\r\n",
        "a".repeat(MAX_HEAD_BYTES),
    );
    let mut stream = TcpStream::connect(server.addr).await.expect("connect");
    // The server may answer and close before the whole head is written.
    let _refused_midway = stream.write_all(oversized.as_bytes()).await;
    let mut answer = [0_u8; 12];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut answer))
        .await
        .expect("answered within the deadline")
        .expect("status line");
    assert_eq!(&answer, b"HTTP/1.1 431");
    server.task.abort();
}

#[tokio::test]
async fn shutdown_stops_accepting_and_drains_in_flight_requests() {
    let server = start(LONG).await;
    let parked = send(server.addr, "/slow").await;
    server.gate.entered.notified().await;
    server.trigger.send(()).expect("signal");

    let stopped = tokio::time::timeout(Duration::from_secs(5), async {
        while TcpStream::connect(server.addr).await.is_ok() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(stopped.is_ok(), "the listener closes on the signal");
    assert_matches!(server.task.await, Ok(Ok(())));

    let drained = tokio::spawn(tokio::time::timeout(Duration::from_secs(5), server.scope.join()));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!drained.is_finished(), "shutdown waits for the in-flight request");
    server.gate.release.notify_one();
    assert!(drain(parked).await.ends_with("released"), "in-flight request completes");
    let drained = drained.await.expect("shutdown task");
    assert_matches!(drained, Ok(Ok(_)), "every connection finished inside the grace period");
}

#[tokio::test(start_paused = true)]
async fn requests_past_their_deadline_get_a_retryable_503() {
    let gate = Gate::default();
    let metrics = Arc::new(Metrics::default());
    let deadline = Deadline {
        inner: gate.clone(),
        timeout: Duration::from_secs(30),
        metrics: Arc::clone(&metrics),
    };
    let started = tokio::time::Instant::now();
    let Ok(response) = deadline.serve(request(Method::GET, "/slow", &[], "")).await;
    assert_eq!(started.elapsed(), Duration::from_secs(30));
    let reply = reply(response).await;
    assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(reply.text(), r#"{"error":"request timed out"}"#);
    assert_eq!(reply.headers["retry-after"], "1");
    assert_eq!(reply.headers["cache-control"], "no-store");
    assert!(metrics.render().contains("strongroom_request_timeouts_total 1"));
}

#[test]
fn public_limits_follow_the_server_config() {
    let config: strongroom_core::config::Config =
        include_str!("../tests/fixtures/config.toml").parse().expect("config");
    let limits = Limits::public(&config.server);
    assert_eq!(limits.max_connections, 1024);
    assert_eq!(limits.header_timeout, Duration::from_secs(5));
    assert_eq!(limits.request_timeout, Duration::from_secs(30));
}
