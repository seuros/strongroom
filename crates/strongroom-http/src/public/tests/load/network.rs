//! Real loopback HTTP/1.1 through the production transport (connection cap,
//! header timeout, request deadline, graceful drain), with a bounded test client.

use super::*;
use crate::{Limits, Scope};
use rama::graceful::WeakScope;
use rama_http_backend::client::http_connect;
use sqlx::PgPool;
use std::net::SocketAddr;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::oneshot;

pub(super) struct Server {
    pub addr: SocketAddr,
    stop: Option<oneshot::Sender<()>>,
}

impl Server {
    pub async fn fresh(pool: &PgPool, config: &Config) -> (Arc<PublicState>, Self) {
        let state = Arc::new(PublicState::new(pool.clone(), config).expect("state"));
        let server = Self::start(Arc::clone(&state), config).await;
        (state, server)
    }

    pub async fn start(state: Arc<PublicState>, config: &Config) -> Self {
        let listener = crate::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await.expect("bind");
        let addr = listener.local_addr().expect("bound address");
        let (stop, signal) = oneshot::channel::<()>();
        let scope = Scope::new().with_signal(async move {
            let _stopped_or_dropped = signal.await;
        });
        let service = crate::service(shared_router(&state));
        let limits = Limits::public(&config.server);
        tokio::spawn(async move {
            let metrics = state.metrics();
            let served = crate::serve(listener, service, limits, scope.clone_weak(), metrics).await;
            served.expect("load server");
        });
        Self { addr, stop: Some(stop) }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        // Stop accepting; open connections drain on their own deadlines.
        if let Some(stop) = self.stop.take() {
            let _listener_already_gone = stop.send(());
        }
    }
}

/// `X-Forwarded-For` value for simulated client `index` (benchmark range 198.18.0.0/15).
pub(super) fn client(index: usize) -> String {
    format!("198.18.{}.{}", (index >> 8) & 0xff, index & 0xff)
}

pub(super) async fn write_request(
    addr: SocketAddr,
    body: &str,
    length: usize,
    index: usize,
) -> TcpStream {
    let mut stream = TcpStream::connect(addr).await.expect("connect loopback client");
    let header = format!(
        "POST /auth/login HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\
         X-Strongroom-Request: 1\r\nX-Forwarded-For: {}\r\nContent-Type: application/json\r\n\
         Content-Length: {length}\r\n\r\n",
        client(index),
    );
    stream.write_all(header.as_bytes()).await.expect("write headers");
    stream.write_all(body.as_bytes()).await.expect("write body");
    stream
}

pub(super) async fn call(addr: SocketAddr, body: String, index: usize) -> (u16, Duration) {
    let start = Instant::now();
    let forwarded = client(index);
    let response = tokio::time::timeout(Duration::from_secs(90), async {
        let stream = TcpStream::connect(addr).await.expect("connect loopback client");
        let request = request(
            Method::POST,
            &format!("http://{addr}/auth/login"),
            &[
                ("content-type", "application/json"),
                ("connection", "close"),
                ("x-forwarded-for", &forwarded),
            ],
            body,
        );
        let connected = http_connect::<_, _, Body>(
            rama::tcp::TcpStream::new(stream),
            request,
            WeakScope::detached(),
        )
        .await
        .expect("HTTP handshake");
        // Rama handles HTTP response framing. Waiting for TCP EOF instead can
        // misclassify an early 503 followed by an unread-request-body reset.
        let response = connected.conn.serve(connected.input).await.expect("HTTP response");
        let (parts, body) = response.into_parts();
        body.collect_with(CollectOptions::new().with_max_size(64 * 1024))
            .await
            .expect("bounded response body");
        parts
    })
    .await
    .expect("load request deadline");
    let elapsed = start.elapsed();
    let status = response.status.as_u16();
    if status == 429 || status == 503 {
        assert_eq!(response.headers[header::CACHE_CONTROL], "no-store");
        assert!(response.headers.contains_key(header::RETRY_AFTER));
        assert!(!response.headers.contains_key(header::SET_COOKIE));
    }
    (status, elapsed)
}

/// Which admission slots a wait concerns.
#[derive(Debug, Clone, Copy)]
pub(super) enum Slots {
    Readers,
    Workers,
}

/// Waits until exactly `expected` slots are free. Panics after a bounded wait:
/// the DB/hash deadlines and the body deadline all end well inside it.
pub(super) async fn wait_slots(state: &PublicState, slots: Slots, expected: usize) {
    let semaphore = match slots {
        Slots::Readers => &state.login.readers,
        Slots::Workers => &state.login.workers,
    };
    let waited = tokio::time::timeout(Duration::from_secs(30), async {
        while semaphore.available_permits() != expected {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert!(
        waited.is_ok(),
        "{slots:?}: {} free, expected {expected}",
        semaphore.available_permits()
    );
}

/// Every slot of the configured policy is free again.
pub(super) async fn wait_idle(state: &PublicState, config: &Config) {
    let limits = config.login_limits;
    wait_slots(state, Slots::Readers, usize::from(limits.max_body_readers.get())).await;
    wait_slots(state, Slots::Workers, usize::from(limits.max_in_flight.get())).await;
}
