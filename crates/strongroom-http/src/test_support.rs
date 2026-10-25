//! Helpers for in-process router tests.

use std::convert::Infallible;
use std::net::IpAddr;

use rama::Service;
use rama::bytes::Bytes;
use rama::extensions::ExtensionsRef as _;
use rama::http::body::util::BodyExt;
use rama::http::body::{Frame, StreamingBody};
use rama::http::{Body, HeaderMap, Method, Request, Response, StatusCode};
use rama::net::address::SocketAddress;
use rama::net::stream::SocketInfo;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};

/// `(name, value)` request header pairs.
pub type Headers<'a> = &'a [(&'a str, &'a str)];

/// A served response, fully buffered.
#[derive(Debug)]
pub struct Reply {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
}

impl Reply {
    pub fn text(&self) -> &str {
        str::from_utf8(&self.body).expect("utf-8 body")
    }
}

/// Builds a first-party API request, including mutation intent.
pub fn request(method: Method, uri: &str, headers: Headers<'_>, body: impl Into<Body>) -> Request {
    let mutation = method == Method::POST || method == Method::DELETE;
    let builder =
        headers.iter().fold(Request::builder().method(method).uri(uri), |b, (name, value)| {
            b.header(*name, *value)
        });
    let builder = if mutation { builder.header("x-strongroom-request", "1") } else { builder };
    builder.body(body.into()).expect("valid test request")
}

/// Attaches the TCP peer a listener would have recorded for `req`.
pub fn from_peer(req: Request, peer: IpAddr) -> Request {
    req.extensions().insert(SocketInfo::new(None, SocketAddress::new(peer, 40_000)));
    req
}

// MOCKED: requests go straight into the service; no socket is bound.
pub async fn send<S>(service: &S, request: Request) -> Reply
where
    S: Service<Request, Output = Response, Error = Infallible>,
{
    match service.serve(request).await {
        Ok(response) => reply(response).await,
        Err(never) => match never {},
    }
}

/// Buffers `response` for assertions.
pub async fn reply(response: Response) -> Reply {
    let (parts, body) = response.into_parts();
    let body = body.collect().await.expect("buffered body").to_bytes();
    Reply { status: parts.status, headers: parts.headers, body }
}

// MOCKED: a lazy pool aimed at a closed port; unit requests must not reach it.
pub fn closed_pool() -> PgPool {
    let options = PgConnectOptions::new_without_pgpass()
        .host("127.0.0.1")
        .port(9)
        .username("strongroom")
        .database("strongroom");
    PgPoolOptions::new()
        .acquire_timeout(std::time::Duration::from_millis(200))
        .connect_lazy_with(options)
}

/// MOCKED: a log sink standing in for stderr.
#[derive(Clone, Default)]
pub struct Captured(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

/// Keeps a [`Captured`] sink installed on this thread while alive.
pub struct Capture {
    _second: tracing::Dispatch,
    _default: tracing::subscriber::DefaultGuard,
}

impl Captured {
    /// Routes this thread's `info` logs here until the [`Capture`] drops.
    pub fn install() -> (Self, Capture) {
        let log = Self::default();
        let writer = log.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::INFO)
            .finish();
        // With a single registered dispatcher tracing-core takes callsite interest
        // from whichever thread registers first; a second one makes it ask every
        // dispatcher.
        let second = tracing::Dispatch::new(tracing_subscriber::registry());
        let default = tracing::subscriber::set_default(subscriber);
        (log, Capture { _second: second, _default: default })
    }

    pub fn text(&self) -> String {
        String::from_utf8(self.0.lock().expect("log buffer").clone()).expect("utf-8 log")
    }
}

impl std::io::Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("log buffer").extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// MOCKED: a client that has not sent any body frames yet; counts its polls.
pub struct PendingBody(pub std::sync::Arc<std::sync::atomic::AtomicUsize>);

impl StreamingBody for PendingBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        std::task::Poll::Pending
    }
}
