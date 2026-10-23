//! Helpers for in-process router tests.

use std::convert::Infallible;
use std::net::IpAddr;

use rama::Service;
use rama::bytes::Bytes;
use rama::extensions::ExtensionsRef as _;
use rama::http::body::util::BodyExt;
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
