//! Rama HTTP adapter for the Strongroom kernel.
//!
//! Three routers: [`public`] (`/auth/*`, `/me`, verification and recovery
//! links), [`service`] (registration, verification and recovery issuing and
//! the event feed, for the application's server) and [`admin`] (health). All
//! are served over HTTP/1.1 with the same transport limits: a connection cap, a
//! header/idle timeout and a whole-request deadline. Serving stops accepting on
//! the shutdown signal; the [`Scope`] then waits for open connections.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rama::Service;
use rama::error::BoxError;
use rama::http::core::server::conn::{HeaderReadTimeout, IdleTimeout};
use rama::http::header::DATE;
use rama::http::headers::{DateNow, HeaderMapExt as _};
use rama::http::layer::error_handling::ErrorHandler;
use rama::http::service::web::Router;
use rama::http::{Request, Response, StatusCode};
use rama_http_backend::server::HttpServer;
use strongroom_core::config::ServerConfig;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

use metrics::Metrics;

pub use db::Db;
pub use rama::graceful::{Scope, WeakScope};

pub mod admin;
pub mod db;
mod fetch;
pub mod metrics;
pub mod public;
pub mod service;

#[cfg(test)]
mod test_support;

/// The listener could not be bound or the server stopped with an error.
#[derive(Debug, thiserror::Error)]
#[error("HTTP server on {addr} failed")]
pub struct ServeError {
    pub addr: SocketAddr,
    #[source]
    source: BoxError,
}

/// Transport limits applied to every connection of one listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub max_connections: usize,
    pub header_timeout: Duration,
    pub request_timeout: Duration,
}

impl Limits {
    /// The public listener's limits from `[server]`.
    #[must_use]
    pub fn public(server: &ServerConfig) -> Self {
        Self {
            max_connections: usize::from(server.max_connections.get()),
            header_timeout: Duration::from_secs(server.header_timeout_seconds.get().into()),
            request_timeout: Duration::from_secs(server.request_timeout_seconds.get().into()),
        }
    }

    /// Health probes: few connections, short deadlines.
    pub const ADMIN: Self = Self {
        max_connections: 16,
        header_timeout: Duration::from_secs(5),
        request_timeout: Duration::from_secs(10),
    };
}

/// Request heads keep the bounds the transport had before rama 0.5 raised its
/// defaults (4096 fields, 1 MiB): at most this many header fields...
const MAX_HEADERS: usize = 100;

/// ...in at most this many bytes, request line included. Beyond either, `431`.
const MAX_HEAD_BYTES: usize = 8192 + 4096 * 100;

/// Binds `addr` up front, so startup fails before anything is served.
///
/// # Errors
///
/// Returns [`ServeError`] when the address cannot be bound.
pub async fn bind(addr: SocketAddr) -> Result<TcpListener, ServeError> {
    TcpListener::bind(addr).await.map_err(|source| ServeError { addr, source: source.into() })
}

/// Turns router errors (404, 405) into responses, as `HttpServer` requires.
fn service<State>(router: Router<State>) -> Arc<ErrorHandler<Router<State>>>
where
    State: Send + Sync + Clone + 'static,
{
    Arc::new(ErrorHandler::new(router))
}

/// Accepts on `listener` until `scope` is cancelled. The listener holds the scope
/// while it accepts and every open connection holds it too: joining the [`Scope`]
/// waits for them to finish their request.
async fn serve<S>(
    listener: TcpListener,
    service: S,
    limits: Limits,
    scope: WeakScope,
    metrics: Arc<Metrics>,
) -> Result<(), ServeError>
where
    S: Service<Request, Output = Response, Error = Infallible> + Clone,
{
    let addr = listener.local_addr().map_err(|source| ServeError {
        addr: SocketAddr::from(([0, 0, 0, 0], 0)),
        source: source.into(),
    })?;
    let mut http = HttpServer::new_http1(scope.clone());
    http.http1_mut()
        // One fixed deadline for a request head, as before the adaptive default:
        // no rate rule, cut at the configured timeout.
        .set_header_read_timeout(HeaderReadTimeout {
            grace: limits.header_timeout,
            min_rate: 0,
            ceiling: limits.header_timeout,
        })
        // The same budget closes a connection that sends nothing, before its
        // first request and between requests.
        .set_idle_timeout(IdleTimeout {
            first_request: limits.header_timeout,
            idle: limits.header_timeout,
        })
        .set_max_headers(MAX_HEADERS)
        .set_max_header_size(MAX_HEAD_BYTES);
    let service =
        Deadline { inner: service, timeout: limits.request_timeout, metrics: Arc::clone(&metrics) };
    let connections = ConnectionCap {
        inner: http.service(service),
        slots: Arc::new(Semaphore::new(limits.max_connections)),
        metrics,
    };
    rama::tcp::server::TcpListener::from_tokio_tcp_listener(listener, scope)
        .serve(connections)
        .await;
    tracing::debug!(%addr, "listener stopped accepting");
    Ok(())
}

/// Closes connections beyond the cap as soon as they are accepted.
#[derive(Debug, Clone)]
struct ConnectionCap<S> {
    inner: S,
    slots: Arc<Semaphore>,
    metrics: Arc<Metrics>,
}

impl<S, Io> Service<Io> for ConnectionCap<S>
where
    S: Service<Io, Output = (), Error = BoxError>,
    Io: Send + 'static,
{
    type Output = ();
    type Error = BoxError;

    async fn serve(&self, io: Io) -> Result<(), BoxError> {
        let Ok(_slot) = self.slots.try_acquire() else {
            self.metrics.connection_refused();
            tracing::debug!("connection limit reached; closing the new connection");
            return Ok(());
        };
        self.inner.serve(io).await
    }
}

/// Bounds a whole request, body reads and database waits included.
#[derive(Debug, Clone)]
struct Deadline<S> {
    inner: S,
    timeout: Duration,
    metrics: Arc<Metrics>,
}

impl<S> Service<Request> for Deadline<S>
where
    S: Service<Request, Output = Response, Error = Infallible>,
{
    type Output = Response;
    type Error = Infallible;

    async fn serve(&self, req: Request) -> Result<Response, Infallible> {
        let mut response = match tokio::time::timeout(self.timeout, self.inner.serve(req)).await {
            Ok(Ok(served)) => served,
            Err(_elapsed) => {
                self.metrics.request_timeout();
                tracing::warn!(timeout = ?self.timeout, "request deadline exceeded");
                public::unavailable(StatusCode::SERVICE_UNAVAILABLE, "request timed out")
            }
        };
        // The server no longer dates responses itself.
        if !response.headers().contains_key(DATE) {
            response.headers_mut().typed_insert(DateNow::new());
        }
        Ok(response)
    }
}

#[cfg(test)]
mod tests;
