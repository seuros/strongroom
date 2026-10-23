//! Health endpoints served by the public daemon on its loopback admin listener:
//!
//! - `GET /admin/live`: the process is serving (no dependencies checked);
//! - `GET /admin/ready` (alias `/admin/health`): the database answers and its
//!   schema is the version this build serves.

use std::convert::Infallible;
use std::sync::Arc;

use rama::Service;
use rama::http::header::{self, HeaderValue};
use rama::http::service::web::Router;
use rama::http::service::web::response::{IntoResponse, Json};
use rama::http::{Request, Response, StatusCode};
use serde_json::json;
use sqlx::PgPool;
use strongroom_core::config::SchemaName;
use strongroom_core::db::migrations::LATEST_VERSION;
use strongroom_core::db::pool::schema_version;
use tokio::net::TcpListener;

use crate::metrics::Metrics;
use crate::{Limits, ServeError, ShutdownGuard};

/// What readiness checks: the serving pool and the schema it must find.
#[derive(Debug, Clone)]
pub struct AdminState {
    pool: PgPool,
    schema: SchemaName,
    metrics: Arc<Metrics>,
}

impl AdminState {
    /// `metrics` should be the public router's ([`crate::public::PublicState::metrics`]).
    #[must_use]
    pub const fn new(pool: PgPool, schema: SchemaName, metrics: Arc<Metrics>) -> Self {
        Self { pool, schema, metrics }
    }
}

/// Admin routes. Bind them to a private interface only.
#[must_use]
pub fn router(state: AdminState) -> Router {
    let state = Arc::new(state);
    let ready = Ready(Arc::clone(&state));
    Router::new()
        .with_get("/admin/live", Live)
        .with_get("/admin/ready", ready.clone())
        .with_get("/admin/health", ready)
        .with_get("/admin/metrics", Exposition(state))
}

/// Serves [`router`] on `listener` until `guard`'s shutdown, then drains.
///
/// # Errors
///
/// Returns [`ServeError`] when the listener fails.
pub async fn serve(
    listener: TcpListener,
    state: AdminState,
    guard: ShutdownGuard,
) -> Result<(), ServeError> {
    let metrics = Arc::clone(&state.metrics);
    crate::serve(listener, crate::service(router(state)), Limits::ADMIN, guard, metrics).await
}

#[derive(Debug, Clone, Copy)]
struct Live;

impl Service<Request> for Live {
    type Output = Response;
    type Error = Infallible;

    fn serve(
        &self,
        _req: Request,
    ) -> impl Future<Output = Result<Response, Infallible>> + Send + '_ {
        std::future::ready(Ok(status(StatusCode::OK, &json!({ "status": "live" }))))
    }
}

#[derive(Debug, Clone)]
struct Ready(Arc<AdminState>);

impl Service<Request> for Ready {
    type Output = Response;
    type Error = Infallible;

    async fn serve(&self, _req: Request) -> Result<Response, Infallible> {
        let AdminState { pool, schema, .. } = &*self.0;
        let reply = match schema_version(pool, schema).await {
            Ok(Some(LATEST_VERSION)) => status(
                StatusCode::OK,
                &json!({ "status": "ready", "schema_version": LATEST_VERSION }),
            ),
            Ok(found) => status(
                StatusCode::SERVICE_UNAVAILABLE,
                &json!({
                    "status": "unavailable", "reason": "schema",
                    "schema_version": found, "expected": LATEST_VERSION,
                }),
            ),
            Err(error) => {
                tracing::debug!(%error, "readiness: database unavailable");
                status(
                    StatusCode::SERVICE_UNAVAILABLE,
                    &json!({ "status": "unavailable", "reason": "database" }),
                )
            }
        };
        Ok(reply)
    }
}

#[derive(Debug, Clone)]
struct Exposition(Arc<AdminState>);

impl Service<Request> for Exposition {
    type Output = Response;
    type Error = Infallible;

    fn serve(
        &self,
        _req: Request,
    ) -> impl Future<Output = Result<Response, Infallible>> + Send + '_ {
        let mut response = self.0.metrics.render().into_response();
        let headers = response.headers_mut();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
        );
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
        std::future::ready(Ok(response))
    }
}

fn status(code: StatusCode, body: &serde_json::Value) -> Response {
    let mut response = (code, Json(body)).into_response();
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    response
}

#[cfg(test)]
mod tests;
