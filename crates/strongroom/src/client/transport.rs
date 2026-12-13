//! How a service request reaches Strongroom.

use std::fmt;
use std::time::Duration;

use rama::Service as _;
use rama::graceful::WeakScope;
use rama::http::body::CollectOptions;
use rama::http::body::util::BodyExt as _;
use rama::http::{Body, Request};
use rama_http_backend::client::http_connect;

use super::SERVICE_KEY_HEADER;

/// The methods the service API uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Get,
    Post,
    /// Logout, on the public listener.
    Delete,
}

/// One request: the path (with its query) under the base URL, and a JSON
/// body. `Debug` never shows the body, which may carry secrets.
pub struct WireRequest {
    pub method: Method,
    pub path: String,
    pub body: Option<Vec<u8>>,
}

impl fmt::Debug for WireRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let path = self.path.split_once('?').map_or(self.path.as_str(), |(path, _)| path);
        f.debug_struct("WireRequest")
            .field("method", &self.method)
            .field("path", &path)
            .field("body", &self.body.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// One answer: its status, its `Retry-After` in seconds, and its body.
/// `Debug` never shows the body, which may carry secrets.
pub struct WireResponse {
    pub status: u16,
    pub retry_after: Option<Duration>,
    pub body: Vec<u8>,
}

impl fmt::Debug for WireResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WireResponse")
            .field("status", &self.status)
            .field("retry_after", &self.retry_after)
            .field("body_bytes", &self.body.len())
            .finish()
    }
}

/// Why a request got no answer. Carries no request, key or body.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TransportError {
    #[error("cannot connect to the service listener")]
    Connect,
    #[error("the service listener did not answer in time")]
    Timeout,
    #[error("the service listener's answer was malformed or too large")]
    Answer,
}

/// Sends service requests. Implement it to use another HTTP stack; it must
/// send `key` as `X-Strongroom-Service-Key`, exactly once, and no `Origin`
/// or `Sec-Fetch-*` header.
pub trait Transport: Send + Sync {
    fn send(
        &self,
        request: WireRequest,
        key: &str,
    ) -> impl Future<Output = Result<WireResponse, TransportError>> + Send;
}

/// Largest answer read: list pages and the feed stay well below it.
const MAX_ANSWER_BYTES: usize = 1024 * 1024;

/// Plain HTTP/1.1, one connection per request, to the service listener.
#[derive(Debug, Clone)]
pub struct HttpTransport {
    /// `host:port`.
    authority: String,
    /// Any path the base URL carries, without a trailing slash.
    base_path: String,
    timeout: Duration,
}

/// A base URL the transport cannot use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "invalid service base URL: expected plain http with a host and no query or fragment \
     (Strongroom's service listener has no TLS; tunnel to it locally)"
)]
pub struct BaseUrlError;

impl HttpTransport {
    /// The transport for `base_url`, e.g. `http://127.0.0.1:8082`, with a
    /// ten-second deadline per request.
    ///
    /// # Errors
    ///
    /// [`BaseUrlError`] for anything but `http` with a host.
    pub fn new(base_url: &str) -> Result<Self, BaseUrlError> {
        let url = url::Url::parse(base_url).map_err(|_| BaseUrlError)?;
        let host = url.host_str().ok_or(BaseUrlError)?;
        if url.scheme() != "http"
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(BaseUrlError);
        }
        let port = url.port_or_known_default().ok_or(BaseUrlError)?;
        Ok(Self {
            authority: format!("{host}:{port}"),
            base_path: url.path().trim_end_matches('/').to_owned(),
            timeout: Duration::from_secs(10),
        })
    }

    /// Replaces the per-request deadline.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    async fn exchange(
        &self,
        request: WireRequest,
        key: Option<&str>,
    ) -> Result<WireResponse, TransportError> {
        self.exchange_with(request, key, &[]).await.map(|(answer, _)| answer)
    }

    /// One request with `extra` headers, answering also the `Set-Cookie`
    /// values the listener sent.
    async fn exchange_with(
        &self,
        request: WireRequest,
        key: Option<&str>,
        extra: &[(&str, String)],
    ) -> Result<(WireResponse, Vec<String>), TransportError> {
        let uri = format!("http://{}{}{}", self.authority, self.base_path, request.path);
        let method = match request.method {
            Method::Get => rama::http::Method::GET,
            Method::Post => rama::http::Method::POST,
            Method::Delete => rama::http::Method::DELETE,
        };
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header("host", &self.authority)
            .header("connection", "close")
            .header("accept", "application/json");
        if let Some(key) = key {
            builder = builder.header(SERVICE_KEY_HEADER, key);
        }
        for (name, value) in extra {
            builder = builder.header(*name, value);
        }
        if request.body.is_some() {
            builder = builder.header("content-type", "application/json");
        }
        let http = builder
            .body(request.body.map_or_else(Body::empty, Body::from))
            .map_err(|_| TransportError::Connect)?;
        let stream = tokio::net::TcpStream::connect(&self.authority)
            .await
            .map_err(|_| TransportError::Connect)?;
        let connected = http_connect::<_, _, Body>(
            rama::tcp::TcpStream::new(stream),
            http,
            WeakScope::detached(),
        )
        .await
        .map_err(|_| TransportError::Connect)?;
        let response =
            connected.conn.serve(connected.input).await.map_err(|_| TransportError::Answer)?;
        let (parts, body) = response.into_parts();
        let retry_after = parts
            .headers
            .get("retry-after")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.trim().parse::<u64>().ok())
            .map(Duration::from_secs);
        let cookies = parts
            .headers
            .get_all("set-cookie")
            .iter()
            .filter_map(|value| value.to_str().ok().map(str::to_owned))
            .collect();
        let body = body
            .collect_with(CollectOptions::new().with_max_size(MAX_ANSWER_BYTES))
            .await
            .map_err(|_| TransportError::Answer)?
            .to_bytes()
            .to_vec();
        Ok((WireResponse { status: parts.status.as_u16(), retry_after, body }, cookies))
    }
}

impl Transport for HttpTransport {
    async fn send(&self, request: WireRequest, key: &str) -> Result<WireResponse, TransportError> {
        tokio::time::timeout(self.timeout, self.exchange(request, Some(key)))
            .await
            .map_err(|_| TransportError::Timeout)?
    }
}

impl HttpTransport {
    /// `GET path` with no credentials, for public documents such as
    /// `/.well-known/jwks.json` on the public listener.
    ///
    /// # Errors
    ///
    /// [`TransportError`] when no answer arrives.
    pub async fn get_public(&self, path: &str) -> Result<WireResponse, TransportError> {
        let request = WireRequest { method: Method::Get, path: path.to_owned(), body: None };
        tokio::time::timeout(self.timeout, self.exchange(request, None))
            .await
            .map_err(|_| TransportError::Timeout)?
    }
}

impl crate::public::PublicTransport for HttpTransport {
    async fn send(
        &self,
        request: crate::public::PublicRequest,
    ) -> Result<crate::public::PublicResponse, TransportError> {
        let mut extra = Vec::new();
        if request.wire.method != Method::Get {
            extra.push((crate::public::INTENT_HEADER, "1".to_owned()));
        }
        if let Some(token) = &request.bearer {
            extra.push(("authorization", format!("Bearer {token}")));
        }
        if let Some(visitor) = request.visitor {
            extra.push(("x-forwarded-for", visitor.to_string()));
        }
        let (answer, cookies) =
            tokio::time::timeout(self.timeout, self.exchange_with(request.wire, None, &extra))
                .await
                .map_err(|_| TransportError::Timeout)??;
        Ok(crate::public::PublicResponse {
            session: crate::public::SessionToken::from_cookies(&cookies),
            answer,
        })
    }
}
