//! Helpers for in-process router tests.

use std::convert::Infallible;
use std::net::IpAddr;
use std::sync::{Arc, OnceLock};

use base64ct::{Base64, Base64UrlUnpadded, Encoding as _};
use rama::Service;
use rama::bytes::Bytes;
use rama::crypto::dep::rcgen;
use rama::extensions::ExtensionsRef as _;
use rama::http::body::util::BodyExt;
use rama::http::body::{Frame, StreamingBody};
use rama::http::{Body, HeaderMap, Method, Request, Response, StatusCode};
use rama::net::address::SocketAddress;
use rama::net::stream::SocketInfo;
use rama::tls::rustls::dep::rustls;
use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use uuid::Uuid;
use webauthn_authenticator_rs::WebauthnAuthenticator as _;
use webauthn_authenticator_rs::prelude::{
    CreationChallengeResponse, RequestChallengeResponse, Url,
};
use webauthn_authenticator_rs::softtoken::SoftToken;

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

pub struct Pki {
    pub server: Arc<rustls::ServerConfig>,
}

/// A throwaway CA and a 127.0.0.1 leaf. The CA is appended to `SSL_CERT_FILE`
/// before any TLS client exists, so rama's process-wide trust store holds it.
pub fn pki() -> &'static Pki {
    static PKI: OnceLock<Pki> = OnceLock::new();
    PKI.get_or_init(|| {
        let path = std::env::var_os("SSL_CERT_FILE")
            .expect("set SSL_CERT_FILE to a writable path for the HTTPS JWKS tests");
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("CA");
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.key_usages =
            vec![rcgen::KeyUsagePurpose::KeyCertSign, rcgen::KeyUsagePurpose::CrlSign];
        let ca_key = rcgen::KeyPair::generate().expect("CA key");
        let ca_cert = ca_params.self_signed(&ca_key).expect("CA certificate");
        let issuer = rcgen::Issuer::new(ca_params, ca_key);
        let leaf_key = rcgen::KeyPair::generate().expect("leaf key");
        let leaf = rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned()])
            .expect("leaf")
            .signed_by(&leaf_key, &issuer)
            .expect("leaf certificate");
        let encoded = Base64::encode_string(ca_cert.der());
        let lines: Vec<&str> = encoded
            .as_bytes()
            .chunks(64)
            .map(|chunk| std::str::from_utf8(chunk).expect("base64"))
            .collect();
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            lines.join("\n")
        );
        // Append: a file seeded with the system roots keeps serving the rest
        // of the process (and anything else sharing the variable).
        std::io::Write::write_all(
            &mut std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
                .expect("open SSL_CERT_FILE"),
            pem.as_bytes(),
        )
        .expect("write SSL_CERT_FILE");
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into());
        #[expect(
            deprecated,
            reason = "ring is the fleet's rustls provider; upstream deprecates it for lacking post-quantum algorithms"
        )]
        let provider = rustls::crypto::ring::default_provider();
        let server = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .with_no_client_auth()
            .with_single_cert(vec![leaf.der().clone()], key)
            .expect("server config");
        Pki { server: Arc::new(server) }
    })
}

/// The browser origin the software authenticator signs for.
pub const PASSKEY_ORIGIN: &str = "https://app.example.test";

/// See the core suite: the soft token holds no resident keys, so this plays
/// the browser's part for a discoverable credential; every signature is real.
pub struct SoftKey(SoftToken);

impl SoftKey {
    pub fn new() -> Self {
        Self(SoftToken::new(true).expect("soft token").0)
    }

    fn origin() -> Url {
        Url::parse(PASSKEY_ORIGIN).expect("origin")
    }

    pub fn register(&mut self, options: &Value) -> Value {
        let mut options = options.clone();
        let selection = &mut options["publicKey"]["authenticatorSelection"];
        selection["residentKey"] = "discouraged".into();
        selection["requireResidentKey"] = false.into();
        let options: CreationChallengeResponse =
            serde_json::from_value(options).expect("creation options");
        let credential = self.0.do_registration(Self::origin(), options).expect("registration");
        serde_json::to_value(credential).expect("attestation JSON")
    }

    pub fn sign(
        &mut self,
        options: &Value,
        discoverable: Option<(&str, Uuid)>,
        verify: bool,
    ) -> Value {
        let mut options = options.clone();
        if let Some((id, _)) = discoverable {
            options["publicKey"]["allowCredentials"] = json!([{"type": "public-key", "id": id}]);
        }
        if !verify {
            options["publicKey"]["userVerification"] = "discouraged".into();
        }
        let options: RequestChallengeResponse =
            serde_json::from_value(options).expect("request options");
        let assertion = self.0.do_authentication(Self::origin(), options).expect("assertion");
        let mut assertion = serde_json::to_value(assertion).expect("assertion JSON");
        if let Some((_, user)) = discoverable {
            assertion["response"]["userHandle"] =
                Base64UrlUnpadded::encode_string(user.as_bytes()).into();
        }
        assertion
    }
}
