//! JWKS loading, caching and refetch policy of one trusted provider.
//!
//! The file-backed tests run everywhere. The HTTPS tests serve a JWKS from a
//! local TLS listener whose throwaway CA is trusted through `SSL_CERT_FILE`,
//! which rama reads once, before the first TLS handshake of the process. The
//! production fetcher keeps refusing anything but `https`; there is no
//! plaintext or custom-root hook. Run them with:
//!
//! ```sh
//! rm -f target/oidc-test-ca.pem
//! SSL_CERT_FILE=$PWD/target/oidc-test-ca.pem \
//!   cargo test -p strongroom-http oidc::keys -- --include-ignored
//! ```

use super::*;

use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use base64ct::{Base64, Base64UrlUnpadded, Encoding as _};
use rama::crypto::dep::rcgen;
use rama::tls::rustls::dep::{rustls, tokio_rustls};
use ring::rand::SystemRandom;
use ring::signature::{self, EcdsaKeyPair, KeyPair as _};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

const ISSUER: &str = "https://issuer.example";

/// A P-256 signing key published under `kid`.
struct Signer {
    kid: &'static str,
    key: EcdsaKeyPair,
}

impl Signer {
    fn new(kid: &'static str) -> Self {
        let rng = SystemRandom::new();
        let alg = &signature::ECDSA_P256_SHA256_FIXED_SIGNING;
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(alg, &rng).expect("generate");
        Self { kid, key: EcdsaKeyPair::from_pkcs8(alg, pkcs8.as_ref(), &rng).expect("key") }
    }

    fn jwk(&self) -> Value {
        let point = self.key.public_key().as_ref();
        json!({
            "kid": self.kid, "kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig",
            "x": Base64UrlUnpadded::encode_string(&point[1..33]),
            "y": Base64UrlUnpadded::encode_string(&point[33..]),
        })
    }

    fn token(&self, nonce: &str) -> String {
        let now = jiff::Timestamp::now().as_second();
        let encode = |value: Value| Base64UrlUnpadded::encode_string(value.to_string().as_bytes());
        let signed = format!(
            "{}.{}",
            encode(json!({"alg": "ES256", "kid": self.kid})),
            encode(json!({
                "iss": ISSUER, "sub": "member", "aud": "client",
                "iat": now, "exp": now + 300, "nonce": nonce,
            })),
        );
        let sig = self.key.sign(&SystemRandom::new(), signed.as_bytes()).expect("sign");
        format!("{signed}.{}", Base64UrlUnpadded::encode_string(sig.as_ref()))
    }
}

fn jwks(signers: &[&Signer]) -> Vec<u8> {
    serde_json::to_vec(&json!({"keys": signers.iter().map(|s| s.jwk()).collect::<Vec<_>>()}))
        .expect("JWKS")
}

fn policy(source: &Value) -> OidcProvider {
    let mut policy = json!({
        "name": "test", "issuer": ISSUER, "audiences": ["client"], "algorithms": ["ES256"],
    });
    policy.as_object_mut().expect("object").extend(source.as_object().expect("source").clone());
    serde_json::from_value(policy).expect("provider")
}

/// A JWKS file in the temporary directory, removed on drop.
struct KeyFile(PathBuf);

impl KeyFile {
    fn new(label: &str) -> Self {
        static SEQUENCE: AtomicUsize = AtomicUsize::new(0);
        let n = SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        Self(std::env::temp_dir().join(format!("strongroom-oidc-{label}-{pid}-{n}.json")))
    }

    fn write(&self, bytes: &[u8]) {
        std::fs::write(&self.0, bytes).expect("write JWKS file");
    }
}

impl Drop for KeyFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Pretends the last load was more than a minute ago.
async fn age_attempt(provider: &Provider) {
    provider.cache.lock().await.attempted = Instant::now().checked_sub(Duration::from_secs(61));
}

async fn attempted(provider: &Provider) -> Option<Instant> {
    provider.cache.lock().await.attempted
}

fn denied(result: &Result<VerifiedIdentity, ApiError>) -> bool {
    matches!(result, Err(ApiError::Auth(AuthError::InvalidCredentials)))
}

fn unavailable(result: &Result<VerifiedIdentity, ApiError>) -> bool {
    matches!(result, Err(ApiError::Saturated))
}

#[tokio::test]
async fn unknown_kid_reloads_a_jwks_file_at_most_once_a_minute() {
    let (old, new, newer) = (Signer::new("old"), Signer::new("new"), Signer::new("newer"));
    let file = KeyFile::new("rotate");
    file.write(&jwks(&[&old]));
    let provider = Provider::new(policy(&json!({"jwks_file": file.0})));
    provider.verify(&old.token("n1"), "n1").await.expect("first load");
    let first = attempted(&provider).await.expect("load recorded");

    // The issuer rotates; a token under the new kid arrives seconds later.
    file.write(&jwks(&[&old, &new, &newer]));
    assert!(denied(&provider.verify(&new.token("n2"), "n2").await), "reloaded within a minute");
    assert_eq!(attempted(&provider).await, Some(first), "no load attempted");
    // A known kid with a bad claim never reloads, whatever the age.
    age_attempt(&provider).await;
    let aged = attempted(&provider).await;
    assert!(denied(&provider.verify(&old.token("n3"), "other").await));
    assert_eq!(attempted(&provider).await, aged);

    // A minute on, the unknown kid triggers exactly one reload, which finds it.
    provider.verify(&new.token("n4"), "n4").await.expect("reloaded");
    let reloaded = attempted(&provider).await.expect("reload recorded");
    assert!(reloaded > first);
    // The reload already covered `newer`; a kid the issuer never published
    // does not trigger a second reload inside the minute.
    provider.verify(&newer.token("n5"), "n5").await.expect("served from the reload");
    let ghost = Signer::new("ghost");
    file.write(&jwks(&[&old, &new, &newer, &ghost]));
    assert!(denied(&provider.verify(&ghost.token("n6"), "n6").await));
    assert_eq!(attempted(&provider).await, Some(reloaded));
}

#[tokio::test]
async fn breaker_opens_after_repeated_load_failures() {
    let signer = Signer::new("k");
    let file = KeyFile::new("breaker");
    let provider = Provider::new(policy(&json!({"jwks_file": file.0})));
    for failure in 1..=3 {
        assert!(provider.breaker.is_closed(), "closed before failure {failure}");
        assert!(unavailable(&provider.verify(&signer.token("n"), "n").await));
        // Inside the minute, the next request fails fast and is not counted.
        let last = attempted(&provider).await;
        assert!(unavailable(&provider.verify(&signer.token("n"), "n").await));
        assert_eq!(attempted(&provider).await, last);
        age_attempt(&provider).await;
    }
    assert!(provider.breaker.is_open(), "three failures in the window open the breaker");
    // The keys are back, but an open breaker refuses before any load.
    file.write(&jwks(&[&signer]));
    let before = attempted(&provider).await;
    assert!(unavailable(&provider.verify(&signer.token("n"), "n").await));
    assert_eq!(attempted(&provider).await, before, "the open breaker did not load");
    assert!(provider.cache.lock().await.keys.is_none());
}

#[tokio::test]
async fn oversized_jwks_files_are_refused() {
    let signer = Signer::new("k");
    let file = KeyFile::new("oversized");
    let mut body = jwks(&[&signer]);
    // Valid JSON, padded past the 128 KiB bound with insignificant whitespace.
    body.splice(1..1, std::iter::repeat_n(b' ', CAP));
    file.write(&body);
    let provider = Provider::new(policy(&json!({"jwks_file": file.0})));
    assert!(unavailable(&provider.verify(&signer.token("n"), "n").await));
    assert!(provider.cache.lock().await.keys.is_none());
    // The same document within the bound is accepted.
    file.write(&jwks(&[&signer]));
    age_attempt(&provider).await;
    provider.verify(&signer.token("n"), "n").await.expect("bounded file");
}

#[tokio::test]
async fn plaintext_key_sources_are_refused_before_connecting() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let signer = Signer::new("k");
    let mut by_issuer = policy(&json!({}));
    by_issuer.issuer = Some(format!("http://{addr}"));
    for provider in [
        Provider::new(policy(&json!({"jwks_uri": format!("http://{addr}/jwks")}))),
        // Validation already refuses it; this is the fetcher's own check.
        Provider::new(by_issuer),
    ] {
        assert!(unavailable(&provider.verify(&signer.token("n"), "n").await));
    }
    for uri in [
        format!("http://{addr}/jwks"),
        format!("https://user:pass@{addr}/jwks"),
        format!("https://{addr}/jwks#frag"),
        "file:///etc/passwd".to_owned(),
    ] {
        assert!(matches!(fetch(&uri).await, Err(ApiError::Saturated)), "{uri}");
    }
    let accepted = tokio::time::timeout(Duration::from_millis(200), listener.accept()).await;
    assert!(accepted.is_err(), "a plaintext fetch reached the network");
}

// ---------------------------------------------------------------------------
// HTTPS: a local TLS listener, trusted only through SSL_CERT_FILE.

struct Pki {
    server: Arc<rustls::ServerConfig>,
}

/// A throwaway CA and a 127.0.0.1 leaf. The CA is appended to `SSL_CERT_FILE`
/// before any TLS client exists, so rama's process-wide trust store holds it.
fn pki() -> &'static Pki {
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
        // rustls 0.23.48 deprecates the ring provider for lacking post-quantum
        // key exchange; a loopback fixture has no use for it.
        #[allow(deprecated)]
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

#[derive(Clone)]
struct Reply {
    status: u16,
    cache_control: Option<String>,
    body: Vec<u8>,
    /// Declare `content-length`; otherwise the body runs to connection close.
    sized: bool,
}

impl Reply {
    fn keys(signers: &[&Signer], cache_control: Option<&str>) -> Self {
        Self {
            status: 200,
            cache_control: cache_control.map(str::to_owned),
            body: jwks(signers),
            sized: true,
        }
    }
}

/// One HTTPS JWKS endpoint answering every request with the current reply.
struct Endpoint {
    uri: String,
    hits: Arc<AtomicUsize>,
    /// Replies the client read to the end (the whole body left the socket).
    drained: Arc<AtomicUsize>,
    reply: Arc<std::sync::Mutex<Reply>>,
}

impl Endpoint {
    async fn start(reply: Reply) -> Self {
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::clone(&pki().server));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let uri = format!("https://{}/jwks", listener.local_addr().expect("addr"));
        let hits = Arc::new(AtomicUsize::new(0));
        let drained = Arc::new(AtomicUsize::new(0));
        let reply = Arc::new(std::sync::Mutex::new(reply));
        let (count, done, current) = (Arc::clone(&hits), Arc::clone(&drained), Arc::clone(&reply));
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let (acceptor, count, done, current) =
                    (acceptor.clone(), Arc::clone(&count), Arc::clone(&done), Arc::clone(&current));
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else { return };
                    let mut head = Vec::new();
                    let mut buf = [0; 1024];
                    while !head.windows(4).any(|w| w == b"\r\n\r\n") && head.len() < 16_384 {
                        match tls.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => head.extend_from_slice(&buf[..n]),
                        }
                    }
                    count.fetch_add(1, Ordering::SeqCst);
                    let reply = current.lock().expect("reply").clone();
                    let mut response = format!(
                        "HTTP/1.1 {} X\r\ncontent-type: application/json\r\nconnection: close\r\n",
                        reply.status
                    );
                    if let Some(value) = &reply.cache_control {
                        let _ = write!(response, "cache-control: {value}\r\n");
                    }
                    if reply.sized {
                        let _ = write!(response, "content-length: {}\r\n", reply.body.len());
                    }
                    response.push_str("\r\n");
                    let mut bytes = response.into_bytes();
                    bytes.extend_from_slice(&reply.body);
                    if tls.write_all(&bytes).await.is_ok() && tls.shutdown().await.is_ok() {
                        done.fetch_add(1, Ordering::SeqCst);
                    }
                });
            }
        });
        Self { uri, hits, drained, reply }
    }

    fn provider(&self) -> Provider {
        Provider::new(policy(&json!({"jwks_uri": self.uri})))
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }

    fn set(&self, reply: Reply) {
        *self.reply.lock().expect("reply") = reply;
    }
}

async fn ttl(provider: &Provider) -> Duration {
    let expiry = provider.cache.lock().await.keys.as_ref().map(|(_, expiry)| *expiry);
    expiry.expect("cached keys").saturating_duration_since(Instant::now())
}

#[tokio::test]
#[ignore = "needs SSL_CERT_FILE pointing at a writable path (see module docs)"]
async fn https_jwks_ttl_follows_max_age_within_one_minute_and_one_hour() {
    let signer = Signer::new("k");
    for (cache_control, expected) in [
        (Some("max-age=5"), 60),
        (Some("public, max-age=0, must-revalidate"), 60),
        (Some("max-age=900"), 900),
        (Some("no-cache, max-age=86400"), 3600),
        (Some("max-age=18446744073709551616"), 300),
        (Some("no-store"), 300),
        (None, 300),
    ] {
        let endpoint = Endpoint::start(Reply::keys(&[&signer], cache_control)).await;
        let provider = endpoint.provider();
        provider.verify(&signer.token("n"), "n").await.expect("fetched over HTTPS");
        let left = ttl(&provider).await.as_secs();
        assert!((expected - 5..=expected).contains(&left), "{cache_control:?}: {left}s");
        assert_eq!(endpoint.hits(), 1, "{cache_control:?}");
    }
}

#[tokio::test]
#[ignore = "needs SSL_CERT_FILE pointing at a writable path (see module docs)"]
async fn https_cache_serves_until_expiry_and_refetches_unknown_kids_once_a_minute() {
    let (old, new) = (Signer::new("old"), Signer::new("new"));
    let endpoint = Endpoint::start(Reply::keys(&[&old], Some("max-age=600"))).await;
    let provider = endpoint.provider();
    for nonce in ["a", "b", "c"] {
        provider.verify(&old.token(nonce), nonce).await.expect("cached");
    }
    assert_eq!(endpoint.hits(), 1, "known kids are served from the cache");

    endpoint.set(Reply::keys(&[&old, &new], Some("max-age=600")));
    for nonce in ["d", "e", "f"] {
        assert!(denied(&provider.verify(&new.token(nonce), nonce).await));
    }
    assert_eq!(endpoint.hits(), 1, "unknown kids within the minute do not refetch");
    age_attempt(&provider).await;
    provider.verify(&new.token("g"), "g").await.expect("refetched");
    assert_eq!(endpoint.hits(), 2);

    // Past its TTL (and the attempt minute) the cache is refreshed even for a known kid.
    provider.cache.lock().await.keys.as_mut().expect("cached").1 = Instant::now();
    age_attempt(&provider).await;
    provider.verify(&old.token("h"), "h").await.expect("refreshed");
    assert_eq!(endpoint.hits(), 3);
    // Expired, but refreshed less than a minute ago: fail fast, no request.
    provider.cache.lock().await.keys.as_mut().expect("cached").1 = Instant::now();
    assert!(unavailable(&provider.verify(&old.token("i"), "i").await));
    assert_eq!(endpoint.hits(), 3);
}

#[tokio::test]
#[ignore = "needs SSL_CERT_FILE pointing at a writable path (see module docs)"]
async fn https_oversized_jwks_bodies_are_refused_with_or_without_a_length() {
    let signer = Signer::new("k");
    let mut padded = jwks(&[&signer]);
    padded.splice(1..1, std::iter::repeat_n(b' ', CAP));
    // Far beyond what loopback socket buffers absorb: only a client that
    // stops reading at the cap leaves the server's write unfinished.
    let huge = vec![b' '; 64 * 1024 * 1024];
    for (body, sized) in
        [(padded.clone(), true), (padded, false), (huge.clone(), true), (huge, false)]
    {
        let len = body.len();
        let endpoint =
            Endpoint::start(Reply { status: 200, cache_control: None, body, sized }).await;
        let provider = endpoint.provider();
        assert!(unavailable(&provider.verify(&signer.token("n"), "n").await), "{len} {sized}");
        assert!(provider.cache.lock().await.keys.is_none());
        assert_eq!(endpoint.hits(), 1);
        if len > 1024 * 1024 {
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert_eq!(endpoint.drained.load(Ordering::SeqCst), 0, "read past the cap: {sized}");
        }
    }
}

#[tokio::test]
#[ignore = "needs SSL_CERT_FILE pointing at a writable path (see module docs)"]
async fn https_breaker_opens_after_repeated_server_errors() {
    let signer = Signer::new("k");
    let endpoint = Endpoint::start(Reply {
        status: 503,
        cache_control: None,
        body: b"{}".to_vec(),
        sized: true,
    })
    .await;
    let provider = endpoint.provider();
    for failure in 1..=3 {
        assert!(unavailable(&provider.verify(&signer.token("n"), "n").await));
        assert_eq!(endpoint.hits(), failure);
        age_attempt(&provider).await;
    }
    assert!(provider.breaker.is_open());
    endpoint.set(Reply::keys(&[&signer], None));
    assert!(unavailable(&provider.verify(&signer.token("n"), "n").await));
    assert_eq!(endpoint.hits(), 3, "the open breaker sent no request");
}
