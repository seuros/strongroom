use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use serde_json::json;

use super::*;

const ISSUER: &str = "https://auth.example.test";
const AUDIENCE: &str = "billing";
const NOW: i64 = 1_796_400_000;

/// A signing key and its JWK, the way strongroom-core writes both.
struct Signer {
    pair: Ed25519KeyPair,
    kid: String,
}

impl Signer {
    fn new() -> Self {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).expect("pkcs8");
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("pair");
        let x = Base64UrlUnpadded::encode_string(pair.public_key().as_ref());
        let canonical = format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x}"}}"#);
        let kid = Base64UrlUnpadded::encode_string(&Sha256::digest(canonical.as_bytes()));
        Self { pair, kid }
    }

    fn jwk(&self) -> serde_json::Value {
        let x = Base64UrlUnpadded::encode_string(self.pair.public_key().as_ref());
        json!({"kty": "OKP", "crv": "Ed25519", "use": "sig", "alg": "EdDSA", "kid": self.kid, "x": x})
    }

    fn sign(&self, header: &serde_json::Value, claims: &serde_json::Value) -> String {
        let encode = |value: &serde_json::Value| {
            Base64UrlUnpadded::encode_string(value.to_string().as_bytes())
        };
        let input = format!("{}.{}", encode(header), encode(claims));
        let signature = self.pair.sign(input.as_bytes());
        format!("{input}.{}", Base64UrlUnpadded::encode_string(signature.as_ref()))
    }

    fn token(&self, claims: &serde_json::Value) -> String {
        self.sign(&json!({"alg": "EdDSA", "typ": "JWT", "kid": self.kid}), claims)
    }
}

fn claims() -> serde_json::Value {
    json!({
        "iss": ISSUER, "aud": AUDIENCE, "sub": "00000000-0000-7000-8000-000000000003", "ns": "users",
        "org": "00000000-0000-7000-8000-000000000001", "app": "00000000-0000-7000-8000-000000000002",
        "iat": NOW, "nbf": NOW, "exp": NOW + 300, "jti": "abc", "identity_verified": true,
    })
}

/// MOCKED: a key set that can rotate, counting its fetches.
struct Rotating {
    document: Mutex<String>,
    fetches: AtomicUsize,
}

impl KeySource for Rotating {
    fn fetch(&self) -> impl Future<Output = Result<String, VerifyError>> + Send {
        self.fetches.fetch_add(1, Ordering::Relaxed);
        std::future::ready(Ok(self.document.lock().expect("doc").clone()))
    }
}

fn key_set(signers: &[&Signer]) -> String {
    json!({"keys": signers.iter().map(|signer| signer.jwk()).collect::<Vec<_>>()}).to_string()
}

#[tokio::test]
async fn a_token_verifies_once_and_every_claim_is_checked() {
    let signer = Signer::new();
    let verifier = AudienceVerifier::new(ISSUER, AUDIENCE, StaticKeys(key_set(&[&signer])))
        .with_leeway(Duration::ZERO);
    let claims_out = verifier.verify_at(&signer.token(&claims()), NOW + 1).await.expect("valid");
    assert_eq!((claims_out.ns.as_str(), claims_out.identity_verified), ("users", true));
    let with = |field: &str, value: serde_json::Value| {
        let mut changed = claims();
        changed[field] = value;
        signer.token(&changed)
    };
    for (token, at, error) in [
        (with("iss", json!("https://evil.test")), NOW, VerifyError::Issuer),
        (with("aud", json!("other")), NOW, VerifyError::Audience),
        (signer.token(&claims()), NOW + 300, VerifyError::Expired),
        (signer.token(&claims()), NOW - 1, VerifyError::NotYetValid),
        (
            signer.sign(&json!({"alg": "none", "kid": signer.kid}), &claims()),
            NOW,
            VerifyError::Algorithm,
        ),
        (
            signer.sign(&json!({"alg": "EdDSA", "typ": "JWE", "kid": signer.kid}), &claims()),
            NOW,
            VerifyError::Algorithm,
        ),
        ("a.b".to_owned(), NOW, VerifyError::Malformed),
        ("a.b.c.d".to_owned(), NOW, VerifyError::Malformed),
    ] {
        assert_eq!(verifier.verify_at(&token, at).await, Err(error), "{error:?}");
    }
    // A flipped claims byte breaks the signature.
    let token = signer.token(&claims());
    let mut parts: Vec<String> = token.split('.').map(str::to_owned).collect();
    let mut forged = claims();
    forged["sub"] = json!("00000000-0000-7000-8000-0000000000ff");
    parts[1] = Base64UrlUnpadded::encode_string(forged.to_string().as_bytes());
    assert_eq!(verifier.verify_at(&parts.join("."), NOW).await, Err(VerifyError::Signature));
    // Leeway forgives a little clock skew.
    let lenient = AudienceVerifier::new(ISSUER, AUDIENCE, StaticKeys(key_set(&[&signer])));
    assert!(lenient.verify_at(&signer.token(&claims()), NOW + 310).await.is_ok());
}

#[tokio::test]
async fn an_unknown_kid_refreshes_the_set_once_and_rotation_is_picked_up() {
    let (old, new) = (Signer::new(), Signer::new());
    let source = Rotating { document: Mutex::new(key_set(&[&old])), fetches: AtomicUsize::new(0) };
    let verifier = AudienceVerifier::new(ISSUER, AUDIENCE, source);
    verifier.verify_at(&old.token(&claims()), NOW).await.expect("old key");
    verifier.verify_at(&old.token(&claims()), NOW).await.expect("cached");
    assert_eq!(verifier.source.fetches.load(Ordering::Relaxed), 1);
    // Rotated, but the last fetch is too recent: refused without fetching.
    *verifier.source.document.lock().expect("doc") = key_set(&[&new, &old]);
    assert_eq!(verifier.verify_at(&new.token(&claims()), NOW).await, Err(VerifyError::UnknownKey));
    assert_eq!(verifier.source.fetches.load(Ordering::Relaxed), 1);
    // Once the interval passes, an unknown kid refreshes the set.
    verifier.cache.write().expect("cache").fetched = Instant::now().checked_sub(MIN_REFRESH);
    verifier.verify_at(&new.token(&claims()), NOW).await.expect("new key after refresh");
    assert_eq!(verifier.source.fetches.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn a_key_whose_kid_is_not_its_thumbprint_is_ignored() {
    let (signer, other) = (Signer::new(), Signer::new());
    let mut aliased = signer.jwk();
    aliased["kid"] = json!(other.kid);
    let verifier = AudienceVerifier::new(
        ISSUER,
        AUDIENCE,
        StaticKeys(json!({"keys": [aliased, {"kty": "RSA", "kid": "r"}]}).to_string()),
    );
    let token = signer.sign(&json!({"alg": "EdDSA", "typ": "JWT", "kid": other.kid}), &claims());
    assert_eq!(verifier.verify_at(&token, NOW).await, Err(VerifyError::UnknownKey));
    let broken = AudienceVerifier::new(ISSUER, AUDIENCE, StaticKeys("not json".into()));
    assert_eq!(broken.verify_at(&signer.token(&claims()), NOW).await, Err(VerifyError::KeySet));
}

/// MOCKED: a slow key set, which can be made to fail, counting its fetches.
struct Delayed {
    document: Mutex<String>,
    fetches: AtomicUsize,
    failing: std::sync::atomic::AtomicBool,
}

impl KeySource for Delayed {
    async fn fetch(&self) -> Result<String, VerifyError> {
        self.fetches.fetch_add(1, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(50)).await;
        if self.failing.load(Ordering::SeqCst) {
            return Err(VerifyError::KeySet);
        }
        Ok(self.document.lock().expect("doc").clone())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_misses_share_one_fetch_and_a_failure_keeps_the_last_good_set() {
    let (first, second) = (Signer::new(), Signer::new());
    let source = Delayed {
        document: Mutex::new(key_set(&[&first])),
        fetches: AtomicUsize::new(0),
        failing: std::sync::atomic::AtomicBool::new(false),
    };
    let verifier = std::sync::Arc::new(AudienceVerifier::new(ISSUER, AUDIENCE, source));
    let token = first.token(&claims());
    let racers: Vec<_> = (0..16)
        .map(|_| {
            let (verifier, token) = (std::sync::Arc::clone(&verifier), token.clone());
            tokio::spawn(async move { verifier.verify_at(&token, NOW).await })
        })
        .collect();
    for racer in racers {
        racer.await.expect("task").expect("every racer verifies after the one fetch");
    }
    assert_eq!(verifier.source.fetches.load(Ordering::SeqCst), 1, "single-flight");
    // A refresh that fails keeps the set that worked.
    verifier.source.failing.store(true, Ordering::SeqCst);
    verifier.cache.write().expect("cache").fetched = Instant::now().checked_sub(MIN_REFRESH);
    assert_eq!(verifier.verify_at(&second.token(&claims()), NOW).await, Err(VerifyError::KeySet));
    assert_eq!(verifier.source.fetches.load(Ordering::SeqCst), 2);
    verifier.verify_at(&token, NOW).await.expect("the last good set still verifies");
    // The failure still reserved the cooldown: no fetch storm while it is down.
    assert_eq!(
        verifier.verify_at(&second.token(&claims()), NOW).await,
        Err(VerifyError::UnknownKey)
    );
    assert_eq!(verifier.source.fetches.load(Ordering::SeqCst), 2);
}

#[cfg(feature = "client")]
#[test]
fn the_plaintext_key_source_stays_on_this_host() {
    for local in [
        "http://127.0.0.1:8080",
        "http://127.9.9.9",
        "http://[::1]:8080",
        "http://localhost:8080",
        "http://LOCALHOST",
    ] {
        assert!(HttpKeySource::new(local).is_ok(), "{local}");
    }
    for remote in [
        "http://10.0.0.5:8080",
        "http://auth.example.test",
        "http://[2001:db8::1]",
        "https://127.0.0.1",
        "http://localhost.evil.test",
        "not a url",
    ] {
        assert_eq!(HttpKeySource::new(remote).err(), Some(KeySourceError), "{remote}");
    }
    // `localhost` is never handed to a resolver: it becomes 127.0.0.1.
    for name in ["http://localhost:8080", "http://LocalHost:8080/"] {
        let shown = format!("{:?}", HttpKeySource::new(name).expect("loopback"));
        assert!(
            shown.contains("127.0.0.1:8080") && !shown.to_lowercase().contains("localhost"),
            "{shown}"
        );
    }
}
