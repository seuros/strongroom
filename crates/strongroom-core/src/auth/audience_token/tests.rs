use super::*;

use ring::signature::{ED25519, UnparsedPublicKey};

use crate::machines::session::SessionState;

/// RFC 8037 A.1: the private key `d`.
const RFC_D: &str = "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A";
/// RFC 8037 A.1: the public key `x`.
const RFC_X: &str = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";
/// RFC 8037 A.3: the key's RFC 7638 thumbprint.
const RFC_KID: &str = "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k";
/// PKCS#8 v1 wrapping of a 32-byte Ed25519 seed (RFC 8410).
const PKCS8_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

fn pkcs8(seed: &[u8]) -> Vec<u8> {
    [&PKCS8_PREFIX[..], seed].concat()
}

fn rfc_key() -> SigningKey {
    let seed = Base64UrlUnpadded::decode_vec(RFC_D).expect("seed");
    SigningKey::from_pkcs8(&pkcs8(&seed)).expect("RFC key")
}

fn other_key() -> SigningKey {
    SigningKey::from_pkcs8(&pkcs8(&[7_u8; 32])).expect("key")
}

fn pem(der: &[u8]) -> String {
    let body = Base64::encode_string(der);
    let lines: Vec<&str> =
        body.as_bytes().chunks(64).map(|line| str::from_utf8(line).expect("ascii")).collect();
    format!("{PEM_BEGIN}\n{}\n{PEM_END}\n", lines.join("\n"))
}

fn session(expires_in: i64) -> SessionInfo {
    SessionInfo {
        session_id: Uuid::from_u128(1),
        org_id: Uuid::from_u128(2),
        app_id: Uuid::from_u128(3),
        user_id: Uuid::from_u128(4),
        expires_at: Timestamp::from_second(NOW + expires_in).expect("timestamp"),
        state: SessionState::Issued,
        identity_verified: true,
        device_id: None,
    }
}

const NOW: i64 = 1_800_000_000;

fn request(ttl_seconds: i64) -> MintRequest<'static> {
    MintRequest {
        issuer: "https://auth.example.test",
        audience: "maps",
        namespace: "users",
        ttl_seconds,
        now: Timestamp::from_second(NOW).expect("timestamp"),
    }
}

fn decode(part: &str) -> serde_json::Value {
    serde_json::from_slice(&Base64UrlUnpadded::decode_vec(part).expect("base64url")).expect("json")
}

#[test]
fn rfc_8037_key_thumbprint_and_signature() {
    let key = rfc_key();
    assert_eq!(&*key.public.x, RFC_X);
    assert_eq!(key.kid(), RFC_KID);
    // RFC 8037 A.4: Ed25519 is deterministic, so the signature is exact.
    let signature = key.pair.sign(b"eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc");
    assert_eq!(
        Base64UrlUnpadded::encode_string(signature.as_ref()),
        "hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg"
    );
}

#[test]
fn pem_documents_are_read_strictly() {
    let seed = Base64UrlUnpadded::decode_vec(RFC_D).expect("seed");
    let der = pkcs8(&seed);
    assert_eq!(SigningKey::from_pem(&pem(&der)).expect("PEM key").kid(), RFC_KID);
    for bad in [
        String::new(),
        "not a key".to_owned(),
        pem(&der).replace("PRIVATE KEY", "PUBLIC KEY"),
        pem(&der).replace(PEM_END, ""),
        format!("{PEM_BEGIN}\n!!!!\n{PEM_END}"),
    ] {
        assert_eq!(SigningKey::from_pem(&bad).err(), Some(KeyError::Pem), "{bad:?}");
    }
    // Well-formed PEM around a key that is not Ed25519 PKCS#8.
    assert_eq!(SigningKey::from_pem(&pem(&der[..20])).err(), Some(KeyError::Key));
}

#[test]
fn debug_output_shows_only_the_kid() {
    let shown = format!("{:?}", rfc_key());
    assert!(shown.contains(RFC_KID), "{shown}");
    assert!(!shown.contains(RFC_D) && !shown.contains(RFC_X), "{shown}");
}

#[test]
fn minted_tokens_verify_and_carry_only_the_session_assertion() {
    let keys = TokenKeys::new(rfc_key(), None);
    let minted = keys.mint(request(600), &session(3600)).expect("token");
    let parts: Vec<&str> = minted.token.split('.').collect();
    assert_eq!(parts.len(), 3);
    assert_eq!(
        decode(parts[0]),
        serde_json::json!({ "alg": "EdDSA", "typ": "JWT", "kid": RFC_KID })
    );
    let claims = decode(parts[1]);
    let jti = claims["jti"].as_str().expect("jti").to_owned();
    assert_eq!(jti.len(), 22);
    assert_eq!(
        claims,
        serde_json::json!({
            "iss": "https://auth.example.test", "aud": "maps",
            "sub": Uuid::from_u128(4), "ns": "users",
            "org": Uuid::from_u128(2), "app": Uuid::from_u128(3),
            "iat": NOW, "nbf": NOW, "exp": NOW + 600, "jti": jti,
            "identity_verified": true,
        })
    );
    assert_eq!(minted.expires_at.as_second(), NOW + 600);
    let public = Base64UrlUnpadded::decode_vec(RFC_X).expect("x");
    let signature = Base64UrlUnpadded::decode_vec(parts[2]).expect("signature");
    let signed = format!("{}.{}", parts[0], parts[1]);
    UnparsedPublicKey::new(&ED25519, public)
        .verify(signed.as_bytes(), &signature)
        .expect("signature verifies");
    let again = keys.mint(request(600), &session(3600)).expect("token");
    assert_ne!(decode(again.token.split('.').nth(1).expect("claims"))["jti"], jti);
}

#[test]
fn a_token_never_outlives_its_session() {
    let keys = TokenKeys::new(rfc_key(), None);
    let minted = keys.mint(request(600), &session(90)).expect("token");
    assert_eq!(minted.expires_at.as_second(), NOW + 90);
    assert_eq!(decode(minted.token.split('.').nth(1).expect("claims"))["exp"], NOW + 90);
    assert_eq!(keys.mint(request(600), &session(0)).err(), Some(MintError::SessionEnding));
}

#[test]
fn the_key_set_publishes_current_then_previous() {
    let current = rfc_key();
    let previous = other_key();
    let previous_kid = previous.kid().to_owned();
    let keys: serde_json::Value =
        serde_json::from_str(&TokenKeys::new(current, Some(previous)).jwks_json()).expect("jwks");
    let keys = keys["keys"].as_array().expect("keys");
    assert_eq!(keys.len(), 2);
    assert_eq!(
        keys[0],
        serde_json::json!({
            "kty": "OKP", "crv": "Ed25519", "use": "sig", "alg": "EdDSA",
            "kid": RFC_KID, "x": RFC_X,
        })
    );
    assert_eq!(keys[1]["kid"], previous_kid);
    assert!(keys.iter().all(|key| key.get("d").is_none()), "no private material");
}
