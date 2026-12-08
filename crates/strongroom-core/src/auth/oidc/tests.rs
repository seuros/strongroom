use super::*;
use ring::{rand::SystemRandom, signature::KeyPair as _};
use serde_json::{Value, json};
use std::assert_matches;

#[test]
fn entra_requires_tenant_and_object_binding() {
    let tenant = "12345678-1234-1234-1234-123456789012";
    let template = "https://login.microsoftonline.com/{tenantid}/v2.0";
    let mut provider: OidcProvider = serde_json::from_value(json!({
        "name":"entra", "issuer_template":template, "allowed_tenants":[tenant],
        "audiences":["client"], "algorithms":["RS256"],
    }))
    .expect("provider");
    let mut key: Jwk = serde_json::from_value(json!({"kty":"RSA","issuer":template})).expect("key");
    let good = json!({
        "iss":template.replace("{tenantid}", tenant), "sub":"subject", "aud":"client",
        "exp":1100, "iat":900, "tid":tenant, "oid":"12345678-1234-1234-1234-123456789013"
    });
    let parse = |value| serde_json::from_value::<Claims>(value).expect("claims");
    assert!(parse(good.clone()).subject(&provider, &key).is_ok());
    for (field, value) in [
        ("tid", Value::Null),
        ("oid", Value::Null),
        ("tid", json!("12345678-1234-1234-1234-123456789014")),
    ] {
        let mut bad = good.clone();
        bad[field] = value;
        assert_matches!(parse(bad).subject(&provider, &key), Err(VerificationError::Issuer));
    }
    key.issuer = Some("https://other.example".into());
    assert_matches!(parse(good.clone()).subject(&provider, &key), Err(VerificationError::Issuer));
    key.issuer = Some(template.into());
    provider.allowed_tenants = vec![Uuid::nil()];
    assert_matches!(parse(good).subject(&provider, &key), Err(VerificationError::Issuer));
}

#[test]
fn es256_requires_signature_and_oidc_claims() {
    let rng = SystemRandom::new();
    let algorithm = &signature::ECDSA_P256_SHA256_FIXED_SIGNING;
    let pkcs8 = signature::EcdsaKeyPair::generate_pkcs8(algorithm, &rng).expect("generate key");
    let key =
        signature::EcdsaKeyPair::from_pkcs8(algorithm, pkcs8.as_ref(), &rng).expect("parse key");
    let point = key.public_key().as_ref();
    let keys: Jwks = serde_json::from_value(json!({"keys":[{
        "kid": "test", "kty": "EC", "crv": "P-256", "alg":"ES256",
        "x": Base64UrlUnpadded::encode_string(&point[1..33]),
        "y": Base64UrlUnpadded::encode_string(&point[33..]),
    }]}))
    .expect("JWKS");
    let provider: OidcProvider = serde_json::from_value(json!({
        "name":"test", "issuer":"https://issuer.example",
        "audiences":["client"], "algorithms":["ES256"],
    }))
    .expect("provider");
    let good = json!({
        "iss":"https://issuer.example", "sub":"principal", "aud":"client",
        "iat":900, "exp":1100, "nonce":"transaction",
    });
    let token = |alg: &str, claims: &Value, bad_signature: bool| {
        let header = json!({"alg":alg,"kid":"test"}).to_string();
        let signed = format!(
            "{}.{}",
            Base64UrlUnpadded::encode_string(header.as_bytes()),
            Base64UrlUnpadded::encode_string(claims.to_string().as_bytes()),
        );
        let signature = key.sign(&rng, signed.as_bytes()).expect("sign");
        let mut bytes = signature.as_ref().to_vec();
        if bad_signature {
            bytes[0] ^= 1;
        }
        format!("{signed}.{}", Base64UrlUnpadded::encode_string(&bytes))
    };
    let check = |alg: &str, claims: &Value, bad_signature| {
        verify(&provider, &keys, &token(alg, claims, bad_signature), "transaction", 1000)
    };
    let verified = check("ES256", &good, false).expect("valid ID token");
    assert_eq!(verified.value, "https://issuer.example|principal");
    assert_eq!(verified.replay_until, 1100);
    assert_matches!(check("ES256", &good, true), Err(VerificationError::Signature));
    assert_matches!(check("none", &good, false), Err(VerificationError::Algorithm));
    assert_matches!(check("HS256", &good, false), Err(VerificationError::Algorithm));
    let mut multi = good.clone();
    multi["aud"] = json!(["client", "other"]);
    multi["azp"] = json!("other");
    assert_matches!(check("ES256", &multi, false), Err(VerificationError::Audience));
    assert_matches!(check("RS256", &good, false), Err(VerificationError::Algorithm));
    for (field, value, reason) in [
        ("iss", json!("https://wrong.example"), "invalid ID token issuer or tenant"),
        ("aud", json!(["client", "other"]), "invalid ID token audience"),
        ("aud", json!("wrong"), "invalid ID token audience"),
        ("exp", json!(999), "ID token is outside its validity window"),
        ("nbf", json!(1001), "ID token is outside its validity window"),
        ("nonce", Value::Null, "invalid ID token nonce"),
        ("nonce", json!("other"), "invalid ID token nonce"),
    ] {
        let mut claims = good.clone();
        claims[field] = value;
        match check("ES256", &claims, false) {
            Ok(_) => panic!("{field} unexpectedly accepted"),
            Err(error) => assert_eq!(error.to_string(), reason, "{field}"),
        }
    }
}

/// A fresh RSA key for each run; ring verifies RS256 but cannot generate keys.
fn rs256_test_key() -> signature::RsaKeyPair {
    use rsa::{Generate as _, PrivateKey, pkcs8::EncodePrivateKey as _};
    let der = PrivateKey::generate().to_pkcs8_der().expect("PKCS#8 RSA key");
    signature::RsaKeyPair::from_pkcs8(der.as_bytes()).expect("RSA test key")
}

fn segment(value: &Value) -> String {
    Base64UrlUnpadded::encode_string(value.to_string().as_bytes())
}

#[test]
fn rs256_accepts_a_genuine_signature_and_refuses_tampering() {
    let rng = SystemRandom::new();
    let key = rs256_test_key();
    let public = signature::RsaPublicKeyComponents::<Vec<u8>>::from(key.public());
    let jwk = |alg: &str| {
        json!({
            "kid": "rsa", "kty": "RSA", "alg": alg, "use": "sig",
            "n": Base64UrlUnpadded::encode_string(&public.n),
            "e": Base64UrlUnpadded::encode_string(&public.e),
        })
    };
    let keys: Jwks = serde_json::from_value(json!({"keys":[jwk("RS256")]})).expect("JWKS");
    let provider = |algorithms: Value| -> OidcProvider {
        serde_json::from_value(json!({
            "name":"test", "issuer":"https://issuer.example",
            "audiences":["client"], "algorithms":algorithms,
        }))
        .expect("provider")
    };
    let rs256 = provider(json!(["RS256"]));
    let good = json!({
        "iss":"https://issuer.example", "sub":"principal", "aud":"client",
        "iat":900, "exp":1100, "nonce":"transaction",
    });
    let sign = |header: &Value, claims: &Value| {
        let signed = format!("{}.{}", segment(header), segment(claims));
        let mut sig = vec![0; key.public().modulus_len()];
        key.sign(&signature::RSA_PKCS1_SHA256, &rng, signed.as_bytes(), &mut sig).expect("sign");
        (signed, sig)
    };
    let header = json!({"alg":"RS256","kid":"rsa"});
    let token = |claims: &Value| {
        let (signed, sig) = sign(&header, claims);
        format!("{signed}.{}", Base64UrlUnpadded::encode_string(&sig))
    };
    let check = |provider: &OidcProvider, keys: &Jwks, token: &str| {
        verify(provider, keys, token, "transaction", 1000)
    };

    let verified = check(&rs256, &keys, &token(&good)).expect("valid RS256 ID token");
    assert_eq!(verified.value, "https://issuer.example|principal");
    assert_eq!(verified.replay_until, 1100);

    // One flipped signature bit, and a payload swapped under a genuine signature.
    let (signed, sig) = sign(&header, &good);
    let with = |sig: &[u8]| format!("{signed}.{}", Base64UrlUnpadded::encode_string(sig));
    let mut flipped = sig.clone();
    if let Some(last) = flipped.last_mut() {
        *last ^= 1;
    }
    assert_matches!(check(&rs256, &keys, &with(&flipped)), Err(VerificationError::Signature));
    // A truncated or empty signature is a signature failure, never a panic.
    assert_matches!(check(&rs256, &keys, &with(&sig[..8])), Err(VerificationError::Signature));
    assert_matches!(check(&rs256, &keys, &with(&[])), Err(VerificationError::Signature));
    let mut forged = good.clone();
    forged["sub"] = json!("someone-else");
    let swapped = format!(
        "{}.{}.{}",
        segment(&header),
        segment(&forged),
        Base64UrlUnpadded::encode_string(&sig)
    );
    assert_matches!(check(&rs256, &keys, &swapped), Err(VerificationError::Signature));

    // Only e = 65537: the same modulus with e = 3, or 65537 with a leading
    // zero byte, is refused before any signature check.
    for e in ["Aw", "AAEAAQ"] {
        let mut small = jwk("RS256");
        small["e"] = json!(e);
        let small: Jwks = serde_json::from_value(json!({"keys":[small]})).expect("JWKS");
        assert_matches!(check(&rs256, &small, &token(&good)), Err(VerificationError::Key), "{e}");
    }

    // RS256 is refused when the provider only trusts ES256, and a key pinned
    // to another algorithm is never a candidate.
    assert_matches!(
        check(&provider(json!(["ES256"])), &keys, &token(&good)),
        Err(VerificationError::Algorithm)
    );
    let pinned: Jwks = serde_json::from_value(json!({"keys":[jwk("ES256")]})).expect("JWKS");
    assert_matches!(check(&rs256, &pinned, &token(&good)), Err(VerificationError::Key));
}

#[test]
fn unsigned_tokens_are_refused_whatever_the_provider_trusts() {
    let provider: OidcProvider = serde_json::from_value(json!({
        "name":"test", "issuer":"https://issuer.example",
        "audiences":["client"], "algorithms":["RS256", "ES256"],
    }))
    .expect("provider");
    let keys: Jwks =
        serde_json::from_value(json!({"keys":[{"kid":"k","kty":"RSA","n":"AQAB","e":"AQAB"}]}))
            .expect("JWKS");
    let claims = json!({
        "iss":"https://issuer.example", "sub":"principal", "aud":"client",
        "iat":900, "exp":1100, "nonce":"transaction",
    });
    for alg in ["none", "None", "NONE", "", "rs256"] {
        // The canonical unsecured JWS: an empty third segment.
        let token = format!("{}.{}.", segment(&json!({"alg":alg,"kid":"k"})), segment(&claims));
        assert_matches!(
            verify(&provider, &keys, &token, "transaction", 1000),
            Err(VerificationError::Algorithm),
            "{alg:?}"
        );
    }
    // Neither a missing signature segment nor a critical extension gets through.
    let bare = format!("{}.{}", segment(&json!({"alg":"none","kid":"k"})), segment(&claims));
    assert!(verify(&provider, &keys, &bare, "transaction", 1000).is_err());
    let crit = format!(
        "{}.{}.AA",
        segment(&json!({"alg":"RS256","kid":"k","crit":["b64"]})),
        segment(&claims)
    );
    assert_matches!(
        verify(&provider, &keys, &crit, "transaction", 1000),
        Err(VerificationError::Algorithm)
    );
}

#[test]
fn multiple_audiences_need_an_authorized_party_that_is_one_of_ours() {
    let provider: OidcProvider = serde_json::from_value(json!({
        "name":"test", "issuer":"https://issuer.example",
        "audiences":["client"], "algorithms":["ES256"],
    }))
    .expect("provider");
    let key: Jwk = serde_json::from_value(json!({"kty":"EC"})).expect("key");
    let claims = |aud: Value, azp: Option<&str>| {
        let mut value = json!({
            "iss":"https://issuer.example", "sub":"principal", "aud":aud,
            "iat":900, "exp":1100, "nonce":"transaction",
        });
        if let Some(azp) = azp {
            value["azp"] = json!(azp);
        }
        serde_json::from_value::<Claims>(value).expect("claims")
    };
    let validate = |claims: Claims| claims.validate(&provider, &key, "transaction", 1000);
    assert!(validate(claims(json!(["client", "other"]), Some("client"))).is_ok());
    assert!(validate(claims(json!(["client"]), None)).is_ok(), "one audience needs no azp");
    for (aud, azp) in [
        (json!(["client", "other"]), None),
        (json!(["other", "client"]), None),
        (json!(["client", "other"]), Some("other")),
        (json!(["client", "other"]), Some("third")),
        (json!(["client"]), Some("other")),
        (json!([]), None),
    ] {
        assert_matches!(
            validate(claims(aud.clone(), azp)),
            Err(VerificationError::Audience),
            "aud {aud} azp {azp:?}"
        );
    }
}
