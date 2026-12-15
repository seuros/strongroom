use serde_json::{Value, json};

use super::*;

const URL: &str = "https://app.example.test/oauth/client.json";

fn document(change: impl FnOnce(&mut serde_json::Map<String, Value>)) -> Vec<u8> {
    let mut document = json!({
        "client_id": URL,
        "client_name": "Example",
        "redirect_uris": ["https://app.example.test/cb", "http://127.0.0.1/cb"],
        "token_endpoint_auth_method": "none",
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "client_uri": "https://app.example.test",
        "logo_uri": "https://app.example.test/logo.png",
    });
    change(document.as_object_mut().expect("object"));
    document.to_string().into_bytes()
}

#[test]
fn a_document_describes_its_client() {
    let metadata = validate(URL, &document(|_| {})).expect("valid");
    assert_eq!(metadata.client_name, "Example");
    assert_eq!(metadata.redirect_uris, ["https://app.example.test/cb", "http://127.0.0.1/cb"]);
}

#[test]
fn an_unnamed_client_is_labelled_by_its_identifiers_host() {
    let body = document(|document| {
        document.remove("client_name");
    });
    assert_eq!(validate(URL, &body).expect("valid").client_name, "app.example.test");
}

#[test]
fn the_client_id_is_the_url_fetched_byte_for_byte() {
    for other in [
        json!("https://app.example.test/oauth/client.json/"),
        json!("https://APP.example.test/oauth/client.json"),
        json!("https://evil.example.test/oauth/client.json"),
        json!(42),
        Value::Null,
    ] {
        let body = document(|document| {
            document.insert("client_id".to_owned(), other.clone());
        });
        assert_eq!(validate(URL, &body), Err(DocumentError::ClientIdMismatch), "{other}");
    }
    let body = document(|document| {
        document.remove("client_id");
    });
    assert_eq!(validate(URL, &body), Err(DocumentError::ClientIdMismatch));
}

#[test]
fn a_document_holds_no_secret_and_stays_in_the_profile() {
    for key in ["client_secret", "client_secret_expires_at"] {
        let body = document(|document| {
            document.insert(key.to_owned(), json!(0));
        });
        assert_eq!(validate(URL, &body), Err(DocumentError::SharedSecret), "{key}");
    }
    for (key, value) in [
        ("token_endpoint_auth_method", json!("client_secret_basic")),
        ("token_endpoint_auth_method", json!("private_key_jwt")),
        ("grant_types", json!(["client_credentials"])),
        ("response_types", json!(["token"])),
        ("redirect_uris", json!([])),
        ("redirect_uris", json!(["http://app.example.test/cb"])),
        ("client_name", json!("")),
    ] {
        let body = document(|document| {
            document.insert(key.to_owned(), value.clone());
        });
        let refused = validate(URL, &body).expect_err(key);
        assert_eq!(refused.code(), "profile", "{key} = {value}");
    }
    let body = document(|document| {
        document.remove("token_endpoint_auth_method");
    });
    assert_eq!(validate(URL, &body).expect_err("auth method").code(), "profile");
}

/// One document describes its client to every authorization server, so it
/// may prefer a method and list grants this one does not have.
#[test]
fn a_document_that_can_be_a_public_client_is_one_here() {
    let body = document(|document| {
        document.insert("token_endpoint_auth_method".to_owned(), json!("private_key_jwt"));
        document.insert(
            "token_endpoint_auth_methods_supported".to_owned(),
            json!(["none", "private_key_jwt"]),
        );
        document.insert(
            "grant_types".to_owned(),
            json!([
                "authorization_code",
                "refresh_token",
                "urn:ietf:params:oauth:grant-type:jwt-bearer"
            ]),
        );
        document.insert("jwks_uri".to_owned(), json!("https://app.example.test/jwks.json"));
    });
    assert!(validate(URL, &body).is_ok());

    for (key, value) in [
        ("token_endpoint_auth_methods_supported", json!(["private_key_jwt"])),
        ("token_endpoint_auth_methods_supported", json!(["none", 1])),
        ("token_endpoint_auth_methods_supported", json!("none")),
    ] {
        let body = document(|document| {
            document.insert("token_endpoint_auth_method".to_owned(), json!("private_key_jwt"));
            document.insert(key.to_owned(), value.clone());
        });
        assert_eq!(validate(URL, &body).expect_err(key).code(), "profile", "{value}");
    }
    for grants in
        [json!(["refresh_token"]), json!(["authorization_code", 1]), json!("authorization_code")]
    {
        let body = document(|document| {
            document.insert("grant_types".to_owned(), grants.clone());
        });
        assert_eq!(validate(URL, &body).expect_err("grants").code(), "profile", "{grants}");
    }
}

#[test]
fn only_a_small_json_object_is_read() {
    assert_eq!(validate(URL, b"[]"), Err(DocumentError::NotJson));
    assert_eq!(validate(URL, b"<html>"), Err(DocumentError::NotJson));
    let padded = document(|document| {
        document.insert("padding".to_owned(), json!("x".repeat(MAX_DOCUMENT_BYTES)));
    });
    assert_eq!(validate(URL, &padded), Err(DocumentError::TooLarge));
}
