use super::*;
use std::assert_matches;

const FIXTURE: &str = include_str!("../../../tests/fixtures/provision.toml");

#[test]
fn request_validation_is_explicit_bounded_and_secret_safe() {
    let request = ProvisionRequest::from_toml(FIXTURE).expect("fixture");
    assert_eq!(format!("{request:?}"), "ProvisionRequest(<redacted>)");
    for (from, to) in [
        ("mfa_required = false", "mfa_required = true"),
        ("identity_state = \"Verified\"", "identity_state = \"Unverified\""),
    ] {
        assert_matches!(
            ProvisionRequest::from_toml(&FIXTURE.replace(from, to)),
            Err(ProvisionError::UnsupportedPolicy)
        );
    }
    for (from, to) in [
        ("source = \"fixture\"", "source = \"\""),
        ("source = \"fixture\"", "source = \"bad source\""),
        ("external_id = \"user-42\"", "external_id = \" user-42\""),
        ("identity = \"imported@example.test\"", "identity = \"\""),
        ("account_state = \"Active\"", "account_state = \"Pending\""),
        ("grant_state = \"Granted\"", "grant_state = \"Unknown\""),
        ("credential_state = \"Active\"", "credential_state = \"Unknown\""),
        ("mfa_required = false", "unknown_setting = false"),
        ("$2a$04$", "$2x$04$"),
        ("$2a$04$", "$2a$13$"),
        ("$2a$04$", "$2a$17$"),
        ("$2a$04$", "$2a$+4$"),
        ("jM0Yq", "!!!!!"),
    ] {
        assert_matches!(
            ProvisionRequest::from_toml(&FIXTURE.replace(from, to)),
            Err(ProvisionError::InvalidDocument),
            "{from}"
        );
    }
    assert!(ProvisionRequest::from_toml(&"x".repeat(MAX_DOCUMENT_BYTES + 1)).is_err());
    let malformed = FIXTURE.replace("password_hash = \"", "password_hash = \"secret\"unexpected");
    let error = ProvisionRequest::from_toml(&malformed).expect_err("malformed TOML");
    assert_eq!(format!("{error:?}"), "invalid provisioning document");
    assert!(!error.to_string().contains("secret"));
}

#[test]
fn imported_identities_are_canonicalized_before_validation_and_digesting() {
    let request = ProvisionRequest::from_toml(FIXTURE).expect("fixture");
    let variant = ProvisionRequest::from_toml(
        &FIXTURE.replace("imported@example.test", " IMPORTED@Example.TEST "),
    )
    .expect("case variant");
    assert_eq!(variant.identity, "imported@example.test");
    assert_eq!(
        variant.digest(),
        request.digest(),
        "a case variant must retry the same binding, not create a second principal"
    );
    for refused in ["", " ", "imported\u{7}@example.test"] {
        assert_matches!(
            ProvisionRequest::from_toml(&FIXTURE.replace("imported@example.test", refused)),
            Err(ProvisionError::InvalidDocument),
            "{refused:?}"
        );
    }
}

#[test]
fn receipt_digest_covers_scope_policy_and_hash_without_plaintext() {
    let request = ProvisionRequest::from_toml(FIXTURE).expect("fixture");
    let digest = request.digest();
    assert_eq!(digest, ProvisionRequest::from_toml(FIXTURE).expect("retry").digest());
    for (from, to) in [
        ("source = \"fixture\"", "source = \"other\""),
        ("user-42", "user-43"),
        ("imported@example.test", "other@example.test"),
        ("account_state = \"Active\"", "account_state = \"Disabled\""),
        ("grant_state = \"Granted\"", "grant_state = \"Revoked\""),
        ("identity_state = \"Verified\"", "identity_state = \"Disabled\""),
        ("credential_state = \"Active\"", "credential_state = \"Revoked\""),
        ("$2a$", "$2y$"),
        ("000000000002", "000000000003"),
    ] {
        assert_ne!(
            digest,
            ProvisionRequest::from_toml(&FIXTURE.replace(from, to)).expect("changed").digest()
        );
    }
}

#[tokio::test]
async fn imported_argon_hashes_must_have_supported_version_and_bounded_work() {
    let hash = super::super::password::hash_password("synthetic-password").await.expect("hash");
    assert!(validate_import_hash(&hash).is_ok());
    for changed in [
        hash.replace("argon2id", "argon2i"),
        hash.replace("v=19", "v=16"),
        hash.replace("m=19456", "m=65537"),
        hash.replace("t=2", "t=11"),
        hash.replace("p=1", "p=5"),
    ] {
        assert_ne!(changed, hash, "fixture must exercise the actual generated parameters");
        assert!(validate_import_hash(&changed).is_err());
    }
}

#[test]
fn service_imports_take_their_scope_from_the_namespace_and_the_same_rules() {
    let org = Uuid::from_u128(0x0000_0000_0000_7000_8000_0000_0000_0001);
    let app = Uuid::from_u128(0x0000_0000_0000_7000_8000_0000_0000_0002);
    let body = serde_json::json!({
        "source": "fixture", "external_id": "user-42", "identity_kind": "email",
        "identity": " Imported@Example.TEST", "account_state": "Active",
        "grant_state": "Granted", "identity_state": "Verified", "credential_state": "Active",
        "mfa_required": false,
        "password_hash": "$2a$04$jM0YqAwAWqfbqYRKh4gvG.jwpNuYHxS6OeC/BTT7FGjhk1NxjzfW6",
    });
    let fields = |body: serde_json::Value| serde_json::from_value::<ImportFields>(body);
    let scoped = ProvisionRequest::scoped(org, app, fields(body.clone()).expect("fields"))
        .expect("scoped import");
    // The same principal, receipt digest included, as the operator's document.
    let document = ProvisionRequest::from_toml(FIXTURE).expect("fixture");
    assert_eq!(scoped.digest(), document.digest());
    assert_eq!(format!("{:?}", fields(body.clone()).expect("fields")), "ImportFields(<redacted>)");
    // The namespace names the org and app: a body that does is refused.
    for (key, value) in [("org_id", org.to_string()), ("app_id", app.to_string())] {
        let mut named = body.clone();
        named[key] = value.into();
        assert!(fields(named).is_err(), "{key}");
    }
    for (key, value, refusal) in [
        ("identity_state", "Unverified", "policy"),
        ("account_state", "Pending", "document"),
        (
            "password_hash",
            "$2a$13$jM0YqAwAWqfbqYRKh4gvG.jwpNuYHxS6OeC/BTT7FGjhk1NxjzfW6",
            "document",
        ),
    ] {
        let mut edited = body.clone();
        edited[key] = value.into();
        let refused = ProvisionRequest::scoped(org, app, fields(edited).expect("fields"));
        match refusal {
            "policy" => assert_matches!(refused, Err(ProvisionError::UnsupportedPolicy), "{key}"),
            _ => assert_matches!(refused, Err(ProvisionError::InvalidDocument), "{key}"),
        }
    }
    let mut mfa = body;
    mfa["mfa_required"] = true.into();
    assert_matches!(
        ProvisionRequest::scoped(org, app, fields(mfa).expect("fields")),
        Err(ProvisionError::UnsupportedPolicy)
    );
}
