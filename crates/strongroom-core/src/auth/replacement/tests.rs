use super::*;
use std::assert_matches;

use crate::auth::provision::{ProvisionError, ProvisionRequest};

const FIXTURE: &str = include_str!("../../../tests/fixtures/replace_password.toml");
const IMPORT: &str = include_str!("../../../tests/fixtures/provision.toml");
const HASH: &str = "$2a$04$rIBiYCHOK6JVlpcC0UDRDuZ82BnD1p6V8uXxMg7KeIme1UV5MLlxi";

fn with_hash(document: &str, hash: &str) -> String {
    document
        .lines()
        .map(|line| {
            if line.starts_with("password_hash = ") {
                format!("password_hash = \"{hash}\"\n")
            } else {
                format!("{line}\n")
            }
        })
        .collect()
}

#[test]
fn replacement_documents_are_explicit_bounded_and_secret_safe() {
    let request = PasswordReplacement::from_toml(FIXTURE).expect("fixture");
    assert_eq!(format!("{request:?}"), "PasswordReplacement(<redacted>)");
    assert_eq!(request.password_hash.as_str(), HASH);
    let without = |key: &str| {
        FIXTURE.lines().filter(|line| !line.starts_with(key)).collect::<Vec<_>>().join("\n")
    };
    let mut refused: Vec<String> = ["org_id", "app_id", "source", "external_id", "password_hash"]
        .into_iter()
        .map(without)
        .collect();
    for (from, to) in [
        // The binding is the only locator: no identity, states or policy to change.
        ("source = ", "identity = \"imported@example.test\"\nsource = "),
        ("source = ", "account_state = \"Active\"\nsource = "),
        ("source = ", "credential_state = \"Active\"\nsource = "),
        ("source = ", "unknown_setting = false\nsource = "),
        ("00000000-0000-7000-8000-000000000001", "not-a-uuid"),
        ("00000000-0000-7000-8000-000000000002", "00000000-0000-7000-8000-00000000000"),
        ("00000000-0000-7000-8000-000000000001", "00000000-0000-0000-0000-000000000000"),
        ("00000000-0000-7000-8000-000000000002", "00000000-0000-0000-0000-000000000000"),
        ("org_id = \"00000000-0000-7000-8000-000000000001\"", "org_id = 1"),
        ("source = \"fixture\"", "source = \"\""),
        ("source = \"fixture\"", "source = \"bad source\""),
        ("external_id = \"user-42\"", "external_id = \"\""),
        ("external_id = \"user-42\"", "external_id = \" user-42\""),
        ("external_id = \"user-42\"", "external_id = \"user\\u0007-42\""),
        ("external_id = \"user-42\"", "external_id = 42"),
    ] {
        assert!(FIXTURE.contains(from), "{from}");
        refused.push(FIXTURE.replacen(from, to, 1));
    }
    for document in &refused {
        assert_matches!(
            PasswordReplacement::from_toml(document),
            Err(ReplacementError::InvalidDocument),
            "{document}"
        );
    }
    assert!(PasswordReplacement::from_toml(&"x".repeat(MAX_DOCUMENT_BYTES + 1)).is_err());
    let malformed = FIXTURE.replace("password_hash = \"", "password_hash = \"secret\"unexpected");
    let error = PasswordReplacement::from_toml(&malformed).expect_err("malformed TOML");
    assert_eq!(format!("{error:?}"), "invalid password replacement document");
    assert!(!error.to_string().contains("secret"));
}

/// Every hash the importer refuses is refused here too, and nothing else is:
/// both documents go through the same validator.
#[tokio::test]
async fn replacement_hashes_follow_exactly_the_import_rules() {
    let argon = crate::auth::password::hash_password("synthetic-password").await.expect("hash");
    let cases = [
        (HASH.to_owned(), true),
        (HASH.replace("$2a$", "$2b$"), true),
        (HASH.replace("$2a$", "$2y$"), true),
        (HASH.replace("$04$", "$12$"), true),
        (argon.clone(), true),
        (HASH.replace("$2a$", "$2x$"), false),
        (HASH.replace("$04$", "$03$"), false),
        (HASH.replace("$04$", "$13$"), false),
        (HASH.replace("$04$", "$+4$"), false),
        (HASH.replace("rIBiY", "!!!!!"), false),
        (HASH[..59].to_owned(), false),
        (String::new(), false),
        (format!("{HASH}é"), false),
        (argon.replace("argon2id", "argon2i"), false),
        (argon.replace("v=19", "v=16"), false),
        // Below the generation policy floor, and above the verifier's ceilings.
        (argon.replace("t=2", "t=1"), false),
        (argon.replace("m=19456", "m=65537"), false),
        (argon.replace("p=1", "p=5"), false),
    ];
    for (hash, accepted) in cases {
        let replacement = PasswordReplacement::from_toml(&with_hash(FIXTURE, &hash));
        let import = ProvisionRequest::from_toml(&with_hash(IMPORT, &hash));
        assert_eq!(replacement.is_ok(), accepted, "{hash}");
        assert_eq!(import.is_ok(), accepted, "{hash}");
        if !accepted {
            assert_matches!(replacement, Err(ReplacementError::InvalidDocument), "{hash}");
            assert_matches!(import, Err(ProvisionError::InvalidDocument), "{hash}");
        }
    }
}

#[test]
fn only_a_revoked_credential_makes_a_replacement() {
    let [user_id, identity_id, credential_id, revoked] =
        [1, 2, 3, 4].map(|n| Uuid::from_u128(0x0000_0000_0000_7000_8000_0000_0000_0000 | n));
    assert_eq!(
        outcome((user_id, identity_id, credential_id, Some(revoked))),
        ReplacementOutcome::Replaced {
            user_id,
            identity_id,
            credential_id,
            revoked_credential_id: revoked
        }
    );
    assert_eq!(
        outcome((user_id, identity_id, credential_id, None)),
        ReplacementOutcome::Unchanged { user_id, identity_id, credential_id }
    );
    for (error, needle) in [
        (ReplacementError::UnknownBinding, "no provisioning binding"),
        (ReplacementError::NoActiveCredential, "no active password credential"),
    ] {
        assert_eq!(format!("{error:?}"), error.to_string());
        assert!(error.to_string().contains(needle), "{error}");
    }
}
