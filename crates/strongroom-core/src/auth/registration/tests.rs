use super::*;
use std::assert_matches;

const VALID: RegistrationRequest<'static> = RegistrationRequest {
    external_id: "user-42",
    identity_kind: "email",
    identity: " New.User@Example.TEST ",
    password: Some("correct horse battery"),
};

#[test]
fn requests_are_validated_and_canonicalized_before_any_database_work() {
    assert_eq!(VALID.validate().expect("valid"), "new.user@example.test");
    let edits: [RegistrationRequest<'static>; 15] = [
        RegistrationRequest { external_id: "", ..VALID },
        RegistrationRequest { external_id: " user-42", ..VALID },
        RegistrationRequest { external_id: "user\n42", ..VALID },
        RegistrationRequest { external_id: "user\u{0}42", ..VALID },
        RegistrationRequest { identity_kind: "username", ..VALID },
        RegistrationRequest { identity_kind: "Email", ..VALID },
        RegistrationRequest { identity: "", ..VALID },
        RegistrationRequest { identity: "no-at-sign.example.test", ..VALID },
        RegistrationRequest { identity: "@example.test", ..VALID },
        RegistrationRequest { identity: "user@localhost", ..VALID },
        RegistrationRequest { identity: "user@.example.test", ..VALID },
        RegistrationRequest { identity: "user@example.test.", ..VALID },
        RegistrationRequest { identity: "us er@example.test", ..VALID },
        RegistrationRequest { identity: "a@b@example.test", ..VALID },
        RegistrationRequest { identity: "user\u{7}@example.test", ..VALID },
    ];
    for request in edits {
        assert_matches!(request.validate(), Err(RegistrationError::InvalidRequest), "{request:?}");
    }
    let longest = format!("{}@example.test", "a".repeat(254 - 13));
    assert_eq!(longest.len(), 254);
    assert!(RegistrationRequest { identity: &longest, ..VALID }.validate().is_ok());
    let over = format!("a{longest}");
    assert!(RegistrationRequest { identity: &over, ..VALID }.validate().is_err());
    let external = "x".repeat(256);
    assert!(RegistrationRequest { external_id: &external, ..VALID }.validate().is_ok());
    let external = "x".repeat(257);
    assert!(RegistrationRequest { external_id: &external, ..VALID }.validate().is_err());
}

#[test]
fn receipts_cover_the_identity_and_never_the_password() {
    let digest = request_digest("email", "new.user@example.test");
    assert_eq!(digest, request_digest("email", "new.user@example.test"));
    assert_ne!(digest, request_digest("email", "other@example.test"));
    // Fields are length-prefixed: moving a boundary changes the digest.
    assert_ne!(request_digest("ab", "c"), request_digest("a", "bc"));
    let receipt = |stored: [u8; 32]| Receipt {
        request_digest: stored.to_vec(),
        user_id: Uuid::nil(),
        identity_id: Uuid::max(),
        identity_state: IdentityState::Verified,
    };
    let replayed = receipt(digest).replay(&digest).expect("same identity");
    assert_eq!(
        replayed,
        RegistrationReceipt {
            user_id: Uuid::nil(),
            identity_id: Uuid::max(),
            identity_state: IdentityState::Verified,
            created: false,
        }
    );
    let other = request_digest("email", "other@example.test");
    assert_matches!(receipt(other).replay(&digest), Err(RegistrationError::BindingConflict));
}

#[test]
fn debug_and_errors_never_show_the_password() {
    let debug = format!("{VALID:?}");
    assert!(!debug.contains("correct horse"), "{debug}");
    assert!(debug.contains("<redacted>"), "{debug}");
    let without = format!("{:?}", RegistrationRequest { password: None, ..VALID });
    assert!(without.contains("password: None"), "{without}");
    let refusal = RegistrationError::InvalidPassword(PasswordRefusal::TooShort);
    assert_eq!(refusal.to_string(), "password refused: password is too short");
}

#[test]
fn usernames_are_registered_as_given_with_a_password_or_refused() {
    const NAMED: RegistrationRequest<'static> = RegistrationRequest {
        external_id: "user-43",
        identity_kind: "username",
        identity: "mac-mini-2012",
        password: Some("correct horse battery"),
    };
    assert_eq!(NAMED.validate_username().expect("valid"), "mac-mini-2012");
    for request in [
        RegistrationRequest { external_id: "", ..NAMED },
        RegistrationRequest { identity_kind: "email", ..NAMED },
        RegistrationRequest { identity_kind: "Username", ..NAMED },
        RegistrationRequest { identity_kind: "phone", ..NAMED },
        // No recovery link reaches a username: without a password it could never log in.
        RegistrationRequest { password: None, ..NAMED },
        // Never folded or trimmed into another principal's name.
        RegistrationRequest { identity: "Mac-Mini-2012", ..NAMED },
        RegistrationRequest { identity: " mac-mini-2012", ..NAMED },
        RegistrationRequest { identity: "ab", ..NAMED },
        RegistrationRequest { identity: "user@example.test", ..NAMED },
    ] {
        assert_matches!(
            request.validate_username(),
            Err(RegistrationError::InvalidRequest),
            "{request:?}"
        );
    }
    // The two entry points never accept each other's kind.
    assert_matches!(NAMED.validate(), Err(RegistrationError::InvalidRequest));
    assert_matches!(VALID.validate_username(), Err(RegistrationError::InvalidRequest));
    // An empty password is a password: the policy refuses it, not the shape.
    assert!(RegistrationRequest { password: Some(""), ..NAMED }.validate_username().is_ok());
}
