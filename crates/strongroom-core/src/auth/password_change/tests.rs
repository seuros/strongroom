use super::*;

#[test]
fn neither_password_reaches_debug_output_or_errors() {
    let change = PasswordChange {
        current_password: "correct horse battery",
        new_password: "staple battery horse",
    };
    let debug = format!("{change:?}");
    assert!(!debug.contains("horse") && debug.matches("<redacted>").count() == 2, "{debug}");
    for (error, message) in [
        (PasswordChangeError::InvalidSession, "session not found"),
        (PasswordChangeError::InvalidCredentials, "invalid credentials"),
        (PasswordChangeError::IdentityUnverified, "the identity is not verified"),
        (
            PasswordChangeError::CredentialChanged,
            "the session's credential is not the identity's current one",
        ),
        (
            PasswordChangeError::InvalidPassword(PasswordRefusal::TooShort),
            "password refused: password is too short",
        ),
    ] {
        assert_eq!(error.to_string(), message);
    }
}
