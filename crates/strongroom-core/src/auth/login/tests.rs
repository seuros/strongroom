use super::*;

/// A login context where every layer is usable.
const fn active() -> LoginContext<'static> {
    LoginContext {
        user_id: Uuid::nil(),
        credential_id: Uuid::nil(),
        identity_id: Uuid::nil(),
        account_state: AccountState::Active,
        app_grant_state: AppGrantState::Granted,
        identity_state: IdentityState::Verified,
        credential_state: CredentialState::Active,
        credential_hash: "",
        app_state: "Active",
        identity_admitted: true,
    }
}

#[test]
fn ensure_active_checks_every_layer() {
    let unverified = LoginContext { identity_state: IdentityState::Unverified, ..active() };
    let cases: [(LoginContext<'static>, Result<(), AuthError>); 8] = [
        (active(), Ok(())),
        // Inside its grace period; the database decides that by its own clock.
        (unverified, Ok(())),
        (
            LoginContext { identity_admitted: false, ..unverified },
            Err(AuthError::IdentityUnverified),
        ),
        (LoginContext { app_state: "Disabled", ..active() }, Err(AuthError::AppInactive)),
        (
            LoginContext { account_state: AccountState::Suspended, ..active() },
            Err(AuthError::AccountInactive),
        ),
        (
            LoginContext { app_grant_state: AppGrantState::Revoked, ..active() },
            Err(AuthError::GrantInactive),
        ),
        (
            LoginContext {
                identity_state: IdentityState::Disabled,
                identity_admitted: false,
                ..active()
            },
            Err(AuthError::IdentityDisabled),
        ),
        (
            LoginContext { credential_state: CredentialState::Revoked, ..active() },
            Err(AuthError::CredentialInactive),
        ),
    ];
    for (context, expected) in cases {
        assert_eq!(context.ensure_active(), expected, "{context:?}");
    }
}

#[test]
fn ensure_active_reports_the_outermost_failure_first() {
    let context = LoginContext {
        app_state: "Disabled",
        credential_state: CredentialState::Revoked,
        ..active()
    };
    assert_eq!(context.ensure_active(), Err(AuthError::AppInactive));
}

#[test]
fn debug_redacts_submitted_and_stored_secrets() {
    let request = LoginRequest {
        org_id: Uuid::nil(),
        app_id: Uuid::nil(),
        identity_kind: "email",
        identity: "user@example.com",
        password: "hunter2",
    };
    let debug = format!("{request:?}");
    assert!(!debug.contains("hunter2"), "{debug}");
    assert!(debug.contains("user@example.com"), "{debug}");

    let context = LoginContext { credential_hash: "$2a$04$stored-secret", ..active() };
    let debug = format!("{context:?}");
    assert!(!debug.contains("stored-secret"), "{debug}");
    assert!(debug.contains("credential_hash: \"<redacted>\""), "{debug}");
    assert!(debug.contains("Verified"), "{debug}");
}
