use super::*;
use crate::cli::{FactorsList, FactorsResetMfa, FactorsRevoke};
use strongroom_core::auth::admin_factors::{OidcLink, PasskeyFactor, TotpFactor};

const CONFIG: &str = r#"
[server]
listen = "127.0.0.1:8080"

[database]
url = "postgres://strongroom@127.0.0.1:9/strongroom"
schema = "strongroom"
max_connections = 1

[sessions]
ttl_seconds = 3600

[accounts.users]
table = "users"
org_id = "00000000-0000-7000-8000-000000000001"
app_id = "00000000-0000-7000-8000-000000000002"
"#;

const USER: Uuid = Uuid::from_u128(0x0000_0000_0000_7000_8000_0000_0000_0011);
const CREDENTIAL: Uuid = Uuid::from_u128(0x0000_0000_0000_7000_8000_0000_0000_0012);
const IDENTITY: Uuid = Uuid::from_u128(0x0000_0000_0000_7000_8000_0000_0000_0013);

fn at(text: &str) -> jiff::Timestamp {
    text.parse().expect("timestamp")
}

#[test]
fn requests_resolve_the_namespace_and_parse_ids_before_connecting() {
    let config: Config = CONFIG.parse().expect("config");
    let list =
        FactorsCommand::List(FactorsList { namespace: "users".into(), user: USER.to_string() });
    let (namespace, scope, user, request) = resolve(&list, &config).expect("list");
    assert_eq!((namespace.as_str(), user, request), ("users", USER, Request::List));
    assert_eq!(scope.app_id.to_string(), "00000000-0000-7000-8000-000000000002");
    let revoke = FactorsCommand::Revoke(FactorsRevoke {
        namespace: "users".into(),
        user: USER.to_string(),
        credential: CREDENTIAL.to_string(),
        apply: true,
    });
    assert_eq!(
        resolve(&revoke, &config).expect("revoke").3,
        Request::Revoke { credential: CREDENTIAL, apply: true }
    );
    for (command, message) in [
        (
            FactorsCommand::ResetMfa(FactorsResetMfa {
                namespace: "nope".into(),
                user: USER.to_string(),
                apply: false,
            }),
            "no namespace `nope` in [accounts]",
        ),
        (
            FactorsCommand::List(FactorsList { namespace: "users".into(), user: "me".into() }),
            "--user must be a UUID",
        ),
        (
            FactorsCommand::Revoke(FactorsRevoke {
                namespace: "users".into(),
                user: USER.to_string(),
                credential: "0190-x".into(),
                apply: false,
            }),
            "--credential must be a UUID",
        ),
    ] {
        assert_eq!(resolve(&command, &config).expect_err(message).to_string(), message);
    }
}

#[test]
fn listing_quotes_member_text_and_names_no_secret() {
    let report = FactorReport {
        user_id: USER,
        totp: Some(TotpFactor {
            credential_id: CREDENTIAL,
            state: CredentialState::Active,
            created_at: at("2026-12-01T10:00:00.123456Z"),
        }),
        recovery_codes: 7,
        mfa_locked_until: Some(at("2026-12-08T10:05:00Z")),
        password: true,
        passkeys: vec![PasskeyFactor {
            credential_id: CREDENTIAL,
            label: "YubiKey \"blue\"\n".into(),
            created_at: at("2026-12-02T10:00:00Z"),
            last_used_at: None,
            state: CredentialState::Revoked,
            discoverable: None,
            aaguid: None,
        }],
        oidc_links: vec![OidcLink {
            identity_id: IDENTITY,
            credential_id: CREDENTIAL,
            issuer: "https://accounts.google.com".into(),
            created_at: at("2026-12-03T10:00:00Z"),
        }],
    };
    assert_eq!(
        listing("users", &report),
        format!(
            "user_id={USER} namespace=users\n\
             totp: active credential_id={CREDENTIAL} created=2026-12-01T10:00:00Z\n\
             recovery_codes: 7 unused\n\
             mfa_lock: locked until 2026-12-08T10:05:00Z\n\
             password: active\n\
             passkeys: 1\n  \
             credential_id={CREDENTIAL} state=revoked label=\"YubiKey \\\"blue\\\"\\n\" \
             created=2026-12-02T10:00:00Z last_used=never discoverable=unknown attested=no\n\
             oidc_links: 1\n  \
             identity_id={IDENTITY} credential_id={CREDENTIAL} \
             issuer=\"https://accounts.google.com\" created=2026-12-03T10:00:00Z"
        )
    );
    let empty = FactorReport {
        totp: None,
        recovery_codes: 0,
        mfa_locked_until: None,
        password: false,
        passkeys: Vec::new(),
        oidc_links: Vec::new(),
        ..report
    };
    assert_eq!(
        listing("users", &empty),
        format!(
            "user_id={USER} namespace=users\ntotp: none\nrecovery_codes: 0 unused\n\
             mfa_lock: none\npassword: none\npasskeys: 0\noidc_links: 0"
        )
    );
}

#[test]
fn reset_reports_preview_apply_and_remaining_passkeys() {
    let reset = MfaReset {
        user_id: USER,
        totp: Some((CREDENTIAL, CredentialState::Active)),
        recovery_codes: 10,
        challenges: 1,
        lock_cleared: true,
        remaining_passkeys: 0,
    };
    let tokens = format!(
        "user_id={USER} totp=active totp_credential_id={CREDENTIAL} recovery_codes=10 \
         challenges=1 lock_cleared=yes"
    );
    assert_eq!(reset_report(&reset, false), format!("would-reset-mfa: {tokens}"));
    assert_eq!(reset_report(&reset, true), format!("reset-mfa: {tokens}"));
    let with_key = MfaReset { remaining_passkeys: 2, ..reset };
    assert!(reset_report(&with_key, true).ends_with(
        "note: 2 active passkey(s) still answer the second-factor prompt; revoke any that \
         were lost too with `strongroom-admin factors revoke`"
    ));
    let nothing =
        MfaReset { totp: None, recovery_codes: 0, challenges: 0, lock_cleared: false, ..with_key };
    assert!(reset_report(&nothing, true).starts_with(&format!("unchanged: user_id={USER} ")));
}

#[test]
fn revoke_reports_name_the_login_and_warn_about_the_last_one() {
    let passkey = CredentialRevocation {
        user_id: USER,
        credential_id: CREDENTIAL,
        identity_id: IDENTITY,
        login: RevokedLogin::Passkey { label: "laptop".into() },
        sessions: 2,
        recovery_codes: 10,
        last_login: false,
    };
    assert_eq!(
        revoke_report(&passkey, false),
        format!(
            "would-revoke: user_id={USER} credential_id={CREDENTIAL} kind=passkey \
             label=\"laptop\" sessions=2 recovery_codes=10"
        )
    );
    let federated = CredentialRevocation {
        login: RevokedLogin::Federated { issuer: "https://issuer.example".into() },
        sessions: 1,
        recovery_codes: 0,
        last_login: true,
        ..passkey
    };
    let preview = revoke_report(&federated, false);
    let lines: Vec<_> = preview.lines().collect();
    assert_eq!(
        lines[0],
        format!(
            "would-revoke: user_id={USER} credential_id={CREDENTIAL} kind=oidc \
             identity_id={IDENTITY} issuer=\"https://issuer.example\" sessions=1 recovery_codes=0"
        )
    );
    assert!(lines[1].starts_with("note: the identity would be tombstoned"), "{preview}");
    assert!(
        lines[2].starts_with(
            "warning: this is the user's last primary login in the namespace: they cannot \
             sign in once it is revoked."
        ),
        "{preview}"
    );
    let applied = revoke_report(&federated, true);
    assert!(applied.starts_with("revoked: "), "{applied}");
    assert!(applied.contains("this was the user's last primary login"), "{applied}");
    assert!(applied.contains("cannot sign in any more"), "{applied}");
}
