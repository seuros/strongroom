use super::*;
use std::assert_matches;

use crate::config::Config;

const VALID: &str = include_str!("../../../tests/fixtures/config.toml");

fn parsed(table: &str, settings: &str) -> Result<Config, ConfigError> {
    format!("{VALID}\n[{table}]\n{settings}\n").parse()
}

#[test]
fn every_admission_table_defaults_and_refuses_disabling_values() {
    let defaults: Config = VALID.parse().expect("defaults");
    assert_eq!(defaults.registration_limits, RegistrationLimits::default());
    assert_eq!(defaults.verification_issue_limits, VerificationIssueLimits::default());
    assert_eq!(defaults.verify_limits, VerifyLimits::default());
    assert_eq!(defaults.rotation_limits, RotationLimits::default());
    assert_eq!(defaults.rotation_limits.session_period_seconds.get(), 10);
    assert_eq!(defaults.recovery_issue_limits, RecoveryIssueLimits::default());
    assert_eq!(defaults.recovery_limits, RecoveryLimits::default());
    assert_eq!(defaults.password_change_limits, PasswordChangeLimits::default());
    assert_eq!(defaults.registration_cancel_limits, RegistrationCancelLimits::default());
    assert_eq!(defaults.event_feed_limits, EventFeedLimits::default());
    assert_eq!(defaults.registration_limits.max_in_flight.get(), 2);
    assert_eq!(defaults.recovery_issue_limits.identity_period_seconds.get(), 600);
    assert_eq!(defaults.recovery_limits.max_in_flight.get(), 2);
    assert_eq!(defaults.password_change_limits.user_burst.get(), 5);
    assert_eq!(defaults.registration_cancel_limits.global_burst.get(), 20);
    assert_eq!(defaults.event_feed_limits.global_burst.get(), 40);
    let cancel = parsed("registration_cancel_limits", "global_burst = 3").expect("partial table");
    assert_eq!(cancel.registration_cancel_limits.global_attempts.get(), 2);
    assert_eq!(cancel.event_feed_limits, EventFeedLimits::default(), "tables never share values");
    assert_eq!(defaults.verification_issue_limits.user_period_seconds.get(), 600);
    assert_eq!(defaults.verify_limits.client_burst.get(), 10);
    let tuned = parsed("verify_limits", "client_burst = 3").expect("partial table");
    assert_eq!(tuned.verify_limits.client_burst.get(), 3);
    assert_eq!(tuned.verify_limits.global_burst.get(), 40);
    for (table, field) in [
        ("registration_limits", "max_in_flight"),
        ("registration_limits", "identity_burst"),
        ("verification_issue_limits", "user_burst"),
        ("verification_issue_limits", "global_period_seconds"),
        ("verify_limits", "client_attempts"),
        ("verify_limits", "global_burst"),
        ("rotation_limits", "session_burst"),
        ("rotation_limits", "client_keys_per_shard"),
        ("recovery_issue_limits", "identity_burst"),
        ("recovery_limits", "max_in_flight"),
        ("recovery_limits", "client_burst"),
        ("password_change_limits", "user_period_seconds"),
        ("password_change_limits", "max_in_flight"),
        ("registration_cancel_limits", "global_attempts"),
        ("event_feed_limits", "global_period_seconds"),
    ] {
        for value in ["0", "-1", "65536", "\"unlimited\""] {
            assert!(parsed(table, &format!("{field} = {value}")).is_err(), "{table}.{field}");
        }
    }
    for table in [
        "rotation_limits",
        "registration_limits",
        "verification_issue_limits",
        "verify_limits",
        "recovery_issue_limits",
        "recovery_limits",
        "password_change_limits",
        "registration_cancel_limits",
        "event_feed_limits",
    ] {
        assert!(parsed(table, "disabled = true").is_err(), "{table}: unknown keys");
    }
}

#[test]
fn keyed_stores_must_outlast_what_the_global_breaker_admits() {
    const CASES: &[(&str, &str, bool)] = &[
        // Defaults: 4 x (20 + 2 x 60) = 560 <= 4096.
        ("registration_limits", "", true),
        // 4 x (20 + 2 x 600) = 4880 > 16 x 64 = 1024.
        (
            "registration_limits",
            "identity_period_seconds = 600\nidentity_keys_per_shard = 64",
            false,
        ),
        // Defaults: 4 x (20 + 2 x 600) = 4880 <= 16 x 512 = 8192.
        ("verification_issue_limits", "", true),
        ("verification_issue_limits", "user_keys_per_shard = 256", false),
        // The same rate over ten seconds: 4 x (20 + 0.2 x 600) = 560.
        (
            "verification_issue_limits",
            "user_keys_per_shard = 256\nglobal_period_seconds = 10",
            true,
        ),
        // Defaults: 4 x (20 + 2 x 600) = 4880 <= 8192.
        ("recovery_issue_limits", "", true),
        ("recovery_issue_limits", "identity_keys_per_shard = 256", false),
        // Defaults: 4 x (20 + 5 x 60) = 1280 <= 8192; at 64 keys, 1024.
        ("password_change_limits", "", true),
        ("password_change_limits", "user_keys_per_shard = 64", false),
        // Defaults: 4 x (40 + 20 x 1) = 240 <= 16384; one key per shard holds 4.
        ("verify_limits", "", true),
        ("verify_limits", "client_keys_per_shard = 1", false),
        // Client stores against their breaker: 4 x (20 + 5 x 1) = 100 <= 16384.
        ("recovery_limits", "", true),
        ("recovery_limits", "client_keys_per_shard = 1", false),
        // Rotation, clients and tokens: 4 x (200 + 100 x 10) = 4800 <= 16384.
        ("rotation_limits", "", true),
        ("rotation_limits", "session_keys_per_shard = 64", false),
        ("rotation_limits", "client_keys_per_shard = 4", false),
    ];
    for (table, settings, ok) in CASES {
        let result = parsed(table, settings);
        if *ok {
            assert!(result.is_ok(), "{table}: {settings}: {result:?}");
        } else {
            assert_matches!(
                result,
                Err(ConfigError::Invalid { field, .. }) if field == *table,
                "{table}: {settings}"
            );
        }
    }
}

#[test]
fn an_org_gets_half_the_login_slots_unless_told_otherwise() {
    let slots =
        |settings| parsed("login_limits", settings).map(|c| c.login_limits.org_slots().get());
    assert_eq!(slots("max_in_flight = 4").expect("default"), 2);
    assert_eq!(slots("max_in_flight = 5").expect("rounded up"), 3);
    assert_eq!(slots("max_in_flight = 1").expect("one slot"), 1);
    assert_eq!(slots("max_in_flight = 4\norg_max_in_flight = 4").expect("whole"), 4);
    assert_matches!(
        slots("max_in_flight = 4\norg_max_in_flight = 5"),
        Err(ConfigError::Invalid { field: "login_limits.org_max_in_flight", .. })
    );
    assert!(slots("org_max_in_flight = 0").is_err());
}
