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
    assert_eq!(defaults.registration_limits.max_in_flight.get(), 2);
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
    ] {
        for value in ["0", "-1", "65536", "\"unlimited\""] {
            assert!(parsed(table, &format!("{field} = {value}")).is_err(), "{table}.{field}");
        }
    }
    for table in ["registration_limits", "verification_issue_limits", "verify_limits"] {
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
