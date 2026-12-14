use super::*;
use std::assert_matches;

use crate::config::Config;

const BASE: &str = include_str!("../../../tests/fixtures/config.toml");
const ACCOUNTS: &str = include_str!("../../../tests/fixtures/accounts.toml");
const DELEGATION: &str =
    "\n[accounts.users.delegation]\nresources = [\"https://rog.usaid.com/mcp\"]\n";

/// `BASE` with a service listener at `service`, the accounts, then the
/// `users` namespace's delegation table with `extra` keys.
fn config(service: &str, extra: &str) -> Result<Config, ConfigError> {
    let base = BASE.replacen("[server]\n", &format!("[server]\n{service}\n"), 1);
    format!("{base}\n{ACCOUNTS}{DELEGATION}{extra}").parse()
}

fn loopback(extra: &str) -> Result<Config, ConfigError> {
    config("service_listen = \"127.0.0.1:8082\"", extra)
}

fn refused_field(extra: &str) -> &'static str {
    match loopback(extra) {
        Err(ConfigError::Invalid { field, .. }) => field,
        other => panic!("{extra}: expected a refusal, got {other:?}"),
    }
}

#[test]
fn defaults_match_the_design() {
    let config = loopback("").expect("delegation");
    let users = config.accounts.get("users").expect("users");
    let policy = users.delegation.as_ref().expect("delegation table");
    assert_eq!(policy, &DelegationConfig::with_resources(["https://rog.usaid.com/mcp".to_owned()]));
    assert!(policy.dynamic_registration);
    assert_eq!(policy.access_ttl_secs(), 3600);
    assert_eq!(policy.refresh_ttl_secs(), 30 * 86_400);
    assert_eq!(policy.min_refresh_interval_secs(), 60);
    assert_eq!(policy.max_lifetime_secs(), None, "no absolute cap unless configured");
    assert_eq!(policy.personal_token_secs(), 30 * 86_400);
    assert_eq!(policy.max_personal_tokens, 10);
    assert_eq!(policy.code_ttl_secs(), 300);
    assert_eq!((policy.max_provisional_clients, policy.max_dynamic_clients), (200, 1000));
    assert_eq!((policy.provisional_idle_hours, policy.client_idle_days), (24, 30));
    assert_eq!(policy.revoked_retention_days, 30);
    assert_eq!(policy.retained_refresh_rows(), Some(43_201));
    assert!(policy.lists("https://rog.usaid.com/mcp"));
    assert!(!policy.lists("https://rog.usaid.com"));
    assert!(config.accounts.uses_delegation());
    assert_eq!(config.accounts.delegations().count(), 1);
    assert!(config.accounts.get("admin").expect("admin").delegation.is_none());
}

#[test]
fn every_key_parses_and_unknown_keys_are_refused() {
    let config = loopback(
        "dynamic_registration = false\naccess_ttl_seconds = 600\nrefresh_ttl_days = 7\n\
         min_refresh_interval_seconds = 30\nmax_lifetime_days = 365\npersonal_token_days = 90\n\
         max_personal_tokens = 3\ncode_ttl_seconds = 120\nmax_provisional_clients = 5\n\
         provisional_idle_hours = 2\nmax_dynamic_clients = 5\nclient_idle_days = 9\n\
         revoked_retention_days = 1\n",
    )
    .expect("full policy");
    let policy = config.accounts.get("users").and_then(|users| users.delegation.as_ref());
    let policy = policy.expect("policy");
    assert!(!policy.dynamic_registration);
    assert_eq!(policy.max_lifetime_secs(), Some(365 * 86_400));
    assert_eq!(policy.revoked_retention_days, 1);
    assert_matches!(loopback("surprise = 1\n"), Err(ConfigError::Parse { .. }));
}

#[test]
fn delegation_requires_a_loopback_service_listener() {
    for service in [
        "service_listen = \"10.0.0.5:8082\"\nservice_allow_remote = true",
        "service_listen = \"0.0.0.0:8082\"\nservice_allow_remote = true",
    ] {
        assert_matches!(
            config(service, ""),
            Err(ConfigError::Invalid { field: "server.service_listen", .. }),
            "{service}"
        );
    }
    // The same remote listener is fine without delegation.
    let base = BASE.replacen(
        "[server]\n",
        "[server]\nservice_listen = \"10.0.0.5:8082\"\nservice_allow_remote = true\n",
        1,
    );
    format!("{base}\n{ACCOUNTS}").parse::<Config>().expect("remote listener without delegation");
    config("service_listen = \"[::1]:8082\"", "").expect("IPv6 loopback");
}

#[test]
fn delegation_needs_a_service_key() {
    let base = BASE.replacen("[server]\n", "[server]\nservice_listen = \"127.0.0.1:8082\"\n", 1);
    let accounts = ACCOUNTS.replace(
        "[accounts.admin]\n",
        "[accounts.admin.delegation]\nresources = [\"https://a.test/mcp\"]\n\n[accounts.admin]\n",
    );
    let error = format!("{base}\n{accounts}").parse::<Config>().expect_err("keyless delegation");
    assert_matches!(error, ConfigError::Invalid { field: "accounts.delegation", .. });
}

#[test]
fn resources_must_be_canonical_https_and_distinct() {
    for resources in [
        "[]",
        "[\"http://rog.usaid.com/mcp\"]",
        "[\"https://ROG.usaid.com/mcp\"]",
        "[\"https://rog.usaid.com:443/mcp\"]",
        "[\"https://rog.usaid.com/\"]",
        "[\"https://rog.usaid.com/mcp#x\"]",
        "[\"https://rog.usaid.com/mcp\", \"https://rog.usaid.com/mcp\"]",
    ] {
        let fragment = DELEGATION.replace("[\"https://rog.usaid.com/mcp\"]", resources);
        let base =
            BASE.replacen("[server]\n", "[server]\nservice_listen = \"127.0.0.1:8082\"\n", 1);
        let error = format!("{base}\n{ACCOUNTS}{fragment}").parse::<Config>().expect_err(resources);
        assert_matches!(
            error,
            ConfigError::Invalid { field: "accounts.delegation.resources", .. },
            "{resources}"
        );
    }
}

#[test]
fn bounds_are_enforced() {
    for (extra, field) in [
        ("access_ttl_seconds = 59\n", "accounts.delegation.access_ttl_seconds"),
        ("refresh_ttl_days = 0\n", "accounts.delegation.refresh_ttl_days"),
        ("min_refresh_interval_seconds = 0\n", "accounts.delegation.min_refresh_interval_seconds"),
        (
            "min_refresh_interval_seconds = 3601\n",
            "accounts.delegation.min_refresh_interval_seconds",
        ),
        ("max_lifetime_days = 0\n", "accounts.delegation.max_lifetime_days"),
        ("personal_token_days = 0\n", "accounts.delegation.personal_token_days"),
        ("max_personal_tokens = 0\n", "accounts.delegation.max_personal_tokens"),
        ("code_ttl_seconds = 601\n", "accounts.delegation.code_ttl_seconds"),
        ("max_provisional_clients = 0\n", "accounts.delegation.max_provisional_clients"),
        ("provisional_idle_hours = 0\n", "accounts.delegation.provisional_idle_hours"),
        ("max_dynamic_clients = 199\n", "accounts.delegation.max_dynamic_clients"),
        ("client_idle_days = 0\n", "accounts.delegation.client_idle_days"),
        ("revoked_retention_days = 0\n", "accounts.delegation.revoked_retention_days"),
        (
            "refresh_retry_grace_seconds = 2592001\n",
            "accounts.delegation.refresh_retry_grace_seconds",
        ),
    ] {
        assert_eq!(refused_field(extra), field, "{extra}");
    }
}

#[test]
fn refresh_history_is_bounded_in_seconds() {
    // 30 days at one second would keep 2,592,001 rows per grant.
    assert_eq!(
        refused_field("min_refresh_interval_seconds = 1\n"),
        "accounts.delegation.min_refresh_interval_seconds"
    );
    // The default 60 seconds keeps 43,201; the boundary is 100,000.
    loopback("min_refresh_interval_seconds = 60\n").expect("default interval");
    let mut policy = DelegationConfig::with_resources(["https://a.test".to_owned()]);
    policy.refresh_ttl_days = 1;
    policy.min_refresh_interval_seconds = 1;
    assert_eq!(policy.retained_refresh_rows(), Some(86_401));
    policy.validate().expect("86,401 rows is within the bound");
    // Retries add as many rows again: the same day no longer fits.
    policy.refresh_retry_grace_seconds = 60;
    assert_eq!(policy.retained_refresh_rows(), Some(172_802));
    assert_matches!(policy.validate(), Err(ConfigError::Invalid { .. }));
    policy.min_refresh_interval_seconds = 2;
    assert_eq!(policy.retained_refresh_rows(), Some(86_402));
    policy.validate().expect("86,402 rows is within the bound");
    policy.refresh_retry_grace_seconds = 0;
    policy.min_refresh_interval_seconds = 1;
    policy.refresh_ttl_days = 2;
    assert_eq!(policy.retained_refresh_rows(), Some(172_801));
    assert_matches!(policy.validate(), Err(ConfigError::Invalid { .. }));
    policy.min_refresh_interval_seconds = 0;
    assert_eq!(policy.retained_refresh_rows(), None, "a zero interval never divides");
}
