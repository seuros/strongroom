use super::*;
use crate::config::Config;

const BASE: &str = include_str!("../../../tests/fixtures/config.toml");
const ACCOUNTS: &str = include_str!("../../../tests/fixtures/accounts.toml");

fn config(fragment: &str) -> Result<Config, ConfigError> {
    format!("{BASE}\n{fragment}").parse()
}

#[test]
fn parses_named_account_mappings_with_closed_registration_default() {
    assert!(BASE.parse::<Config>().expect("legacy").accounts.is_empty());
    let config = config(ACCOUNTS).expect("accounts");
    let users = config.accounts.get("users").expect("users");
    let admin = config.accounts.get("admin").expect("admin");
    assert_eq!(users.table.as_str(), "users");
    assert_eq!(admin.table.as_str(), "admin_users");
    assert!(users.register);
    assert!(!admin.register, "registration must be explicitly enabled");
    assert_ne!(users.scope(), admin.scope());
    assert_eq!(config.accounts.iter().count(), 2);
    assert!(config.accounts.get("missing").is_none());
}

#[test]
fn rejects_unsafe_names_tables_scope_aliases_and_unknown_options() {
    for (from, to) in [
        ("accounts.users", "accounts.Users"),
        ("accounts.users", "accounts.\"../users\""),
        ("table = \"users\"", "table = \"public.users\""),
        ("table = \"users\"", "table = \"users;drop table users\""),
        ("table = \"users\"", "table = \"pg_users\""),
        ("table = \"admin_users\"", "table = \"users\""),
        ("000000000011", "000000000001"),
        ("000000000012", "000000000002"),
        ("00000000-0000-7000-8000-000000000001", "00000000-0000-0000-0000-000000000000"),
        ("register = true", "register = \"yes\""),
        ("register = true", "endpoint = \"/login\""),
        ("register = true", "plugin = \"custom.rb\""),
        ("app_id =", "application ="),
    ] {
        assert!(config(&ACCOUNTS.replace(from, to)).is_err(), "{from} -> {to}");
    }
}

#[test]
fn namespace_count_and_length_are_bounded_even_for_programmatic_config() {
    let config = config(ACCOUNTS).expect("config");
    let account = config.accounts.get("users").expect("users").clone();
    for name in ["", "_users", "1users", "user-name", "users/path", &"x".repeat(33)] {
        let accounts = AccountsConfig(BTreeMap::from([(name.to_owned(), account.clone())]));
        assert!(accounts.validate().is_err(), "{name}");
    }
    let accounts = AccountsConfig(
        (0..17).map(|index| (format!("namespace_{index}"), account.clone())).collect(),
    );
    assert!(accounts.validate().is_err());
}
