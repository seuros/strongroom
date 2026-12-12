use super::*;
use std::assert_matches;

use crate::config::Config;

const BASE: &str = include_str!("../../../tests/fixtures/config.toml");
const ACCOUNTS: &str = include_str!("../../../tests/fixtures/accounts.toml");
/// The listener a namespace's service key is checked on.
const SERVICE_LISTEN: &str = "service_listen = \"127.0.0.1:8082\"\n";

/// `BASE` with a service listener, then `fragment`.
fn config(fragment: &str) -> Result<Config, ConfigError> {
    format!("{}\n{fragment}", served(BASE)).parse()
}

fn served(base: &str) -> String {
    base.replacen("[server]\n", &format!("[server]\n{SERVICE_LISTEN}"), 1)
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
    // Omitted policy: a three-day link, and no login before verification.
    for account in [users, admin] {
        assert_eq!(account.verification_ttl_hours.hours(), 72);
        assert_eq!(account.verification_ttl_hours.as_secs(), 72 * 3600);
        assert_eq!(account.recovery_ttl_minutes.minutes(), 30);
        assert_eq!(account.recovery_ttl_minutes.as_secs(), 30 * 60);
        assert_eq!(account.unverified_grace_hours, UnverifiedGrace::NONE);
        assert_eq!(account.scope().unverified_grace, UnverifiedGrace::NONE);
    }
    assert!(admin.service_key_env.is_none());
    assert!(!users.notify_events && !admin.notify_events, "NOTIFY is opt-in");
    assert_eq!(config.accounts.notify_apps().count(), 0);
    assert!(config.database.notify_apps.is_empty());
    assert_eq!(
        config.accounts.service_key_vars().collect::<Vec<_>>(),
        ["STRONGROOM_USERS_SERVICE_KEY"]
    );
    assert!(config.accounts.uses_service_listener());
    let graced = self::config(&ACCOUNTS.replace(
        "register = true",
        "register = true\nunverified_grace_hours = 48\nverification_ttl_hours = 1\n\
         notify_events = true\nrecovery_ttl_minutes = 5",
    ))
    .expect("namespace policy");
    let users = graced.accounts.get("users").expect("users");
    assert_eq!(users.scope().unverified_grace.as_secs(), 48 * 3600);
    assert_eq!(users.verification_ttl_hours.hours(), 1);
    assert_eq!(users.recovery_ttl_minutes.as_secs(), 300);
    // The opted-in apps reach every connection the database config opens.
    assert_eq!(&*graced.database.notify_apps, [users.app_id]);
}

#[test]
fn registration_needs_a_service_key() {
    for (from, to, field) in [
        ("service_key_env = \"STRONGROOM_USERS_SERVICE_KEY\"\n", "", "accounts.register"),
        (
            "[accounts.admin]\n",
            "[accounts.admin]\nservice_key_env = \"STRONGROOM_USERS_SERVICE_KEY\"\n",
            "accounts",
        ),
    ] {
        let error = config(&ACCOUNTS.replace(from, to)).expect_err("incomplete registration");
        assert_matches!(error, ConfigError::Invalid { field: found, .. } if found == field, "{from}");
    }
    // A key needs the listener it is checked on.
    let error = format!("{BASE}\n{ACCOUNTS}").parse::<Config>().expect_err("no listener");
    assert_matches!(error, ConfigError::Invalid { field: "server.service_listen", .. });
    // Without registration a namespace may still read its event feed.
    let feed_only = ACCOUNTS.replace("register = true", "register = false");
    assert!(config(&feed_only).is_ok());
    // Imports are opt-in, and need the key too.
    assert!(!config(ACCOUNTS).expect("defaults").accounts.get("users").expect("users").import);
    let importing = ACCOUNTS.replace("register = true", "register = true\nimport = true");
    assert!(config(&importing).expect("importing").accounts.get("users").expect("users").import);
    let keyless = ACCOUNTS.replace("[accounts.admin]\n", "[accounts.admin]\nimport = true\n");
    let error = config(&keyless).expect_err("import without a key");
    assert_matches!(error, ConfigError::Invalid { field: "accounts.import", .. });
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
        ("STRONGROOM_USERS_SERVICE_KEY", "lowercase_key"),
        ("STRONGROOM_USERS_SERVICE_KEY", "1KEY"),
        ("STRONGROOM_USERS_SERVICE_KEY", "KEY-NAME"),
        ("register = true", "register = true\nverify_success_url = \"https://app.example.test/\""),
        ("register = true", "register = true\nnotify_events = \"yes\""),
        ("register = true", "register = true\nverification_ttl_hours = 0"),
        ("register = true", "register = true\nverification_ttl_hours = 721"),
        ("register = true", "register = true\nunverified_grace_hours = 8761"),
        ("register = true", "register = true\nunverified_grace_hours = -1"),
        ("register = true", "register = true\nrecovery_ttl_minutes = 4"),
        ("register = true", "register = true\nrecovery_ttl_minutes = 1441"),
        ("register = true", "register = true\nrecovery_ttl_minutes = \"30m\""),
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

/// MOCKED: an environment holding only these variables.
fn env<'a>(pairs: &'a [(&str, &str)]) -> impl Fn(&str) -> Option<OsString> + 'a {
    |key| pairs.iter().find(|(name, _)| *name == key).map(|(_, value)| OsString::from(value))
}

const KEY: &str = "srk1_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
const OTHER_KEY: &str = "srk1__-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

#[test]
fn service_keys_are_read_once_and_kept_only_as_digests() {
    let config = config(ACCOUNTS).expect("accounts");
    let keys = config
        .accounts
        .service_keys(env(&[("STRONGROOM_USERS_SERVICE_KEY", KEY)]))
        .expect("service key");
    let users = keys.get("users").expect("digest");
    assert!(users.matches(KEY));
    assert!(!users.matches(OTHER_KEY));
    assert!(keys.get("admin").is_none(), "no key configured, none read");
    assert!(!format!("{keys:?}").contains(&KEY[5..]), "{keys:?}");

    let uniform = format!("srk1_{}", "A".repeat(43));
    for (value, reason) in [
        (None, "is not set"),
        (Some(""), "must hold"),
        (Some(&KEY[..47]), "must hold"),
        (Some(&uniform[..]), "must hold"),
        (Some("Bearer srk1_x"), "must hold"),
    ] {
        let pairs: Vec<(&str, &str)> =
            value.map(|value| ("STRONGROOM_USERS_SERVICE_KEY", value)).into_iter().collect();
        let error = config.accounts.service_keys(env(&pairs)).expect_err("refused key");
        let message = error.to_string();
        assert!(message.contains("`users`") && message.contains("STRONGROOM_USERS_SERVICE_KEY"));
        assert!(message.contains(reason), "{message}");
        assert!(!message.contains(&KEY[5..20]), "the key never reaches an error: {message}");
    }
}

#[test]
fn namespaces_cannot_share_a_service_key() {
    let both = format!(
        "{}\n{}",
        served(BASE),
        ACCOUNTS.replace(
            "[accounts.admin]\n",
            "[accounts.admin]\nservice_key_env = \"STRONGROOM_ADMIN_SERVICE_KEY\"\n"
        )
    );
    let config: Config = both.parse().expect("two keyed namespaces");
    let distinct =
        env(&[("STRONGROOM_USERS_SERVICE_KEY", KEY), ("STRONGROOM_ADMIN_SERVICE_KEY", OTHER_KEY)]);
    let keys = config.accounts.service_keys(distinct).expect("distinct keys");
    assert!(keys.get("admin").expect("admin").matches(OTHER_KEY));
    let shared =
        env(&[("STRONGROOM_USERS_SERVICE_KEY", KEY), ("STRONGROOM_ADMIN_SERVICE_KEY", KEY)]);
    let error = config.accounts.service_keys(shared).expect_err("one key, two namespaces");
    assert!(error.to_string().contains("same key as another namespace"), "{error}");
}

#[test]
fn registration_kinds_default_to_email_and_are_a_closed_set() {
    let kinds = |fragment: &str| {
        config(&ACCOUNTS.replace("register = true", fragment))
            .map(|config| config.accounts.get("users").expect("users").register_kinds)
    };
    let accepted = |kinds: RegisterKinds| {
        ["email", "username", "phone", "Email", ""].map(|k| kinds.accepts(k))
    };
    assert_eq!(
        accepted(kinds("register = true").expect("default")),
        [true, false, false, false, false]
    );
    assert_eq!(
        accepted(kinds("register = true\nregister_kinds = [\"username\"]").expect("usernames")),
        [false, true, false, false, false]
    );
    assert_eq!(
        accepted(
            kinds("register = true\nregister_kinds = [\"username\", \"email\"]").expect("both")
        ),
        [true, true, false, false, false]
    );
    for refused in [
        "register = true\nregister_kinds = []",
        "register = true\nregister_kinds = [\"phone\"]",
        "register = true\nregister_kinds = [\"Username\"]",
        "register = true\nregister_kinds = [\"username\", \"username\"]",
        "register = true\nregister_kinds = \"username\"",
        // Nothing serves the kinds of a namespace that does not register.
        "register = false\nregister_kinds = [\"username\"]",
    ] {
        assert!(kinds(refused).is_err(), "{refused}");
    }
    // Restating the default is not a request to register.
    assert!(kinds("register = false\nregister_kinds = [\"email\"]").is_ok());
}
