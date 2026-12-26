use super::*;
use std::assert_matches;
use std::ffi::OsStr;
use std::net::SocketAddr;

const VALID: &str = include_str!("../../tests/fixtures/config.toml");

#[test]
fn mfa_key_is_file_only_and_redacted() {
    let dir = tempfile::TempDir::new().expect("temp dir");
    let key = "0123456789abcdef0123456789abcdef";
    let path = file(&dir, "mfa.key", key, 0o600);
    let input = format!("mfa_key_file = {:?}\n{VALID}", path.display().to_string());
    let config: Config = input.parse().expect("valid file key");
    assert!(config.mfa_key().is_some());
    assert!(!format!("{config:?}").contains(key));
    fs::write(path, "short").expect("replace key");
    let error = input.parse::<Config>().expect_err("short key");
    assert!(error.to_string().contains("mfa_key_file"));
    assert!(format!("mfa_key = {key:?}\n{VALID}").parse::<Config>().is_err());
}

/// `VALID` with each `(from, to)` replacement applied once.
fn edited(edits: &[(&str, &str)]) -> String {
    edits.iter().fold(VALID.to_owned(), |doc, (from, to)| {
        assert!(doc.contains(from), "fixture has no {from:?}");
        doc.replacen(from, to, 1)
    })
}

#[test]
fn parses_example_config() {
    let cfg: Config = VALID.parse().expect("config parses");
    assert_eq!(cfg.server.listen, "0.0.0.0:8080".parse::<SocketAddr>().expect("socket address"));
    assert_eq!(cfg.database.max_connections, 20);
    assert_eq!(cfg.database.schema.as_str(), "strongroom");
    assert_eq!(cfg.sessions.ttl.as_secs(), 1_209_600);
    assert_eq!(cfg.cookies.same_site, SameSite::Lax);
    // Omitted database bounds keep the serving defaults, not Postgres' "no limit".
    assert_eq!(cfg.database.statement_timeout_seconds, 15);
    assert_eq!(cfg.database.lock_timeout_seconds, 10);
    assert_eq!(cfg.database.idle_in_transaction_timeout_seconds, 60);
    assert_eq!(cfg.database.acquire_timeout_seconds, 3);
    let tuned: Config = edited(&[(
        "max_connections = 20",
        "max_connections = 20\nstatement_timeout_seconds = 9\nlock_timeout_seconds = 8\n\
         idle_in_transaction_timeout_seconds = 7\nacquire_timeout_seconds = 6",
    )])
    .parse()
    .expect("tuned database bounds");
    assert_eq!(tuned.database.statement_timeout_seconds, 9);
    assert_eq!(tuned.database.lock_timeout_seconds, 8);
    assert_eq!(tuned.database.idle_in_transaction_timeout_seconds, 7);
    assert_eq!(tuned.database.acquire_timeout_seconds, 6);
    assert!(!format!("{:?}", tuned.database).contains("secret"), "the URL stays redacted");
}

#[test]
fn rejects_invalid_fields() {
    const CASES: &[(&[(&str, &str)], &str)] = &[
        (&[("max_connections = 20", "max_connections = 0")], "database.max_connections"),
        (
            &[("max_connections = 20", "max_connections = 20\nstatement_timeout_seconds = 0")],
            "database.statement_timeout_seconds",
        ),
        (
            &[("max_connections = 20", "max_connections = 20\nlock_timeout_seconds = 0")],
            "database.lock_timeout_seconds",
        ),
        (
            &[(
                "max_connections = 20",
                "max_connections = 20\nidle_in_transaction_timeout_seconds = 0",
            )],
            "database.idle_in_transaction_timeout_seconds",
        ),
        (
            &[("max_connections = 20", "max_connections = 20\nacquire_timeout_seconds = 0")],
            "database.acquire_timeout_seconds",
        ),
        (&[("postgres://strongroom:secret@localhost:5432/strongroom", " ")], "database.url"),
        (&[("\"strongroom_session\"", "\"\"")], "cookies.name"),
        (&[("\"strongroom_session\"", "\"strongroom session\"")], "cookies.name"),
        (&[("\"strongroom_session\"", "\"a;b\"")], "cookies.name"),
        (&[("path = \"/\"", "path = \"api\"")], "cookies.path"),
        (&[("path = \"/\"", "path = \"/a;b\"")], "cookies.path"),
        (&[("secure = true", "secure = false"), ("\"lax\"", "\"none\"")], "cookies.same_site"),
        (&[("secure = true", "secure = false")], "cookies.secure"),
        (
            &[("\"strongroom_session\"", "\"__Host-s\""), ("path = \"/\"", "path = \"/api\"")],
            "cookies.name",
        ),
        (
            &[("\"strongroom_session\"", "\"__host-s\""), ("secure = true", "secure = false")],
            "cookies.name",
        ),
        (
            &[("\"strongroom_session\"", "\"__Secure-s\""), ("secure = true", "secure = false")],
            "cookies.name",
        ),
    ];
    for (edits, expected) in CASES {
        let err = edited(edits).parse::<Config>().expect_err("config must be rejected");
        assert_matches!(err, ConfigError::Invalid { field, .. } if field == *expected, "edits: {edits:?}");
    }
}

#[test]
fn rejects_malformed_values() {
    const CASES: &[((&str, &str), &str)] = &[
        (("\"strongroom\"", "\"Strongroom\""), "database.schema"),
        (("ttl_seconds = 1209600", "ttl_seconds = 0"), "sessions.ttl_seconds"),
        (("\"0.0.0.0:8080\"", "\"localhost\""), "socket address"),
        (("\"lax\"", "\"loose\""), "unknown variant"),
        (("ttl_seconds = 1209600", "ttl_seconds = 1209600\nidle_seconds = 5"), "unknown field"),
    ];
    for (edit, needle) in CASES {
        let err = edited(&[*edit]).parse::<Config>().expect_err("config must be rejected");
        assert_matches!(&err, ConfigError::Parse { .. }, "edit: {edit:?}");
        assert!(std::error::Error::source(&err).is_none(), "no diagnostic quoting the input");
        let message = err.to_string();
        assert!(message.contains(needle), "edit {edit:?}: {message}");
    }
}

#[test]
fn parse_errors_locate_the_problem_without_quoting_secrets() {
    const URL: &str = "\"postgres://strongroom:secret@localhost:5432/strongroom\"";
    const CASES: &[(&str, &str, usize)] = &[
        (URL, "postgres://strongroom:hunter2@localhost", 5),
        (URL, "\"postgres://strongroom:hunter2", 5),
        // Unterminated: the parser reports end of input.
        (URL, "\"\"\"postgres://strongroom:hunter2", 18),
        ("max_connections = 20", "max_connections = \"postgres://strongroom:hunter2@x\"", 7),
        ("max_connections = 20", "\"postgres://strongroom:hunter2@x\" = 1", 7),
        ("max_connections = 20", "max_connections = 'hunter2' trailing", 7),
        ("\"lax\"", "\"lax\" # ok\n\"pass:hunter2\" = true", 17),
    ];
    for (from, to, line) in CASES {
        let err = edited(&[(from, to)]).parse::<Config>().expect_err("malformed");
        let shown = format!("{err} / {err:?}");
        assert!(!shown.contains("hunter2"), "{to:?} leaked: {shown}");
        assert_matches!(err, ConfigError::Parse { line: found, .. } if found == *line, "{to:?}: {shown}");
    }
}

#[test]
fn cookies_default_to_a_host_prefixed_secure_cookie() {
    // `[cookies]` is the fixture's last table.
    let without = &VALID[..VALID.find("[cookies]").expect("cookie table")];
    let defaults: Config = without.parse().expect("cookie table is optional");
    assert_eq!(defaults.cookies, CookieConfig::default());
    assert_eq!(defaults.cookies.name, "__Host-strongroom_session");
    assert!(defaults.cookies.secure && defaults.cookies.http_only);
    assert_eq!(defaults.cookies.path, "/");

    let local = edited(&[("0.0.0.0:8080", "127.0.0.1:8080"), ("secure = true", "secure = false")]);
    assert!(!local.parse::<Config>().expect("plain-HTTP cookie on loopback").cookies.secure);
    for prefixed in ["__Host-s", "__Secure-s"] {
        let edits = [("\"strongroom_session\"", &*format!("\"{prefixed}\""))];
        assert!(edited(&edits).parse::<Config>().is_ok(), "{prefixed}");
    }
}

#[test]
fn schema_names_are_plain_identifiers() {
    let longest = "a".repeat(63);
    let too_long = "a".repeat(64);
    let cases: &[(&str, bool)] = &[
        ("strongroom", true),
        ("_tenant_01", true),
        (&longest, true),
        ("", false),
        ("Strongroom", false),
        ("1strongroom", false),
        ("aeu-ros", false),
        ("strongroom;drop schema public", false),
        ("pg_strongroom", false),
        (&too_long, false),
    ];
    for (name, ok) in cases {
        assert_eq!(SchemaName::new(*name).is_ok(), *ok, "schema: {name:?}");
    }
}

#[test]
fn session_ttl_is_bounded() {
    let max = SessionTtl::MAX.as_secs();
    for (seconds, ok) in [(-1, false), (0, false), (1, true), (max, true), (max + 1, false)] {
        assert_eq!(SessionTtl::from_secs(seconds).is_ok(), ok, "ttl: {seconds}");
    }
    assert_eq!(
        SessionTtl::from_secs(90).expect("valid ttl").duration(),
        jiff::SignedDuration::from_secs(90)
    );
}

#[test]
fn same_site_renders_attribute_values() {
    for (same_site, expected) in
        [(SameSite::Lax, "Lax"), (SameSite::Strict, "Strict"), (SameSite::None, "None")]
    {
        assert_eq!(same_site.as_str(), expected);
    }
}

#[test]
fn debug_redacts_database_url() {
    let cfg: Config = VALID.parse().expect("config parses");
    let debug = format!("{cfg:?}");
    assert!(!debug.contains("secret"), "{debug}");
    assert!(debug.contains("<redacted>"), "{debug}");
}

/// Writes `contents` with Unix `mode` into `dir`.
fn file(dir: &tempfile::TempDir, name: &str, contents: &str, mode: u32) -> PathBuf {
    let path = dir.path().join(name);
    fs::write(&path, contents).expect("write fixture");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).expect("chmod fixture");
    }
    #[cfg(not(unix))]
    let _unix_only = mode;
    path
}

#[test]
fn loads_from_path() {
    let dir = tempfile::TempDir::new().expect("temp dir");
    let path = file(&dir, "strongroom.toml", VALID, 0o600);
    assert_eq!(Config::from_path(&path).expect("config loads").cookies.name, "strongroom_session");

    let missing = dir.path().join("missing.toml");
    assert_matches!(Config::from_path(&missing), Err(ConfigError::Read { path, .. }) if path == missing);
    assert_matches!(Config::from_path(dir.path()), Err(ConfigError::File { .. }));
    let huge = file(&dir, "huge.toml", &"#".repeat(64 * 1024 + 1), 0o600);
    assert_matches!(Config::from_path(&huge), Err(ConfigError::File { .. }));
}

#[cfg(unix)]
#[test]
fn file_modes_guard_credentials_and_trust_settings() {
    let dir = tempfile::TempDir::new().expect("temp dir");
    let no_url =
        edited(&[("url = \"postgres://strongroom:secret@localhost:5432/strongroom\"\n", "")]);
    let env = |key: &str| (key == DATABASE_URL_ENV).then(|| OsString::from("postgres://env@db/x"));
    let cases: &[(&str, u32, Option<bool>)] = &[
        (VALID, 0o600, Some(false)),
        (VALID, 0o640, Some(true)),
        (VALID, 0o644, None),
        (VALID, 0o620, None),
        (&no_url, 0o644, Some(false)),
        (&no_url, 0o646, None),
    ];
    for (index, (contents, mode, warned)) in cases.iter().enumerate() {
        let path = file(&dir, &format!("{index}.toml"), contents, *mode);
        let loaded = Config::load(&path, env);
        match warned {
            Some(warned) => {
                let loaded = loaded.unwrap_or_else(|err| panic!("{mode:o}: {err}"));
                // This test is about file modes; the URL's own transport
                // warning is asserted separately.
                let modes = loaded
                    .warnings
                    .iter()
                    .filter(|warning| matches!(warning, ConfigWarning::GroupReadableSecret(_)))
                    .count();
                assert_eq!(modes > 0, *warned, "{mode:o}");
            }
            None => assert_matches!(loaded, Err(ConfigError::File { .. }), "{mode:o}"),
        }
    }
}

#[test]
fn environment_supplies_the_database_url() {
    let dir = tempfile::TempDir::new().expect("temp dir");
    let no_url =
        edited(&[("url = \"postgres://strongroom:secret@localhost:5432/strongroom\"\n", "")]);
    let config = file(&dir, "strongroom.toml", &no_url, 0o600);
    let secret = file(&dir, "url", "postgres://file@db/strongroom\n", 0o600);
    let loaded = |pairs: &[(&str, &OsStr)]| {
        Config::load(&config, |key| {
            pairs.iter().find(|(name, _)| *name == key).map(|(_, value)| value.to_os_string())
        })
    };

    assert_matches!(loaded(&[]), Err(ConfigError::Invalid { field: "database.url", .. }));
    let env = loaded(&[(DATABASE_URL_ENV, OsStr::new("postgres://env@db/strongroom"))]);
    assert_eq!(env.expect("env URL").config.database.url, "postgres://env@db/strongroom");
    let from_file = loaded(&[(DATABASE_URL_FILE_ENV, secret.as_os_str())]);
    assert_eq!(from_file.expect("file URL").config.database.url, "postgres://file@db/strongroom");
    let both = loaded(&[
        (DATABASE_URL_ENV, OsStr::new("postgres://env@db/strongroom")),
        (DATABASE_URL_FILE_ENV, secret.as_os_str()),
    ]);
    assert_matches!(both, Err(ConfigError::Invalid { field: DATABASE_URL_FILE_ENV, .. }));
    #[cfg(unix)]
    {
        let shared = file(&dir, "shared-url", "postgres://file@db/strongroom", 0o644);
        let refused = loaded(&[(DATABASE_URL_FILE_ENV, shared.as_os_str())]);
        assert_matches!(refused, Err(ConfigError::File { path, .. }) if path == shared);
    }
    let inline: Config = VALID.parse().expect("inline URL");
    let overridden = Config::load(file(&dir, "inline.toml", VALID, 0o600), |key| {
        (key == DATABASE_URL_ENV).then(|| OsString::from("postgres://env@db/strongroom"))
    });
    assert_ne!(inline.database.url, overridden.expect("override").config.database.url);
}

/// The packaged crate cannot reach the workspace root, so it carries its own
/// copy of the sample; [`the_sample_copy_matches_the_deployment_sample`] keeps
/// the two identical where the workspace is available.
const SAMPLE: &str = include_str!("../../tests/fixtures/sample_strongroom.toml");

#[test]
fn a_remote_database_url_without_tls_is_reported() {
    // `sslmode`/`sslrootcert` are the deployment's own requirement; Strongroom only
    // points out a URL that lets the connection stay in plaintext.
    const CASES: &[(&str, bool)] = &[
        ("postgres://strongroom@db.example.test/strongroom", true),
        ("postgres://strongroom@db.example.test/strongroom?sslmode=prefer", true),
        ("postgres://strongroom@db.example.test/strongroom?sslmode=disable", true),
        ("postgres://strongroom@db.example.test/strongroom?sslmode=allow", true),
        ("postgres://strongroom@db.example.test/strongroom?sslmode=require&sslmode=prefer", true),
        ("postgres://strongroom@db.example.test/strongroom?sslmode=require", false),
        ("postgres://strongroom@db.example.test/strongroom?sslmode=verify-ca", false),
        ("postgres://strongroom@db.example.test/strongroom?sslmode=VERIFY-FULL", false),
        (
            "postgres://strongroom@db.example.test/strongroom?sslmode=verify-full&sslrootcert=/rds.pem",
            false,
        ),
        ("postgres://strongroom@198.51.100.7:5432/strongroom", true),
        ("postgres://strongroom@[2001:db8::1]/strongroom", true),
        // Nothing crosses a network here, so there is nothing to report.
        ("postgres://strongroom@localhost/strongroom", false),
        ("postgres://strongroom@127.0.0.1:5432/strongroom", false),
        ("postgres://strongroom@[::1]/strongroom", false),
        ("postgres:///strongroom?host=/var/run/postgresql", false),
        ("not a url", false),
    ];
    for (url, warned) in CASES {
        let mut config =
            DatabaseConfig::new(*url, SchemaName::new("strongroom").expect("schema"), 1);
        assert_eq!(config.transport_warning().is_some(), *warned, "{url}");
        config.url = (*url).to_owned();
        assert_eq!(
            config.transport_warning().is_some_and(|warning| warning.to_string().ends_with(
                "does not require TLS: add `sslmode=verify-full` (and `sslrootcert=` for RDS)"
            )),
            *warned,
            "{url}"
        );
    }
}

#[test]
fn the_sample_copy_matches_the_deployment_sample() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../strongroom.toml");
    let Ok(deployed) = std::fs::read_to_string(root) else {
        // Packaged crate: only the copy ships, so there is nothing to compare.
        return;
    };
    assert_eq!(
        deployed, SAMPLE,
        "crates/strongroom-core/tests/fixtures/sample_strongroom.toml drifted"
    );
}

#[test]
fn sample_configuration_is_valid_once_given_a_database_url() {
    assert!(
        !SAMPLE.lines().any(|line| line.trim_start_matches(['#', ' ']).starts_with("url =")),
        "the sample must not carry credentials"
    );
    let config: Config = SAMPLE
        .replacen(
            "[database]",
            "[database]\nurl = \"postgres://strongroom@localhost/strongroom\"",
            1,
        )
        .parse()
        .expect("sample config");
    assert_eq!(config.login_limits, LoginLimits::default());
    assert_eq!(config.registration_limits, RegistrationLimits::default());
    assert_eq!(config.verification_issue_limits, VerificationIssueLimits::default());
    assert_eq!(config.verify_limits, VerifyLimits::default());
    assert_eq!(config.passwords, PasswordPolicy::default());
    assert_eq!(config.retention, RetentionConfig::default());
    assert_eq!(config.cookies, CookieConfig::default());
    assert!(config.server.listen.ip().is_loopback());
    assert_eq!(config.server.trusted_proxies.len(), 2);
    assert!(config.server.service_listen.is_none(), "no namespace, no service listener");
}

/// The sample with its commented-out settings (`# key = ...`, `# [table]`)
/// switched on, prose comments left alone.
fn uncommented(sample: &str) -> String {
    sample
        .lines()
        .map(|line| {
            let setting = line.strip_prefix("# ").filter(|rest| {
                rest.starts_with('[')
                    || rest.split_once(" = ").is_some_and(|(key, _)| {
                        !key.is_empty() && key.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
                    })
            });
            setting.unwrap_or(line)
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn the_samples_commented_namespaces_are_valid_once_enabled() {
    let enabled = uncommented(SAMPLE).replacen(
        "[database]",
        "[database]\nurl = \"postgres://strongroom@localhost/strongroom\"",
        1,
    );
    let config: Config = enabled.parse().expect("the sample's namespaces, enabled");
    let users = config.accounts.get("users").expect("users namespace");
    assert!(users.register && users.service_key_env.is_some());
    assert!(!config.accounts.get("admin").expect("admin namespace").register);
    assert!(config.server.service_listen.is_some_and(|addr| addr.ip().is_loopback()));
}

#[test]
fn global_rate_cannot_outgrow_the_identity_store() {
    const CASES: &[(&str, bool)] = &[
        // Defaults: 4 x (40 + 20 x 10) = 960 <= 4096.
        ("", true),
        // 4 x (40 + 20 x 10) = 960 > 16 x 32 = 512.
        ("identity_keys_per_shard = 32", false),
        // 4 x (40 + 20 x 10) = 960 <= 16 x 60 = 960, exactly at the limit.
        ("identity_keys_per_shard = 60", true),
        ("identity_keys_per_shard = 59", false),
        // 4 x (40 + 100 x 10) = 4160 > 4096.
        ("global_attempts = 100", false),
        // Same attempts over 10 s: 4 x (40 + 10 x 10) = 560.
        ("global_attempts = 100\nglobal_period_seconds = 10", true),
        // 4 x (40 + 20 x 50) = 4160 > 4096.
        ("identity_period_seconds = 50", false),
        // 4 x (1000 + 200) = 4800 > 4096.
        ("global_burst = 1000", false),
    ];
    for (limits, ok) in CASES {
        let result = format!("{VALID}\n[login_limits]\n{limits}\n").parse::<Config>();
        if *ok {
            assert!(result.is_ok(), "{limits}: {result:?}");
        } else {
            assert_matches!(
                result,
                Err(ConfigError::Invalid { field: "login_limits", .. }),
                "{limits}"
            );
        }
    }
}

#[test]
fn server_limits_default_and_accept_overrides() {
    let server = VALID.parse::<Config>().expect("defaults").server;
    let values = [
        server.max_connections,
        server.header_timeout_seconds,
        server.request_timeout_seconds,
        server.max_session_requests,
        server.shutdown_grace_seconds,
    ]
    .map(NonZeroU16::get);
    assert_eq!(values, [1024, 5, 30, 64, 10]);
    let listen = "listen = \"0.0.0.0:8080\"";
    let tuned: Config =
        edited(&[(listen, &format!("{listen}\nmax_connections = 16"))]).parse().expect("override");
    assert_eq!(tuned.server.max_connections.get(), 16);
    for invalid in ["max_connections = 0", "request_timeout_seconds = -1", "shutdown_grace = 1"] {
        let edits = [(listen, &*format!("{listen}\n{invalid}"))];
        assert!(edited(&edits).parse::<Config>().is_err(), "{invalid}");
    }
}

#[test]
fn admin_listener_is_loopback_unless_explicitly_opened() {
    let dir = tempfile::TempDir::new().expect("temp dir");
    let listen = "listen = \"0.0.0.0:8080\"";
    let cases: &[(&str, Option<&str>, Option<&str>)] = &[
        ("", None, Some("127.0.0.1:8081")),
        ("", Some("[::1]:9000"), Some("[::1]:9000")),
        ("", Some("0.0.0.0:9000"), None),
        ("", Some("localhost:8081"), None),
        ("", Some(""), None),
        ("admin_listen = \"10.0.0.5:8081\"", None, None),
        (
            "admin_listen = \"10.0.0.5:8081\"\nadmin_allow_remote = true",
            None,
            Some("10.0.0.5:8081"),
        ),
        ("admin_allow_remote = true", Some("0.0.0.0:9000"), Some("0.0.0.0:9000")),
        ("admin_listen = \"0.0.0.0:8080\"\nadmin_allow_remote = true", None, None),
    ];
    for (index, (extra, env, expected)) in cases.iter().enumerate() {
        let contents = edited(&[(listen, &format!("{listen}\n{extra}"))]);
        let path = file(&dir, &format!("{index}.toml"), &contents, 0o600);
        let loaded =
            Config::load(&path, |key| env.filter(|_| key == ADMIN_LISTEN_ENV).map(OsString::from));
        let actual = loaded.ok().map(|loaded| loaded.config.server.admin_listen);
        let expected = expected.map(|addr| addr.parse::<SocketAddr>().expect("socket address"));
        assert_eq!(actual, expected, "{extra:?} with STRONGROOM_ADMIN_LISTEN={env:?}");
    }
}

#[test]
fn trusted_proxies_default_to_none_and_are_bounded() {
    assert_eq!(VALID.parse::<Config>().expect("defaults").server.trusted_proxies, []);
    let listen = "listen = \"0.0.0.0:8080\"";
    let with =
        |blocks: &str| edited(&[(listen, &format!("{listen}\ntrusted_proxies = [{blocks}]"))]);
    let config: Config = with("\"127.0.0.1\", \"10.0.0.0/8\"").parse().expect("blocks");
    assert_eq!(config.server.trusted_proxies.len(), 2);
    assert!(config.server.trusted_proxies[1].contains("10.9.8.7".parse().expect("ip")));
    assert!(with("\"10.0.0.1/8\"").parse::<Config>().is_err());
    let many = vec!["\"10.0.0.1\""; 65].join(",");
    assert_matches!(
        with(&many).parse::<Config>(),
        Err(ConfigError::Invalid { field: "server.trusted_proxies", .. })
    );
}

#[test]
fn login_limits_default_and_partial_overrides_are_validated() {
    let defaults: Config = VALID.parse().expect("defaults");
    assert_eq!(defaults.login_limits, LoginLimits::default());
    let config: Config =
        format!("{VALID}\n[login_limits]\nmax_in_flight = 2\n").parse().expect("partial policy");
    assert_eq!(config.login_limits.max_in_flight.get(), 2);
    assert_eq!(config.login_limits.identity_keys_per_shard.get(), 256);

    for field in [
        "max_in_flight",
        "max_body_readers",
        "client_attempts",
        "client_period_seconds",
        "client_burst",
        "client_keys_per_shard",
        "global_attempts",
        "global_period_seconds",
        "global_burst",
        "identity_period_seconds",
        "identity_burst",
        "identity_keys_per_shard",
    ] {
        for value in ["0", "-1", "65536", "1.5", "\"unlimited\""] {
            let invalid = format!("{VALID}\n[login_limits]\n{field} = {value}\n");
            assert!(invalid.parse::<Config>().is_err(), "{field} = {value}");
        }
        for value in [1, 65535] {
            // In range for the type; only the capacity rule below may object.
            let valid = format!("{VALID}\n[login_limits]\n{field} = {value}\n");
            assert_matches!(
                valid.parse::<Config>(),
                Ok(_) | Err(ConfigError::Invalid { field: "login_limits", .. }),
                "{field} = {value}"
            );
        }
    }
    assert!(format!("{VALID}\n[login_limits]\ndisabled = true\n").parse::<Config>().is_err());
    assert!(
        format!("{VALID}\n[login_limits]\nglobal_per_second = 4\n").parse::<Config>().is_err(),
        "old integer-only rate settings must not be silently reinterpreted"
    );
}

#[test]
fn the_service_listener_is_loopback_and_separate_unless_explicitly_opened() {
    let listen = "listen = \"0.0.0.0:8080\"";
    let cases: &[(&str, Option<&str>)] = &[
        ("service_listen = \"127.0.0.1:8082\"", Some("127.0.0.1:8082")),
        ("service_listen = \"[::1]:8082\"", Some("[::1]:8082")),
        ("service_listen = \"10.0.0.5:8082\"", None),
        ("service_listen = \"10.0.0.5:8082\"\nservice_allow_remote = true", Some("10.0.0.5:8082")),
        ("service_listen = \"0.0.0.0:8080\"\nservice_allow_remote = true", None),
        ("service_listen = \"127.0.0.1:8081\"", None),
        ("", None),
    ];
    for (service, expected) in cases {
        let edited = edited(&[(listen, &format!("listen = \"0.0.0.0:8080\"\n{service}"))]);
        let actual = edited.parse::<Config>().map(|config| config.server.service_listen);
        match expected {
            Some(addr) => {
                let addr = addr.parse::<SocketAddr>().expect("socket address");
                assert_eq!(actual.expect("valid service listener"), Some(addr), "{service:?}");
            }
            None if service.is_empty() => assert_eq!(actual.expect("optional"), None),
            None => assert_matches!(
                actual,
                Err(ConfigError::Invalid { field: "server.service_listen", .. }),
                "{service:?}"
            ),
        }
    }
}

#[test]
fn retention_covers_verification_links() {
    let defaults = VALID.parse::<Config>().expect("defaults").retention;
    assert_eq!(defaults, RetentionConfig::default());
    assert_eq!(defaults.tokens_days.get(), 30);
    let tuned: Config = format!("{VALID}\n[retention]\ntokens_days = 7\n").parse().expect("tuned");
    assert_eq!(tuned.retention.tokens_days.get(), 7);
    assert_eq!(tuned.retention.sessions_days.get(), 30);
    assert!(format!("{VALID}\n[retention]\ntokens_days = 0\n").parse::<Config>().is_err());
}

#[test]
fn the_daemon_sweeps_only_when_asked_and_within_bounds() {
    let defaults = VALID.parse::<Config>().expect("defaults").retention;
    assert_eq!(defaults.prune_interval(), None, "the daemon never prunes unless configured");
    assert_eq!(defaults.prune_batch.get(), 1000);
    let swept: Config =
        format!("{VALID}\n[retention]\nprune_interval_minutes = 15\nprune_batch = 500\n")
            .parse()
            .expect("sweeping");
    assert_eq!(swept.retention.prune_interval(), Some(std::time::Duration::from_mins(15)));
    assert_eq!(swept.retention.prune_batch.get(), 500);
    for (setting, field) in [
        ("prune_interval_minutes = 0", None),
        ("prune_interval_minutes = 1441", Some("retention.prune_interval_minutes")),
        ("prune_batch = 0", None),
        ("prune_batch = 10001", Some("retention.prune_batch")),
    ] {
        let error =
            format!("{VALID}\n[retention]\n{setting}\n").parse::<Config>().expect_err(setting);
        if let Some(field) = field {
            assert_matches!(error, ConfigError::Invalid { field: found, .. } if found == field, "{setting}");
        }
    }
}

const TOKEN_ACCOUNTS: &str = r#"
[accounts.users]
table = "users"
org_id = "00000000-0000-7000-8000-000000000001"
app_id = "00000000-0000-7000-8000-000000000002"
"#;

const TOKENS: &str = r#"
[tokens]
issuer = "https://auth.example.test"
signing_key_env = "STRONGROOM_TOKEN_SIGNING_KEY"

[tokens.audiences.maps]
namespaces = ["users"]
"#;

fn with_tokens(tokens: &str) -> Result<Config, ConfigError> {
    format!("{VALID}\n{TOKEN_ACCOUNTS}\n{tokens}").parse()
}

/// RFC 8037 A.1's key as PKCS#8 PEM.
const TOKEN_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\n\
    MC4CAQAwBQYDK2VwBCIEIJ1hsZ3v/VpguoRK9JLsLMREScVpezJpGXA7rAMcrn9g\n\
    -----END PRIVATE KEY-----";

#[test]
fn tokens_are_optional_and_validated_against_the_namespaces() {
    assert!(VALID.parse::<Config>().expect("config").tokens.is_none());
    let config = with_tokens(TOKENS).expect("tokens config");
    let tokens = config.tokens.expect("tokens");
    assert_eq!(tokens.issuer, "https://auth.example.test");
    assert_eq!(tokens.audiences["maps"].ttl_seconds.as_secs(), 600);
    assert_eq!(tokens.key_vars().collect::<Vec<_>>(), ["STRONGROOM_TOKEN_SIGNING_KEY"]);

    let cases: &[(&str, &str, &str)] = &[
        ("https://auth.example.test", "http://auth.example.test", "tokens.issuer"),
        ("https://auth.example.test", "https://auth.example.test/?a=1", "tokens.issuer"),
        ("https://auth.example.test", "https://u:p@auth.example.test", "tokens.issuer"),
        ("https://auth.example.test", "auth.example.test", "tokens.issuer"),
        ("STRONGROOM_TOKEN_SIGNING_KEY\"", "lower_case\"", "tokens.signing_key_env"),
        (
            "signing_key_env = \"STRONGROOM_TOKEN_SIGNING_KEY\"",
            "signing_key_env = \"STRONGROOM_TOKEN_SIGNING_KEY\"\n\
             previous_key_env = \"STRONGROOM_TOKEN_SIGNING_KEY\"",
            "tokens.previous_key_env",
        ),
        ("[tokens.audiences.maps]", "[tokens.audiences.Maps]", "tokens.audiences"),
        ("namespaces = [\"users\"]", "namespaces = []", "tokens.audiences.namespaces"),
        ("namespaces = [\"users\"]", "namespaces = [\"admin\"]", "tokens.audiences.namespaces"),
        (
            "namespaces = [\"users\"]",
            "namespaces = [\"users\", \"users\"]",
            "tokens.audiences.namespaces",
        ),
    ];
    for (from, to, field) in cases {
        let error = with_tokens(&TOKENS.replacen(from, to, 1)).expect_err(to);
        assert_matches!(error, ConfigError::Invalid { field: found, .. } if found == *field, "{to}");
    }
    for issuer in ["http://127.0.0.1:9294", "urn:example:kernel", "tag:example.test,2026:kernel"] {
        let doc = TOKENS.replacen("https://auth.example.test", issuer, 1);
        assert_eq!(with_tokens(&doc).expect(issuer).tokens.expect("tokens").issuer, issuer);
    }
    for issuer in ["urn:", "URN:example", "urn:with space", ":nothing", "1urn:x"] {
        let doc = TOKENS.replacen("https://auth.example.test", issuer, 1);
        assert_matches!(
            with_tokens(&doc),
            Err(ConfigError::Invalid { field: "tokens.issuer", .. }),
            "{issuer}"
        );
    }
    for ttl in ["59", "3601"] {
        let doc = format!("{TOKENS}ttl_seconds = {ttl}\n");
        assert_matches!(with_tokens(&doc), Err(ConfigError::Parse { .. }), "{ttl}");
    }
    // Tokens need a named namespace: the unscoped routes cannot mint.
    let unscoped: Result<Config, _> = format!("{VALID}\n{TOKENS}").parse();
    assert_matches!(
        unscoped,
        Err(ConfigError::Invalid { field: "tokens.audiences.namespaces", .. })
    );
}

#[test]
fn token_keys_come_from_the_environment_and_never_into_errors() {
    let tokens = with_tokens(TOKENS).expect("config").tokens.expect("tokens");
    let missing = tokens.keys(|_| None).expect_err("missing key");
    assert_matches!(&missing, ConfigError::TokenKey { variable, reason: "is not set" } if variable == "STRONGROOM_TOKEN_SIGNING_KEY");
    let garbage = tokens.keys(|_| Some("secret-not-a-key".into())).expect_err("garbage");
    assert!(!garbage.to_string().contains("secret-not-a-key"), "{garbage}");
    let keys = tokens.keys(|_| Some(TOKEN_KEY_PEM.into())).expect("PEM key");
    assert!(keys.jwks_json().contains("kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"));

    let rotating = with_tokens(&TOKENS.replacen(
        "signing_key_env = \"STRONGROOM_TOKEN_SIGNING_KEY\"",
        "signing_key_env = \"STRONGROOM_TOKEN_SIGNING_KEY\"\nprevious_key_env = \"STRONGROOM_TOKEN_PREVIOUS_KEY\"",
        1,
    ))
    .expect("config")
    .tokens
    .expect("tokens");
    let same = rotating.keys(|_| Some(TOKEN_KEY_PEM.into())).expect_err("same key twice");
    assert_matches!(
        same,
        ConfigError::TokenKey { reason: "holds the same key as `signing_key_env`", .. }
    );
}

#[test]
fn environment_supplies_the_legacy_hmac_pepper() {
    let dir = tempfile::TempDir::new().expect("temp dir");
    let config = file(&dir, "strongroom.toml", VALID, 0o600);
    let pepper = "file-pepper-0123456789-abcdefghijklmnop";
    let secret = file(&dir, "pepper", &format!("{pepper}\n"), 0o600);
    let loaded = |pairs: &[(&str, &OsStr)]| {
        Config::load(&config, |key| {
            pairs.iter().find(|(name, _)| *name == key).map(|(_, value)| value.to_os_string())
        })
    };
    let none = loaded(&[]).expect("no pepper is fine");
    assert!(none.config.legacy_hmac_pepper.is_none());

    let from_env = loaded(&[(LEGACY_HMAC_PEPPER_ENV, OsStr::new(pepper))]).expect("env pepper");
    assert_eq!(from_env.config.legacy_hmac_pepper.expect("set").bytes(), pepper.as_bytes());
    // The file's trailing newline is not part of the pepper.
    let from_file =
        loaded(&[(LEGACY_HMAC_PEPPER_FILE_ENV, secret.as_os_str())]).expect("file pepper");
    let from_file = from_file.config.legacy_hmac_pepper.expect("set");
    assert_eq!(from_file.bytes(), pepper.as_bytes());
    assert_eq!(format!("{from_file:?}"), "LegacyPepper(<redacted>)");

    let both = loaded(&[
        (LEGACY_HMAC_PEPPER_ENV, OsStr::new(pepper)),
        (LEGACY_HMAC_PEPPER_FILE_ENV, secret.as_os_str()),
    ]);
    assert_matches!(both, Err(ConfigError::Invalid { field: LEGACY_HMAC_PEPPER_FILE_ENV, .. }));
    let short = loaded(&[(LEGACY_HMAC_PEPPER_ENV, OsStr::new("too-short"))]);
    assert_matches!(short, Err(ConfigError::Invalid { field: LEGACY_HMAC_PEPPER_ENV, .. }));
    #[cfg(unix)]
    {
        let shared = file(&dir, "shared-pepper", pepper, 0o644);
        let refused = loaded(&[(LEGACY_HMAC_PEPPER_FILE_ENV, shared.as_os_str())]);
        assert_matches!(refused, Err(ConfigError::File { path, .. }) if path == shared);
    }
}

#[test]
fn oidc_oauth_profiles_use_fixed_endpoints_and_scopes() {
    let dir = tempfile::TempDir::new().expect("temp dir");
    let secret = dir.path().join("client-secret");
    std::fs::write(&secret, "fixture\n").expect("secret");
    for (profile, scope) in [("github", "read:user"), ("discord", "identify")] {
        let config = format!(
            r#"{VALID}
[[oidc.providers]]
name = "social"
oauth_profile = "{profile}"
[oidc.providers.authorization_code]
client_id = "client"
client_secret_file = '{}'
redirect_uri = "https://app.example/social"
scopes = ["{scope}"]
"#,
            secret.display()
        );
        config.parse::<Config>().expect("profile");
        assert!(config.replace(scope, "openid").parse::<Config>().is_err());
        assert!(
            format!("{config}\ntoken_endpoint = \"https://other.example/token\"")
                .parse::<Config>()
                .is_err()
        );
    }
}

#[test]
fn managed_oidc_entra_requires_tenants_and_object_id_scope() {
    let dir = tempfile::TempDir::new().expect("temp dir");
    let secret = dir.path().join("client-secret");
    std::fs::write(&secret, "fixture\n").expect("secret");
    let config = format!(
        r#"{VALID}
[[oidc.providers]]
name = "entra"
issuer_template = "https://login.microsoftonline.com/{{tenantid}}/v2.0"
allowed_tenants = ["12345678-1234-1234-1234-123456789012"]
audiences = ["client"]
algorithms = ["RS256"]
jwks_uri = "https://login.microsoftonline.com/common/discovery/v2.0/keys"
[oidc.providers.authorization_code]
client_id = "client"
client_secret_file = '{}'
redirect_uri = "https://app.example/entra"
scopes = ["openid", "profile"]
"#,
        secret.display()
    );
    config.parse::<Config>().expect("managed Entra");
    assert!(config.replace(", \"profile\"", "").parse::<Config>().is_err());
    assert!(
        config.replace("\"12345678-1234-1234-1234-123456789012\"", "").parse::<Config>().is_err()
    );
}

#[test]
fn oidc_providers_need_https_key_sources_and_a_bounded_policy() {
    let provider = |body: &str| format!("{VALID}\n[[oidc.providers]]\n{body}\n");
    let base = r#"name = "corp"
audiences = ["client"]
algorithms = ["ES256"]"#;
    let with = |extra: &str| provider(&format!("{base}\n{extra}"));
    let ok =
        with("issuer = \"https://id.example.test\"\njwks_uri = \"https://id.example.test/keys\"");
    let config: Config = ok.parse().expect("https issuer and JWKS");
    assert_eq!(config.oidc.providers.len(), 1);
    with("issuer = \"https://id.example.test\"").parse::<Config>().expect("discovery only");
    for (extra, case) in [
        (
            "issuer = \"https://id.example.test\"\njwks_uri = \"http://id.example.test/keys\"",
            "http jwks_uri",
        ),
        (
            "issuer = \"https://id.example.test\"\njwks_uri = \"HTTP://id.example.test/keys\"",
            "upper-case http",
        ),
        ("issuer = \"http://id.example.test\"", "http issuer"),
        (
            "issuer = \"https://id.example.test\"\njwks_uri = \"https://u:p@id.example.test/keys\"",
            "userinfo",
        ),
        (
            "issuer = \"https://id.example.test\"\njwks_uri = \"https://id.example.test/keys?x=1\"",
            "query",
        ),
        (
            "issuer = \"https://id.example.test\"\njwks_uri = \"https://id.example.test/keys#k\"",
            "fragment",
        ),
        (
            "issuer = \"https://id.example.test\"\njwks_uri = \"file:///etc/keys.json\"",
            "file scheme",
        ),
        ("issuer = \"https://id.example.test|x\"", "separator in issuer"),
        (
            "issuer = \"https://id.example.test\"\njwks_uri = \"https://id.example.test/k\"\njwks_file = \"/k.json\"",
            "two key sources",
        ),
        ("issuer = \"https://id.example.test\"\nclock_skew_seconds = 121", "clock skew"),
        (
            "issuer_template = \"https://evil.example/{tenantid}/v2.0\"\njwks_uri = \"https://k.example/keys\"",
            "foreign template",
        ),
        (
            "issuer_template = \"https://login.microsoftonline.com/{tenantid}/v2.0\"",
            "template without keys",
        ),
        (
            "issuer = \"https://id.example.test\"\nallowed_tenants = [\"12345678-1234-1234-1234-123456789012\"]",
            "tenants without a template",
        ),
    ] {
        let error = with(extra).parse::<Config>().expect_err(case);
        assert!(error.to_string().contains("oidc.providers"), "{case}: {error}");
    }
    let duplicate = format!(
        "{}\n[[oidc.providers]]\n{base}\nissuer = \"https://other.example.test\"\n",
        with("issuer = \"https://id.example.test\"")
    );
    assert!(duplicate.parse::<Config>().is_err(), "duplicate provider name");
    let tenants = with(
        "issuer_template = \"https://login.microsoftonline.com/{tenantid}/v2.0\"\n\
         jwks_uri = \"https://login.microsoftonline.com/common/discovery/v2.0/keys\"",
    );
    tenants.parse::<Config>().expect("Entra template with a pinned key source");
}
