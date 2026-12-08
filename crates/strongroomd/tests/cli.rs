//! The real binaries reject unknown arguments and answer `--help`/`--version`
//! without reading configuration, touching a database or binding a port.

use std::process::{Command, Output};

fn run(bin: &str, args: &[&str]) -> Output {
    Command::new(bin)
        .args(args)
        // Anything that got past argument parsing would fail loudly on these.
        .env("STRONGROOM_CONFIG", "/nonexistent/strongroom.toml")
        .env("STRONGROOM_DATABASE_URL", "postgres://nobody@127.0.0.1:9/none")
        .env("RUST_LOG", "off")
        .output()
        .expect("launch binary")
}

#[test]
fn help_and_version_exit_cleanly_before_any_side_effect() {
    let public = env!("CARGO_BIN_EXE_strongroomd");
    let admin = env!("CARGO_BIN_EXE_strongroom-admin");
    for (bin, args, needle) in [
        (public, &["--help"][..], "--migrate"),
        (public, &["-h"], "Usage"),
        (public, &["--version"], env!("CARGO_PKG_VERSION")),
        (admin, &["--help"], "provision"),
        (admin, &["migrate", "--help"], "schema-owner"),
        (admin, &["--help"], "replace-password"),
        (admin, &["replace-password", "--help"], "--apply"),
        (admin, &["--help"], "delegation-client"),
        (admin, &["delegation-client", "add", "--help"], "--redirect-uri"),
        (admin, &["delegation-client", "remove", "--help"], "retirement sweep"),
        (admin, &["--help"], "factors"),
        (admin, &["factors", "--help"], "reset-mfa"),
        (admin, &["factors", "reset-mfa", "--help"], "--apply"),
        (admin, &["factors", "revoke", "--help"], "--credential"),
        (admin, &["--version"], env!("CARGO_PKG_VERSION")),
    ] {
        let output = run(bin, args);
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "{args:?}: {output:?}");
        assert!(stdout.contains(needle), "{args:?}: {stdout}");
    }
}

#[test]
fn unknown_arguments_are_refused_with_status_2() {
    let public = env!("CARGO_BIN_EXE_strongroomd");
    let admin = env!("CARGO_BIN_EXE_strongroom-admin");
    for (bin, args) in [
        (public, &["--bogus"][..]),
        (public, &["serve"]),
        (admin, &[]),
        (admin, &["serve"]),
        (admin, &["provision"]),
        (admin, &["replace-password"]),
        (admin, &["replace-password", "input.toml", "--bogus"]),
        (admin, &["delegation-client"]),
        (admin, &["delegation-client", "add", "--namespace", "users"]),
        (admin, &["factors"]),
        (admin, &["factors", "revoke", "--namespace", "users", "--user", "u"]),
    ] {
        let output = run(bin, args);
        assert_eq!(output.status.code(), Some(2), "{bin} {args:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
    }
}
