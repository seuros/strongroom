use super::*;
use std::assert_matches;
use std::path::Path;

use usage_rs::test::{self as harness, Outcome};

#[test]
fn public_daemon_accepts_only_its_own_flags() {
    let parse = |argv: &[&str]| {
        let words = harness::argv(argv.iter().copied());
        harness::parse(Public::spec(), &words.words(), Public::parse_from)
    };
    let served = parse(&[]).expect("no arguments serve");
    assert!(!served.migrate);
    assert!(parse(&["--migrate"]).expect("dev migrate").migrate);
    assert_eq!(
        parse(&["--config", "/etc/a.toml"]).expect("path").config,
        PathBuf::from("/etc/a.toml")
    );
    for argv in [&["serve"][..], &["--bogus"], &["--migrate", "--migrate"], &["-x"]] {
        assert!(parse(argv).is_err(), "{argv:?} must be refused");
    }
}

#[test]
fn help_and_version_never_reach_the_server() {
    for argv in [&["--help"][..], &["-h"], &["--version"], &["-V"]] {
        let words = harness::argv(argv.iter().copied());
        let outcome = harness::outcome(Public::spec(), &words.words(), Public::parse_from);
        assert_matches!(outcome, Outcome::Help { .. } | Outcome::Version { .. }, "{argv:?}");
    }
}

#[test]
fn admin_commands_are_explicit() {
    let parse = |argv: &[&str]| {
        let words = harness::argv(argv.iter().copied());
        harness::parse(Admin::spec(), &words.words(), Admin::parse_from)
    };
    assert_matches!(parse(&["migrate"]).expect("migrate").command, AdminCommand::Migrate(_));
    assert_matches!(
        parse(&["provision", "input.toml"]).expect("preview").command,
        AdminCommand::Provision(Provision { apply: false, .. })
    );
    assert_matches!(
        parse(&["--config", "c.toml", "provision", "input.toml", "--apply"])
            .expect("apply")
            .command,
        AdminCommand::Provision(Provision { apply: true, .. })
    );
    assert_matches!(
        parse(&["replace-password", "input.toml"]).expect("replacement preview").command,
        AdminCommand::ReplacePassword(ReplacePassword { apply: false, document })
            if document == Path::new("input.toml")
    );
    assert_matches!(
        parse(&["--config", "c.toml", "replace-password", "input.toml", "--apply"])
            .expect("replacement apply")
            .command,
        AdminCommand::ReplacePassword(ReplacePassword { apply: true, .. })
    );
    assert_matches!(
        parse(&["prune"]).expect("prune").command,
        AdminCommand::Prune(Prune { limit: 10_000 })
    );
    assert_matches!(
        parse(&["prune", "--limit", "25"]).expect("bounded prune").command,
        AdminCommand::Prune(Prune { limit: 25 })
    );
    let added = parse(&[
        "delegation-client",
        "add",
        "--namespace",
        "users",
        "--name",
        "Claude",
        "--redirect-uri",
        "https://claude.ai/api/mcp/auth_callback",
        "--redirect-uri",
        "http://127.0.0.1/callback",
    ])
    .expect("add a client");
    assert_matches!(
        added.command,
        AdminCommand::DelegationClient(DelegationClient {
            command: DelegationClientCommand::Add(DelegationClientAdd { namespace, name, redirect_uri })
        }) if namespace == "users" && name == "Claude" && redirect_uri.len() == 2
    );
    assert_matches!(
        parse(&["delegation-client", "list", "--namespace", "users"]).expect("list").command,
        AdminCommand::DelegationClient(DelegationClient {
            command: DelegationClientCommand::List(DelegationClientList { .. })
        })
    );
    assert_matches!(
        parse(&["delegation-client", "remove", "--namespace", "users", "0190-x"]).expect("remove").command,
        AdminCommand::DelegationClient(DelegationClient {
            command: DelegationClientCommand::Remove(DelegationClientRemove { client_id, .. })
        }) if client_id == "0190-x"
    );
    for argv in [
        &[][..],
        &["serve"],
        &["delegation-client"],
        &["delegation-client", "add", "--namespace", "users"],
        &["delegation-client", "list"],
        &["delegation-client", "remove", "--namespace", "users"],
        &["delegation-client", "remove", "--namespace", "users", "a", "b"],
        &["delegation-client", "retire", "--namespace", "users", "a"],
        &["migrate", "extra"],
        &["provision"],
        &["provision", "--apply"],
        &["provision", "input.toml", "--unknown"],
        &["provision", "input.toml", "--apply", "--apply"],
        &["replace-password"],
        &["replace-password", "--apply"],
        &["replace-password", "input.toml", "--unknown"],
        &["replace-password", "input.toml", "--apply", "--apply"],
        &["replace-password", "a.toml", "b.toml"],
        &["replace_password", "input.toml"],
        &["prune", "extra"],
        &["prune", "--limit"],
        &["prune", "--limit", "many"],
    ] {
        assert!(parse(argv).is_err(), "{argv:?} must be refused");
    }
}

#[test]
fn factors_commands_name_a_namespace_and_user_and_preview_by_default() {
    let parse = |argv: &[&str]| {
        let words = harness::argv(argv.iter().copied());
        harness::parse(Admin::spec(), &words.words(), Admin::parse_from)
    };
    let member = ["--namespace", "users", "--user", "0190-u"];
    let with = |head: &[&'static str], tail: &[&'static str]| -> Vec<&'static str> {
        head.iter().chain(&member).chain(tail).copied().collect()
    };
    assert_matches!(
        parse(&with(&["factors", "list"], &[])).expect("list").command,
        AdminCommand::Factors(Factors {
            command: FactorsCommand::List(FactorsList { namespace, user })
        }) if namespace == "users" && user == "0190-u"
    );
    assert_matches!(
        parse(&with(&["factors", "reset-mfa"], &[])).expect("reset preview").command,
        AdminCommand::Factors(Factors {
            command: FactorsCommand::ResetMfa(FactorsResetMfa { apply: false, .. })
        })
    );
    assert_matches!(
        parse(&with(&["--config", "c.toml", "factors", "reset-mfa", "--apply"], &[]))
            .expect("reset apply")
            .command,
        AdminCommand::Factors(Factors {
            command: FactorsCommand::ResetMfa(FactorsResetMfa { apply: true, .. })
        })
    );
    assert_matches!(
        parse(&with(&["factors", "revoke"], &["--credential", "0190-c"]))
            .expect("revoke preview")
            .command,
        AdminCommand::Factors(Factors {
            command: FactorsCommand::Revoke(FactorsRevoke { credential, apply: false, .. })
        }) if credential == "0190-c"
    );
    assert_matches!(
        parse(&with(&["factors", "revoke"], &["--credential", "0190-c", "--apply"]))
            .expect("revoke apply")
            .command,
        AdminCommand::Factors(Factors {
            command: FactorsCommand::Revoke(FactorsRevoke { apply: true, .. })
        })
    );
    for argv in [
        &["factors"][..],
        &["factors", "list", "--namespace", "users"],
        &["factors", "list", "--user", "0190-u"],
        &["factors", "list", "--namespace", "users", "--user", "0190-u", "--apply"],
        &["factors", "list", "--namespace", "users", "--user", "a", "--user", "b"],
        &["factors", "reset-mfa", "--namespace", "users"],
        &["factors", "reset-mfa", "--namespace", "users", "--user", "u", "--apply", "--apply"],
        &["factors", "reset_mfa", "--namespace", "users", "--user", "u"],
        &["factors", "revoke", "--namespace", "users", "--user", "u"],
        &["factors", "revoke", "--namespace", "users", "--user", "u", "c"],
        &["factors", "remove", "--namespace", "users", "--user", "u", "--credential", "c"],
    ] {
        assert!(parse(argv).is_err(), "{argv:?} must be refused");
    }
}

#[test]
fn specs_are_coherent() {
    for spec in [Public::to_kdl(), Admin::to_kdl()] {
        assert!(spec.contains("bin "), "{spec}");
    }
}
