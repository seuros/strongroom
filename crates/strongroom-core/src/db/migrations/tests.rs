use super::*;

#[test]
fn session_secret_upgrade_uses_only_the_configured_schema() {
    let sql = SESSION_SECRETS_SQL.replace(SCHEMA_PLACEHOLDER, "another_project");
    assert!(!sql.contains("{{"));
    assert!(!sql.contains("strongroom."));
    assert_eq!(
        sql.matches("another_project.").count(),
        SESSION_SECRETS_SQL.matches("{{schema}}.").count()
    );
    for name in ["sessions", "events", "session_context", "rotate_session", "revoke_session"] {
        assert!(sql.contains(&format!("another_project.{name}")));
    }
}

#[test]
fn upgrade_registry_matches_the_supported_history() {
    assert!(UPGRADES.iter().map(|(version, _)| *version).eq(2..=LATEST_VERSION));
    let history: Vec<i64> = (1..=LATEST_VERSION).collect();
    assert_eq!(validate_versions(&history).expect("current"), LATEST_VERSION);
}

/// The served version is this constant alone: no second copy can drift from it.
#[test]
fn the_latest_version_is_the_newest_migration_file() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/migrations");
    let newest = std::fs::read_dir(dir)
        .expect("migrations directory")
        .map(|entry| entry.expect("entry").file_name().into_string().expect("utf-8 name"))
        .filter_map(|name| name.split_once('_').and_then(|(number, _)| number.parse::<i64>().ok()))
        .max();
    assert_eq!(newest, Some(LATEST_VERSION), "bump LATEST_VERSION with each migration");
}

#[test]
fn renders_every_placeholder_into_the_target_schema() {
    let schema = SchemaName::new("tenant_a").expect("valid schema");
    let sql = render_schema(&schema);
    assert!(!sql.contains("{{"), "unrendered placeholder left behind");
    // Every schema-qualified name must point at the configured schema, never at a
    // hardcoded default.
    assert!(!sql.contains("strongroom."), "hardcoded schema reference");
    assert!(sql.starts_with("CREATE SCHEMA tenant_a;"));
    assert_eq!(
        sql.matches("tenant_a.").count(),
        INIT_SCHEMA_SQL.matches("{{schema}}.").count(),
        "qualified references must map one-to-one",
    );
}

#[test]
fn migration_history_must_be_supported_and_contiguous() {
    // A history reaching past this build is a newer deployment's schema.
    let newer: Vec<i64> = (1..=LATEST_VERSION + 1).collect();
    for versions in [&[][..], &[0], &[2], &[1, 3], &newer, &[1, 1], &[-1, 1]] {
        assert!(validate_versions(versions).is_err(), "{versions:?}");
    }
    for latest in 1..=LATEST_VERSION {
        let history: Vec<i64> = (1..=latest).collect();
        assert_eq!(validate_versions(&history).expect("supported history"), latest);
    }
}

#[test]
fn provisioning_upgrade_is_scoped_and_not_publicly_executable() {
    let sql = PROVISIONING_SQL.replace(SCHEMA_PLACEHOLDER, "another_project");
    assert!(!sql.contains("{{"));
    assert!(!sql.contains("strongroom."));
    assert!(sql.contains("another_project.provisioning_bindings"));
    assert!(sql.contains("another_project.provision_password_identity"));
    assert!(sql.contains("REVOKE ALL ON FUNCTION"));
    assert!(sql.contains("FROM PUBLIC"));
}

#[test]
fn password_replacement_upgrade_is_scoped_private_and_locks_in_login_order() {
    let sql = PASSWORD_REPLACEMENT_SQL.replace(SCHEMA_PLACEHOLDER, "another_project");
    assert!(!sql.contains("{{"));
    assert!(!sql.contains("strongroom."));
    for name in [
        "another_project.replace_provisioned_password",
        "another_project.provisioning_bindings",
        "another_project.users",
        "another_project.credentials",
        "another_project.events",
    ] {
        assert!(sql.contains(name), "{name}");
    }
    assert!(sql.contains("REVOKE ALL ON FUNCTION"));
    assert!(sql.contains("FROM PUBLIC"));
    // The import's advisory key, so an import and a replacement of one binding
    // serialize instead of the replacement missing an in-flight receipt.
    let key = "jsonb_build_array('strongroom:provision:v1', p_org, p_app, p_source, p_external)";
    assert!(PROVISIONING_SQL.contains(key) && sql.contains(key));
    // The user row first, alone, then the credential: login_context's order.
    let user = sql.find("FOR UPDATE OF u;").expect("user lock");
    let credential = sql.find("FOR UPDATE OF c;").expect("credential lock");
    assert!(user < credential);
    assert!(SESSION_BINDING_SQL.contains("FOR UPDATE OF u;\nIF NOT FOUND"));
}

#[test]
fn login_app_lock_upgrade_is_scoped_and_preserves_scope_serialization() {
    let sql = LOGIN_APP_LOCK_SQL.replace(SCHEMA_PLACEHOLDER, "another_project");
    assert!(!sql.contains("{{"));
    assert!(!sql.contains("strongroom."));
    assert!(sql.contains("another_project.login_context"));
    assert!(sql.contains("FOR UPDATE OF u;"));
    assert!(sql.contains("FOR UPDATE OF i, u, a, ag, c\nFOR SHARE OF app;"));
}

#[test]
fn login_hardening_upgrade_is_scoped_and_minimizes_login_locks() {
    let sql = LOGIN_HARDENING_SQL.replace(SCHEMA_PLACEHOLDER, "another_project");
    assert!(!sql.contains("{{"));
    assert!(!sql.contains("strongroom."));
    assert!(sql.contains("another_project.login_context"));
    assert!(sql.contains("another_project.login_snapshot"));
    assert!(sql.contains("another_project.identities"));
    assert!(sql.contains("FOR UPDATE OF u;"));
    assert!(sql.contains("FOR UPDATE OF u, c\nFOR SHARE OF i, a, ag, app;"));
    assert!(sql.contains("identities_email_canonical"));
}

#[test]
fn session_binding_upgrade_is_scoped_and_keeps_both_credential_selections_identical() {
    let sql = SESSION_BINDING_SQL.replace(SCHEMA_PLACEHOLDER, "another_project");
    assert!(!sql.contains("{{"));
    assert!(!sql.contains("strongroom."));
    for name in [
        "another_project.sessions",
        "another_project.session_context",
        "another_project.rotate_session",
        "another_project.revoke_session",
        "another_project.revoke_session_family",
        "another_project.login_snapshot",
        "another_project.login_context",
    ] {
        assert!(sql.contains(name), "{name}");
    }
    // The locked context must still select exactly the credential the lock-free
    // snapshot did, so a login cannot verify one record and issue against another.
    let selection = "    SELECT candidate.id
    FROM another_project.credentials candidate
    WHERE candidate.user_id = u.id AND candidate.kind = 'password'
      AND (candidate.identity_id = i.id OR candidate.identity_id IS NULL)
    ORDER BY (candidate.identity_id IS NOT NULL) DESC,
             (candidate.state = 'Active') DESC,
             candidate.updated_at DESC, candidate.id DESC
    LIMIT 1";
    assert_eq!(sql.matches(selection).count(), 2, "snapshot and locked selection must match");
    // The old three-argument rotation must be gone, not merely shadowed.
    assert!(sql.contains("DROP FUNCTION another_project.rotate_session(bytea, bytea, bigint);"));
    assert!(sql.contains("FOR UPDATE OF u, c\nFOR SHARE OF i, a, ag, app;"));
    // The inventory index must match the query login runs character for character.
    assert!(sql.contains("secret_hash ~ '^\\$2[aby]\\$[0-9]{2}\\$'"));
    assert!(sql.contains("(((substring(secret_hash from 5 for 2))::int) DESC)"));
}

#[test]
fn credential_upgrade_uses_the_configured_schema() {
    let sql = PASSWORD_CREDENTIALS_SQL.replace(SCHEMA_PLACEHOLDER, "another_project");
    assert!(!sql.contains("{{"));
    assert!(!sql.contains("strongroom."));
    assert!(sql.contains("another_project.login_context"));
}

#[test]
fn session_upgrade_uses_only_the_configured_schema() {
    let schema = SchemaName::new("another_project").expect("schema");
    let sql = SESSION_ACCESS_SQL.replace(SCHEMA_PLACEHOLDER, schema.as_str());
    assert!(!sql.contains("{{"));
    assert!(!sql.contains("strongroom."));
    assert!(sql.contains("another_project.session_context"));
    assert!(sql.contains("another_project.rotate_session"));
}

#[test]
fn registration_upgrade_is_scoped_keeps_strict_entry_points_and_one_feed_type_list() {
    let sql = REGISTRATION_SQL.replace(SCHEMA_PLACEHOLDER, "another_project");
    assert!(!sql.contains("{{"));
    // The one `strongroom.` is the trigger's setting name, never a schema.
    assert!(!sql.replace("strongroom.notify_apps", "").contains("strongroom."));
    for name in [
        "another_project.tokens",
        "another_project.registration_bindings",
        "another_project.events",
        "another_project.identity_admitted",
        "another_project.session_context",
        "another_project.rotate_session",
        "another_project.revoke_session_family",
        "another_project.register_password_identity",
        "another_project.issue_verification_token",
        "another_project.consume_verification_token",
        "another_project.cancel_registration",
        "another_project.notify_event",
    ] {
        assert!(sql.contains(name), "{name}");
    }
    // A raw token is never stored: only its digest has a column.
    assert!(sql.contains("DROP COLUMN secret_hash"));
    assert!(sql.contains("tokens_token_digest_size CHECK (octet_length(token_digest) = 32)"));
    // Login's order everywhere: the user alone, then the identity, then any
    // token or session. A function that locks the identity first deadlocks
    // against a login holding the user.
    for function in [
        "CREATE FUNCTION another_project.issue_verification_token(",
        "CREATE FUNCTION another_project.consume_verification_token(",
        "CREATE FUNCTION another_project.cancel_registration(",
    ] {
        let body = &sql[sql.find(function).expect("function")..];
        let body = &body[..body.find("\n$$;").expect("end of function")];
        let user = body.find("FOR UPDATE OF u;").expect("user lock");
        let identity = body.find("FOR UPDATE OF i;").expect("identity lock");
        assert!(user < identity, "{function}");
        for later in
            ["FOR UPDATE OF t;", "FOR UPDATE OF s NOWAIT;", "INSERT INTO another_project.tokens"]
        {
            if let Some(at) = body.find(later) {
                assert!(identity < at, "{function}: {later}");
            }
        }
    }
    // Notifying is opt-in per connection: the trigger reads the setting.
    assert!(sql.contains("current_setting('strongroom.notify_apps', true)"));
    // Owner operations stay private after being redefined, and so do the new
    // principal-changing ones.
    assert_eq!(sql.matches("FROM PUBLIC;").count(), 6);
    for function in [
        "register_password_identity",
        "issue_verification_token",
        "consume_verification_token",
        "cancel_registration",
    ] {
        assert!(sql.contains(&format!("REVOKE ALL ON FUNCTION another_project.{function}(")));
    }
}

#[test]
fn recovery_upgrade_is_private_locks_in_login_order_and_never_waits_on_other_sessions() {
    let sql = RECOVERY_SQL.replace(SCHEMA_PLACEHOLDER, "another_project");
    assert!(!sql.contains("{{"));
    assert!(!sql.replace("strongroom.notify_apps", "").contains("strongroom."));
    for name in [
        "another_project.events_feed_idx",
        "another_project.notify_event",
        "another_project.password_credential",
        "another_project.issue_recovery_token",
        "another_project.complete_recovery",
        "another_project.change_password",
        "another_project.identity_admitted",
    ] {
        assert!(sql.contains(name), "{name}");
    }
    // The credential a recovery replaces is the one a login verifies.
    let squeeze = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
    let login = SESSION_BINDING_SQL.replace(SCHEMA_PLACEHOLDER, "another_project");
    let selection = &login[login.find("SELECT candidate.id").expect("login selection")..];
    let selection = selection[..selection.find("LIMIT 1").expect("limit") + 7]
        .replace("= u.id", "= p_user")
        .replace("= i.id", "= p_identity");
    assert!(squeeze(&sql).contains(&squeeze(&selection)), "password_credential drifted from login");
    // The user alone, then the identity, then the namespace's access rows and
    // the credential: every lock that waits comes in that order, before any
    // write. Sessions are never waited on (a rotation holding one is about to
    // want the user row): the caller's own row NOWAIT, every other SKIP LOCKED.
    assert!(!sql.contains("FOR UPDATE OF s;"), "a session lock that waits");
    for (function, waits, skips) in [
        ("issue_recovery_token(", &["FOR SHARE OF a, app, ag, c;"][..], &[][..]),
        (
            "complete_recovery(",
            &["FOR SHARE OF a, app, ag;", "FOR UPDATE OF c;"][..],
            &["FOR UPDATE OF s SKIP LOCKED"][..],
        ),
        (
            "change_password(",
            &["FOR SHARE OF a, app, ag;", "FOR UPDATE OF c;"][..],
            &["FOR UPDATE OF s NOWAIT;", "FOR UPDATE OF s SKIP LOCKED"][..],
        ),
        ("replace_provisioned_password(", &["FOR UPDATE OF c;"][..], &[][..]),
    ] {
        let body =
            &sql[sql.find(&format!("FUNCTION another_project.{function}")).expect("function")..];
        let body = &body[..body.find("\n$$;").expect("end of function")];
        let user = body.find("FOR UPDATE OF u;").expect("user lock");
        // The replacement finds its identity through the receipt: no lock of
        // its own, only the credential after the user.
        let mut previous = if function == "replace_provisioned_password(" {
            user
        } else {
            let identity = body.find("FOR UPDATE OF i;").expect("identity lock");
            assert!(user < identity, "{function}");
            identity
        };
        for step in waits {
            let at = body.find(step).unwrap_or_else(|| panic!("{function}: {step}"));
            assert!(previous < at, "{function}: {step}");
            previous = at;
        }
        for step in skips {
            let at = body.find(step).unwrap_or_else(|| panic!("{function}: {step}"));
            assert!(previous < at, "{function}: {step} before the waiting locks");
        }
        for write in [
            "UPDATE another_project.tokens",
            "INSERT INTO another_project.tokens",
            "UPDATE another_project.sessions",
            "UPDATE another_project.credentials",
        ] {
            if let Some(at) = body.find(write) {
                assert!(previous < at, "{function}: {write} before its locks");
            }
        }
    }
    assert_eq!(sql.matches("NOWAIT").count(), 1, "only the caller's own session");
    // Every path that sets a password revokes recovery links but the change:
    // a password or a session may be someone else's, a mailbox is not.
    for function in ["complete_recovery(", "replace_provisioned_password("] {
        let body =
            &sql[sql.find(&format!("FUNCTION another_project.{function}")).expect("function")..];
        let body = &body[..body.find("\n$$;").expect("end of function")];
        assert!(body.contains("t.kind = 'recovery' AND t.state = 'Issued'"), "{function}");
    }
    let change = &sql[sql.find("FUNCTION another_project.change_password(").expect("change")..];
    let change = &change[..change.find("\n$$;").expect("end of function")];
    assert!(!change.contains("another_project.tokens"), "a change leaves recovery links alone");
    // Sessions end per (org, user): no app filter on either revocation.
    for function in ["complete_recovery(", "change_password("] {
        let body =
            &sql[sql.find(&format!("FUNCTION another_project.{function}")).expect("function")..];
        let locked = &body[body.find("WITH locked AS").expect("locked set")..];
        let locked = &locked[..locked.find("SKIP LOCKED").expect("skip")];
        assert!(!locked.contains("app_id"), "{function}: {locked}");
    }
    assert_eq!(sql.matches("FROM PUBLIC;").count(), 4);
    for function in [
        "issue_recovery_token",
        "complete_recovery",
        "change_password",
        "replace_provisioned_password",
    ] {
        assert!(sql.contains(&format!("REVOKE ALL ON FUNCTION another_project.{function}(")));
    }
}

#[test]
fn delegated_grants_upgrade_is_scoped_private_and_replaces_only_active_bodies() {
    let sql = DELEGATED_GRANTS_SQL.replace(SCHEMA_PLACEHOLDER, "another_project");
    assert!(!sql.contains("{{"));
    assert!(!sql.contains("strongroom."));
    // Every function it creates is closed to PUBLIC.
    for function in [
        "delegation_session_binding",
        "register_delegated_client",
        "issue_delegation_code",
        "exchange_delegation_code",
        "refresh_delegated_grant",
        "introspect_delegated_access",
        "revoke_delegated_grant",
        "disconnect_delegated_client",
        "revoke_user_delegated_grants",
        "retire_delegated_client",
        "create_personal_token",
        "extend_personal_token",
        "revoke_personal_token",
        "introspect_personal_token",
    ] {
        assert!(
            sql.contains(&format!("CREATE FUNCTION another_project.{function}(")),
            "{function}"
        );
        assert!(
            sql.contains(&format!("REVOKE ALL ON FUNCTION another_project.{function}(")),
            "{function}"
        );
    }
    // The account-wide functions are replaced in place, signatures unchanged,
    // each with exactly one sweep call; session_context is not touched.
    for (function, reason) in [
        ("suspend_account", "'suspension'"),
        ("revoke_user_sessions", "'sign_out_all'"),
        ("complete_recovery", "'recovery'"),
        ("change_password", "'password_change'"),
        ("replace_provisioned_password", "'password_replace'"),
    ] {
        assert_eq!(
            sql.matches(&format!("CREATE OR REPLACE FUNCTION another_project.{function}(")).count(),
            1,
            "{function}"
        );
        assert!(sql.contains(reason), "{reason}");
    }
    assert_eq!(
        sql.matches("PERFORM another_project.revoke_user_delegated_grants(p_org, ").count(),
        5
    );
    assert!(!sql.contains("FUNCTION another_project.session_context("));
    // The delegation RPC timeout belongs to the caller, never to the
    // account-wide functions, which keep their own error policy.
    assert!(!sql.contains("lock_timeout"));
    assert!(!sql.contains("EXCEPTION WHEN"));
}

#[test]
fn passwordless_registration_upgrade_is_scoped_private_and_keeps_signatures_and_lock_order() {
    let sql = PASSWORDLESS_REGISTRATION_SQL.replace(SCHEMA_PLACEHOLDER, "another_project");
    assert!(!sql.contains("{{"));
    assert!(!sql.contains("strongroom."));
    assert!(sql.contains(
        "ALTER TABLE another_project.registration_bindings ALTER COLUMN credential_id DROP NOT NULL;"
    ));
    // Replaced in place: same signatures, so callers and grants stay valid.
    // The one new function is the shared recovery decision, private too.
    assert!(!sql.contains("DROP FUNCTION"));
    assert_eq!(sql.matches("CREATE FUNCTION").count(), 1);
    assert!(sql.contains("CREATE FUNCTION another_project.recovery_password_decision("));
    assert!(sql.contains(
        "REVOKE ALL ON FUNCTION another_project.recovery_password_decision(uuid, uuid, uuid, text) FROM PUBLIC;"
    ));
    let functions = [
        ("register_password_identity", "(\n    uuid, uuid, text, text, text, text, bytea\n)"),
        ("issue_recovery_token", "(uuid, uuid, text, text, bytea, bigint)"),
        ("complete_recovery", "(uuid, uuid, bytea, text)"),
    ];
    for (function, _) in functions {
        assert_eq!(
            sql.matches(&format!("CREATE OR REPLACE FUNCTION another_project.{function}(")).count(),
            1,
            "{function}"
        );
    }
    assert_eq!(sql.matches("FROM PUBLIC;").count(), functions.len() + 1);
    for (function, arguments) in functions {
        assert!(
            sql.contains(&format!("REVOKE ALL ON FUNCTION another_project.{function}{arguments}")),
            "{function}"
        );
    }
    // A NULL hash creates no credential; any other is stored as before.
    let register =
        &sql[sql.find("FUNCTION another_project.register_password_identity(").unwrap()..];
    let register = &register[..register.find("\n$$;").expect("end of function")];
    let guard = register.find("IF p_hash IS NOT NULL THEN").expect("hash guard");
    assert!(guard < register.find("INSERT INTO another_project.credentials").expect("insert"));
    // The user, then the identity, then the namespace's access rows, then the
    // credential, before any write: 011's order.
    for (function, waits) in [
        ("issue_recovery_token(", &["FOR SHARE OF a, app, ag;", "FOR SHARE OF c;"][..]),
        ("complete_recovery(", &["FOR SHARE OF a, app, ag;", "FOR UPDATE OF c;"][..]),
    ] {
        let body =
            &sql[sql.find(&format!("FUNCTION another_project.{function}")).expect("function")..];
        let body = &body[..body.find("\n$$;").expect("end of function")];
        let user = body.find("FOR UPDATE OF u;").expect("user lock");
        let mut previous = body.find("FOR UPDATE OF i;").expect("identity lock");
        assert!(user < previous, "{function}");
        for step in waits {
            let at = body.find(step).unwrap_or_else(|| panic!("{function}: {step}"));
            assert!(previous < at, "{function}: {step}");
            previous = at;
        }
        for write in [
            "UPDATE another_project.tokens",
            "INSERT INTO another_project.tokens",
            "UPDATE another_project.sessions",
            "UPDATE another_project.credentials",
            "INSERT INTO another_project.credentials",
        ] {
            if let Some(at) = body.find(write) {
                assert!(previous < at, "{function}: {write} before its locks");
            }
        }
        // Both ask the one decision, after the credential lock, never
        // deciding on their own.
        let decided = body
            .find("another_project.recovery_password_decision(holder_user, p_org, ")
            .unwrap_or_else(|| panic!("{function}: decision"));
        assert!(previous < decided, "{function}: decided before its locks");
        assert!(!body.contains("registration_bindings"), "{function}");
        assert!(!body.contains("c.kind = 'password')"), "{function}");
    }
    // The decision: active replaces; any other selected state, or any password
    // at all, refuses; none at all with a passwordless receipt sets the first.
    let decision =
        &sql[sql.find("FUNCTION another_project.recovery_password_decision(").unwrap()..];
    let decision = &decision[..decision.find("\n$$;").expect("end of function")];
    for clause in [
        "WHEN p_selected_state = 'Active' THEN 'replace_active'",
        "WHEN p_selected_state IS NOT NULL THEN 'refuse'",
        "WHERE c.user_id = p_user AND c.kind = 'password') THEN 'refuse'",
        "WHERE b.identity_id = p_identity AND b.user_id = p_user AND b.org_id = p_org",
        "AND b.credential_id IS NULL)",
        "ELSE 'refuse'",
    ] {
        assert!(decision.contains(clause), "{clause}");
    }
    assert!(!decision.contains("FOR "), "a pure read: the callers lock");
    // Only a first password locks sessions NOWAIT, after every waiting lock;
    // the replacement keeps 013's SKIP LOCKED sweep.
    assert_eq!(sql.matches("FOR UPDATE OF s NOWAIT").count(), 1);
    let complete = &sql[sql.find("FUNCTION another_project.complete_recovery(").unwrap()..];
    let first = complete.find("IF decision = 'set_first' THEN").expect("first-password branch");
    let nowait = complete.find("FOR UPDATE OF s NOWAIT;").expect("nowait");
    assert!(complete.find("FOR UPDATE OF c;").expect("credential") < first);
    assert!(first < nowait && nowait < complete.find("UPDATE another_project.tokens").unwrap());
    assert!(complete.contains("PERFORM another_project.revoke_user_delegated_grants(p_org, "));
    assert!(complete.contains("t.kind = 'recovery' AND t.state = 'Issued'"));
}

#[test]
fn registered_password_replacement_is_scoped_private_and_locks_in_login_order() {
    let sql = REGISTERED_PASSWORD_REPLACEMENT_SQL.replace(SCHEMA_PLACEHOLDER, "another_project");
    assert!(!sql.contains("{{"));
    assert!(!sql.contains("strongroom."));
    assert!(sql.contains("CREATE FUNCTION another_project.replace_registered_password("));
    assert!(sql.contains("REVOKE ALL ON FUNCTION another_project.replace_registered_password("));
    assert_eq!(sql.matches("FROM PUBLIC;").count(), 1);
    let mut previous = 0;
    for step in [
        "FOR UPDATE OF u;",
        "FOR UPDATE OF i;",
        "FOR SHARE OF a, app, ag;",
        "FOR UPDATE OF c;",
        "UPDATE another_project.credentials",
        "UPDATE another_project.tokens",
    ] {
        let at = sql.find(step).unwrap_or_else(|| panic!("{step}"));
        assert!(previous < at, "{step}");
        previous = at;
    }
    assert_eq!(sql.matches("'P1024'").count(), 3);
    assert!(sql.contains(
        "PERFORM another_project.revoke_user_delegated_grants(p_org, holder_user, \
         'password_replace');"
    ));
}

#[test]
fn username_password_replacement_is_scoped_private_and_locks_in_login_order() {
    let sql = USERNAME_PASSWORD_REPLACEMENT_SQL.replace(SCHEMA_PLACEHOLDER, "another_project");
    assert!(!sql.contains("{{"));
    assert!(!sql.contains("strongroom."));
    assert!(sql.contains("CREATE FUNCTION another_project.replace_username_password("));
    assert!(sql.contains("REVOKE ALL ON FUNCTION another_project.replace_username_password("));
    assert_eq!(sql.matches("FROM PUBLIC;").count(), 1);
    // The user row, the identity, the membership, the credential: every lock
    // that waits, in login's order, before any write.
    let mut previous = 0;
    for step in [
        "FOR UPDATE OF u;",
        "FOR UPDATE OF i;",
        "FOR SHARE OF a, app, ag;",
        "FOR UPDATE OF c;",
        "UPDATE another_project.credentials",
        "UPDATE another_project.tokens",
    ] {
        let at = sql.find(step).unwrap_or_else(|| panic!("{step}"));
        assert!(previous < at, "{step}");
        previous = at;
    }
    // A reserved former name selects nobody, in both reads of the name.
    assert_eq!(sql.matches("i.state <> 'Disabled'").count(), 2);
    // What the provisioned replacement does after finding its account.
    assert!(sql.contains("t.kind = 'recovery' AND t.state = 'Issued'"));
    assert!(sql.contains(
        "PERFORM another_project.revoke_user_delegated_grants(p_org, holder_user, \
         'password_replace');"
    ));
}
