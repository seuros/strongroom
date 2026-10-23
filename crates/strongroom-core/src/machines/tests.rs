use super::*;
use std::assert_matches;

use crate::db::migrations::INIT_SCHEMA_SQL;
use account::{AccountEvent, AccountState};
use app_grant::{AppGrantEvent, AppGrantState};
use credential::{CredentialEvent, CredentialState};
use identity::{IdentityEvent, IdentityState};
use session::{SessionEvent, SessionState};

type EventOf<S> = <<S as PersistedState>::Machine as DynamicMachine>::Event;

/// Applies each `(from, event, expected)`; `None` means the machine must refuse.
fn assert_transitions<S>(cases: impl IntoIterator<Item = (S, EventOf<S>, Option<S>)>)
where
    S: PersistedState,
    EventOf<S>: fmt::Debug,
{
    for (from, event, expected) in cases {
        let label = format!("{from} --{event:?}-->");
        match expected {
            Some(to) => assert_eq!(from.apply(event), Ok(to), "{label}"),
            None => {
                assert_matches!(
                    from.apply(event),
                    Err(DynamicError::InvalidTransition { .. }),
                    "{label}"
                );
            }
        }
    }
}

/// State names allowed by `<table>_state_check` in the init migration.
fn check_constraint(table: &str) -> Vec<&'static str> {
    let marker = format!("{table}_state_check CHECK (state IN (");
    let start =
        INIT_SCHEMA_SQL.find(&marker).unwrap_or_else(|| panic!("no {marker:?}")) + marker.len();
    let list = &INIT_SCHEMA_SQL[start..];
    let end = list.find("))").expect("unterminated state list");
    list[..end].split(',').map(|name| name.trim().trim_matches('\'')).collect()
}

fn assert_persisted<S: PersistedState>(table: &str) {
    let names: Vec<String> = S::ALL.iter().map(ToString::to_string).collect();
    assert_eq!(names, check_constraint(table), "{table} states drifted from the schema");
    for state in S::ALL {
        assert_eq!(state.to_string().parse::<S>(), Ok(*state));
    }
    let err = "Bogus".parse::<S>().expect_err("unknown state must not parse");
    assert_eq!(&*err.value, "Bogus");
}

#[test]
fn states_match_schema_check_constraints() {
    assert_persisted::<AccountState>("accounts");
    assert_persisted::<AppGrantState>("app_grants");
    assert_persisted::<CredentialState>("credentials");
    assert_persisted::<IdentityState>("identities");
    assert_persisted::<SessionState>("sessions");
}

#[test]
fn unknown_state_names_the_machine() {
    let err = "active".parse::<AccountState>().expect_err("names are case-sensitive");
    assert_eq!(err, UnknownState { machine: "Account", value: "active".into() });
    assert_eq!(err.to_string(), "unknown Account state `active`");
}

#[test]
fn account_transitions() {
    use AccountEvent::{Disable, Reinstate, Suspend};
    use AccountState::{Active, Disabled, Suspended};
    assert_transitions([
        (Active, Suspend, Some(Suspended)),
        (Suspended, Reinstate, Some(Active)),
        (Active, Disable, Some(Disabled)),
        (Suspended, Disable, Some(Disabled)),
        (Active, Reinstate, None),
        (Disabled, Reinstate, None),
        (Disabled, Suspend, None),
    ]);
}

#[test]
fn app_grant_transitions() {
    use AppGrantEvent::{Grant, Revoke};
    use AppGrantState::{Granted, Revoked};
    assert_transitions([
        (Granted, Revoke, Some(Revoked)),
        (Revoked, Grant, Some(Granted)),
        (Granted, Grant, None),
        (Revoked, Revoke, None),
    ]);
}

#[test]
fn credential_transitions() {
    use CredentialEvent::Revoke;
    use CredentialState::{Active, Revoked};
    assert_transitions([(Active, Revoke, Some(Revoked)), (Revoked, Revoke, None)]);
}

#[test]
fn identity_transitions() {
    use IdentityEvent::{Disable, Reenable, Verify};
    use IdentityState::{Disabled, Unverified, Verified};
    assert_transitions([
        (Unverified, Verify, Some(Verified)),
        (Unverified, Disable, Some(Disabled)),
        (Verified, Disable, Some(Disabled)),
        (Disabled, Reenable, Some(Unverified)),
        (Verified, Verify, None),
        (Disabled, Verify, None),
        (Verified, Reenable, None),
    ]);
}

#[test]
fn session_transitions() {
    use SessionEvent::{Expire, Revoke, Rotate};
    use SessionState::{Expired, Issued, Revoked, Rotated};
    assert_transitions([
        (Issued, Rotate, Some(Rotated)),
        (Issued, Revoke, Some(Revoked)),
        (Rotated, Revoke, Some(Revoked)),
        (Issued, Expire, Some(Expired)),
        (Rotated, Expire, Some(Expired)),
        (Rotated, Rotate, None),
        (Revoked, Rotate, None),
        (Expired, Revoke, None),
    ]);
}
