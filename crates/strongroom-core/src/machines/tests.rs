use super::*;
use std::assert_matches;

use crate::db::migrations::INIT_SCHEMA_SQL;
use account::{AccountEvent, AccountState};
use app_grant::{AppGrantEvent, AppGrantState};
use credential::{CredentialEvent, CredentialState};
use device::{DeviceEvent, DeviceState};
use identity::{IdentityEvent, IdentityState};
use session::{SessionEvent, SessionState};
use token::{TokenEvent, TokenState};

/// Migration 010 adds the tokens table's first state constraint.
const REGISTRATION_SQL: &str = include_str!("../../migrations/010_registration.sql");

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

/// State names allowed by `<table>_state_check` in the migration `sql`.
fn check_constraint(sql: &'static str, table: &str) -> Vec<&'static str> {
    let marker = format!("{table}_state_check CHECK (state IN (");
    let start = sql.find(&marker).unwrap_or_else(|| panic!("no {marker:?}")) + marker.len();
    let list = &sql[start..];
    let end = list.find("))").expect("unterminated state list");
    list[..end].split(',').map(|name| name.trim().trim_matches('\'')).collect()
}

fn assert_persisted<S: PersistedState>(sql: &'static str, table: &str) {
    let names: Vec<String> = S::ALL.iter().map(ToString::to_string).collect();
    assert_eq!(names, check_constraint(sql, table), "{table} states drifted from the schema");
    for state in S::ALL {
        assert_eq!(state.to_string().parse::<S>(), Ok(*state));
    }
    let err = "Bogus".parse::<S>().expect_err("unknown state must not parse");
    assert_eq!(&*err.value, "Bogus");
}

#[test]
fn states_match_schema_check_constraints() {
    assert_persisted::<AccountState>(INIT_SCHEMA_SQL, "accounts");
    assert_persisted::<AppGrantState>(INIT_SCHEMA_SQL, "app_grants");
    assert_persisted::<CredentialState>(
        include_str!("../../migrations/014_mfa.sql"),
        "credentials",
    );
    assert_persisted::<IdentityState>(INIT_SCHEMA_SQL, "identities");
    assert_persisted::<SessionState>(INIT_SCHEMA_SQL, "sessions");
    assert_persisted::<TokenState>(REGISTRATION_SQL, "tokens");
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
    use CredentialEvent::{Cancel, Confirm, Revoke};
    use CredentialState::{Active, Pending, Revoked};
    assert_transitions([
        (Active, Revoke, Some(Revoked)),
        (Revoked, Revoke, None),
        (Pending, Confirm, Some(Active)),
        (Pending, Cancel, Some(Revoked)),
        (Revoked, Confirm, None),
    ]);
}

#[test]
fn device_states_match_the_schema_enum() {
    let sql = include_str!("../../migrations/031_devices.sql");
    let (_, rest) = sql.split_once("device_state AS ENUM (").expect("device_state enum");
    let listed: Vec<&str> = rest[..rest.find(')').expect("unterminated enum")]
        .split(',')
        .map(|name| name.trim().trim_matches('\''))
        .collect();
    let names: Vec<String> = DeviceState::ALL.iter().map(ToString::to_string).collect();
    assert_eq!(names, listed);
}

#[test]
fn device_transitions() {
    use DeviceEvent::Revoke;
    use DeviceState::{Active, Revoked};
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

#[test]
fn token_transitions() {
    use TokenEvent::{Consume, Revoke};
    use TokenState::{Consumed, Issued, Revoked};
    assert_transitions([
        (Issued, Consume, Some(Consumed)),
        (Issued, Revoke, Some(Revoked)),
        (Consumed, Consume, None),
        (Consumed, Revoke, None),
        (Revoked, Consume, None),
    ]);
}
