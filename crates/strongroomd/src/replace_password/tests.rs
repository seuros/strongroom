use super::*;
use sqlx::types::Uuid;

const USER: Uuid = Uuid::from_u128(0x0000_0000_0000_7000_8000_0000_0000_0011);
const IDENTITY: Uuid = Uuid::from_u128(0x0000_0000_0000_7000_8000_0000_0000_0012);
const NEW: Uuid = Uuid::from_u128(0x0000_0000_0000_7000_8000_0000_0000_0013);
const OLD: Uuid = Uuid::from_u128(0x0000_0000_0000_7000_8000_0000_0000_0014);

#[test]
fn reports_are_one_line_of_key_uuid_tokens_and_previews_hide_the_new_credential() {
    let replaced = ReplacementOutcome::Replaced {
        user_id: USER,
        identity_id: IDENTITY,
        credential_id: NEW,
        revoked_credential_id: OLD,
    };
    let unchanged =
        ReplacementOutcome::Unchanged { user_id: USER, identity_id: IDENTITY, credential_id: NEW };
    let ids = format!("user_id={USER} identity_id={IDENTITY}");
    for (outcome, applied, expected) in [
        (replaced, false, format!("would-replace: {ids}")),
        (
            replaced,
            true,
            format!("replaced: {ids} credential_id={NEW} revoked_credential_id={OLD}"),
        ),
        (unchanged, false, format!("unchanged: {ids} credential_id={NEW}")),
        (unchanged, true, format!("unchanged: {ids} credential_id={NEW}")),
    ] {
        let line = report(outcome, applied);
        assert_eq!(line, expected, "{outcome:?} applied={applied}");
        let (status, tokens) = line.split_once(": ").expect("status prefix");
        assert!(["would-replace", "replaced", "unchanged"].contains(&status), "{line}");
        for token in tokens.split(' ') {
            let (key, value) = token.split_once('=').expect("key=value token");
            assert!(key.ends_with("_id"), "{token}");
            assert_eq!(value.parse::<Uuid>().expect("uuid").hyphenated().to_string(), value);
        }
    }
}
