use super::*;
use crate::auth::secret::SECRET_LEN;
use jiff::SignedDuration;

const ZERO_TOKEN: &str = "sr1_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const SEQUENCE_TOKEN: &str = "sr1_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

#[test]
fn token_round_trip_and_domain_separated_digest_vectors() {
    // Reference digests computed independently with Python hashlib.sha256.
    let cases = [
        (
            ZERO_TOKEN,
            [
                0x2e, 0xce, 0xa6, 0x27, 0xd0, 0x4a, 0xfd, 0x0c, 0xd9, 0xf8, 0x5d, 0xc4, 0xa0, 0x6a,
                0xf7, 0x44, 0x5d, 0xd2, 0xe4, 0xe1, 0xac, 0x57, 0xdd, 0x37, 0x00, 0xaa, 0xd3, 0x29,
                0x07, 0xca, 0xfd, 0xc4,
            ],
        ),
        (
            SEQUENCE_TOKEN,
            [
                0xee, 0xdd, 0x54, 0x91, 0xf0, 0x62, 0x47, 0x1d, 0x19, 0x29, 0x25, 0x0e, 0x1c, 0xc9,
                0x04, 0x8e, 0x20, 0xd2, 0xdb, 0x38, 0xb0, 0xe6, 0x42, 0xf8, 0xd1, 0x7d, 0xdb, 0xcb,
                0xd1, 0x88, 0x04, 0xc4,
            ],
        ),
    ];
    for (wire, expected) in cases {
        let token: SessionToken = wire.parse().expect("canonical token");
        assert_eq!(token.expose().as_str(), wire);
        assert_eq!(token.digest().as_bytes(), &expected);
    }
}

#[test]
fn token_parser_rejects_wrong_lengths_prefixes_and_uuid_credentials() {
    let cases = [
        String::new(),
        Uuid::nil().to_string(),
        ZERO_TOKEN[1..].to_owned(),
        format!("{ZERO_TOKEN}A"),
        format!(" {ZERO_TOKEN}"),
        format!("{ZERO_TOKEN}\n"),
        ZERO_TOKEN.replacen("sr1_", "sr2_", 1),
        ZERO_TOKEN.replacen("sr1_", "SR1_", 1),
        ZERO_TOKEN.replacen("sr1_", "bad_", 1),
        "A".repeat(1024),
    ];
    for wire in cases {
        let error = wire.parse::<SessionToken>().expect_err("invalid token");
        assert_eq!(error, SessionTokenError::Invalid);
        assert_eq!(error.to_string(), "invalid session token");
        assert_eq!(format!("{error:?}"), "Invalid");
    }
}

#[test]
fn token_parser_rejects_noncanonical_alphabet_padding_and_trailing_bits() {
    // B/C/D have nonzero unused low bits and would otherwise alias a final A.
    for last in ['B', 'C', 'D', '+', '/', '=', '!', '\0', '\n', ' '] {
        let wire = format!("{}{}{last}", SESSION.prefix, "A".repeat(42));
        assert_eq!(wire.len(), SessionToken::WIRE_LEN);
        assert_eq!(
            wire.parse::<SessionToken>().expect_err("noncanonical token"),
            SessionTokenError::Invalid
        );
    }
    let unicode = format!("{}{}é", SESSION.prefix, "A".repeat(41));
    assert_eq!(unicode.len(), SessionToken::WIRE_LEN);
    assert!(unicode.parse::<SessionToken>().is_err());
    assert!(format!("{ZERO_TOKEN}=").parse::<SessionToken>().is_err());
}

#[test]
fn token_encoding_uses_the_url_safe_alphabet() {
    let token = SessionToken::generate_with(|bytes| {
        bytes.fill(0xff);
        Ok(())
    })
    .expect("injected random source");
    let wire = token.expose();
    assert_eq!(wire.len(), SessionToken::WIRE_LEN);
    assert!(wire.contains('_'));
    assert!(!wire.contains(['+', '/', '=']));
    let parsed: SessionToken = wire.parse().expect("URL-safe token");
    assert_eq!(parsed.secret.bytes(), token.secret.bytes());
}

#[test]
fn generated_tokens_round_trip_and_have_distinct_digests() {
    let mut seen = Vec::new();
    for _ in 0..16 {
        let token = SessionToken::generate().expect("OS random source");
        let wire = token.expose();
        assert_eq!(wire.len(), SessionToken::WIRE_LEN);
        let parsed: SessionToken = wire.parse().expect("generated token");
        let digest = token.digest();
        assert_eq!(parsed.digest(), digest);
        assert!(!seen.contains(&digest));
        seen.push(digest);
    }
}

#[test]
fn token_generation_fails_closed_even_after_a_partial_random_fill() {
    let result = SessionToken::generate_with(|bytes| {
        bytes[..8].fill(0xa5);
        Err(getrandom::Error::UNSUPPORTED)
    });
    let error = result.expect_err("random failure must not return a token");
    assert_eq!(error, SessionTokenError::Randomness);
    assert_eq!(error.to_string(), "session token generation failed");
}

#[test]
fn token_generation_uses_the_random_source_bytes() {
    let token = SessionToken::generate_with(|bytes| {
        bytes.fill(0xa5);
        Ok(())
    })
    .expect("injected random source");
    assert_eq!(token.secret.bytes(), &[0xa5; SECRET_LEN]);
}

#[test]
fn token_and_storage_digest_debug_are_redacted() {
    let token: SessionToken = SEQUENCE_TOKEN.parse().expect("canonical token");
    assert_eq!(format!("{token:?}"), "SessionToken(<redacted>)");
    assert_eq!(format!("{token:#?}"), "SessionToken(<redacted>)");
    let digest = token.digest();
    assert_eq!(format!("{digest:?}"), "SessionTokenDigest(<redacted>)");
    assert_eq!(format!("{digest:#?}"), "SessionTokenDigest(<redacted>)");
}

#[test]
fn validity_requires_issued_state_and_unexpired() {
    let expires_at = Timestamp::UNIX_EPOCH + SignedDuration::from_hours(24);
    let session = |state| SessionInfo {
        session_id: Uuid::nil(),
        org_id: Uuid::nil(),
        app_id: Uuid::nil(),
        user_id: Uuid::nil(),
        expires_at,
        state,
        identity_verified: true,
        device_id: None,
    };
    let before = expires_at - SignedDuration::from_secs(1);
    let cases = [
        (SessionState::Issued, before, true),
        (SessionState::Issued, expires_at, false),
        (SessionState::Issued, expires_at + SignedDuration::from_secs(1), false),
        (SessionState::Rotated, before, false),
        (SessionState::Revoked, before, false),
        (SessionState::Expired, before, false),
    ];
    for (state, now, valid) in cases {
        assert_eq!(session(state).is_valid_at(now), valid, "{state} at {now}");
    }
}
