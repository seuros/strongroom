use super::*;

const TOKEN: &str = "srv1_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

#[test]
fn tokens_round_trip_strictly_under_their_own_prefix() {
    assert_eq!(TOKEN.len(), VerificationToken::WIRE_LEN);
    let token: VerificationToken = TOKEN.parse().expect("canonical token");
    assert_eq!(token.expose().as_str(), TOKEN);
    for wire in [
        String::new(),
        TOKEN[1..].to_owned(),
        format!("{TOKEN}A"),
        format!("{TOKEN}\n"),
        TOKEN.replacen("srv1_", "srk1_", 1),
        TOKEN.replacen("srv1_", "SRV1_", 1),
        // A session token's secret is not a verification link.
        TOKEN.replacen("srv1_", "sr1_", 1),
        TOKEN.replacen("Hh8", "Hh9", 1),
        Uuid::nil().to_string(),
    ] {
        assert_eq!(wire.parse::<VerificationToken>().err(), Some(InvalidVerificationToken));
    }
    assert_eq!(InvalidVerificationToken.to_string(), "invalid verification token");
}

#[test]
fn generated_tokens_are_distinct_and_redacted() {
    let mut digests = Vec::new();
    for _ in 0..16 {
        let token = VerificationToken::generate().expect("OS random source");
        let wire = token.expose();
        assert_eq!(wire.len(), VerificationToken::WIRE_LEN);
        assert!(wire.starts_with("srv1_") && !wire.contains(['+', '/', '=']));
        let parsed: VerificationToken = wire.parse().expect("generated token");
        assert_eq!(parsed.digest(), token.digest());
        assert!(!digests.contains(&token.digest()));
        digests.push(token.digest());
        assert_eq!(format!("{token:?}"), "VerificationToken(<redacted>)");
    }
}

#[test]
fn unknown_outcomes_are_schema_errors() {
    let error = unexpected("consume_verification_token", "maybe");
    assert_eq!(
        error.to_string(),
        "encountered unexpected or invalid data: \
         unsupported consume_verification_token outcome `maybe`"
    );
}
