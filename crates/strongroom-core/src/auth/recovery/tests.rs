use super::*;
use crate::auth::verification::VerificationToken;

const TOKEN: &str = "srr1_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

#[test]
fn tokens_parse_strictly_under_their_own_prefix_and_digest_domain() {
    assert_eq!(TOKEN.len(), RecoveryToken::WIRE_LEN);
    let token: RecoveryToken = TOKEN.parse().expect("canonical token");
    assert_eq!(token.expose().as_str(), TOKEN);
    for wire in [
        String::new(),
        TOKEN[1..].to_owned(),
        format!("{TOKEN}A"),
        format!(" {TOKEN}"),
        TOKEN.replacen("srr1_", "SRR1_", 1),
        TOKEN.replacen("Hh8", "Hh9", 1),
        // The same secret under another kind's prefix is not a recovery link.
        TOKEN.replacen("srr1_", "srv1_", 1),
        TOKEN.replacen("srr1_", "srk1_", 1),
        TOKEN.replacen("srr1_", "sr1_A", 1),
    ] {
        assert_eq!(wire.parse::<RecoveryToken>().err(), Some(InvalidRecoveryToken), "{wire:?}");
    }
    assert_eq!(InvalidRecoveryToken.to_string(), "invalid recovery token");
    // A verification link with the same secret bytes digests elsewhere, so
    // neither can stand in for the other in the tokens table.
    let link: VerificationToken = TOKEN.replacen("srr1_", "srv1_", 1).parse().expect("link");
    assert!(TOKEN.replacen("srr1_", "srv1_", 1).parse::<RecoveryToken>().is_err());
    assert!(!format!("{link:?}").contains("AAEC"));
    assert_ne!(token.digest(), RecoveryToken::generate().expect("random").digest());
}

#[test]
fn generated_tokens_are_redacted_everywhere() {
    let token = RecoveryToken::generate().expect("OS random source");
    let wire = token.expose();
    assert!(wire.starts_with("srr1_") && wire.len() == RecoveryToken::WIRE_LEN);
    assert_eq!(wire.parse::<RecoveryToken>().expect("generated").digest(), token.digest());
    assert_eq!(format!("{token:?}"), "RecoveryToken(<redacted>)");
    let issued = IssuedRecovery {
        token,
        token_id: Uuid::nil(),
        user_id: Uuid::nil(),
        identity_id: Uuid::nil(),
        expires_at: Timestamp::UNIX_EPOCH,
    };
    let debug = format!("{issued:?}");
    assert!(debug.contains("<redacted>") && !debug.contains(&wire[5..]), "{debug}");
    assert_eq!(
        RecoveryError::InvalidPassword(PasswordRefusal::TooLong).to_string(),
        "password refused: password is too long"
    );
    assert_eq!(RecoveryError::InvalidRequest.to_string(), "invalid recovery request");
}
