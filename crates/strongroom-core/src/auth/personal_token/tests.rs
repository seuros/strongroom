use super::*;

const BODY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

#[test]
fn personal_tokens_parse_strictly_and_digest_in_their_own_domain() {
    let wire = format!("srp1_{BODY}");
    assert_eq!(wire.len(), PersonalAccessToken::WIRE_LEN);
    let token: PersonalAccessToken = wire.parse().expect("personal token");
    assert_eq!(token.expose().as_str(), wire);
    assert_eq!(PERSONAL.domain, b"strongroom:personal-access:v1:");
    for other in ["srd1_", "srf1_", "sra1_", "SRP1_"] {
        assert_eq!(
            wire.replacen("srp1_", other, 1).parse::<PersonalAccessToken>().err(),
            Some(InvalidPersonalAccessToken)
        );
    }
    assert_eq!(format!("{token:?}"), "PersonalAccessToken(<redacted>)");
    let fresh = PersonalAccessToken::generate().expect("random");
    assert_ne!(fresh.digest(), token.digest());
}
