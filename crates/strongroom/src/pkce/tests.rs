use super::*;

/// RFC 7636 Appendix B.
const RFC_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const RFC_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

#[test]
fn derives_the_rfc_7636_example_challenge() {
    assert_eq!(s256_challenge(RFC_VERIFIER).as_deref(), Some(RFC_CHALLENGE));
    assert!(verifier_matches(RFC_VERIFIER, RFC_CHALLENGE));
    assert!(is_s256_challenge(RFC_CHALLENGE));
}

#[test]
fn verifier_length_and_alphabet_are_bounded() {
    assert!(is_code_verifier(&"a".repeat(43)));
    assert!(is_code_verifier(&"Az09-._~".repeat(16)));
    assert!(!is_code_verifier(&"a".repeat(42)));
    assert!(!is_code_verifier(&"a".repeat(129)));
    for bad in ['+', '/', '=', ' ', '%', '\u{e9}'] {
        let verifier = format!("{}{bad}", "a".repeat(43));
        assert!(!is_code_verifier(&verifier), "{bad:?}");
        assert_eq!(s256_challenge(&verifier), None);
    }
}

#[test]
fn challenge_is_exactly_43_base64url_characters() {
    assert!(is_s256_challenge(&"A".repeat(43)));
    assert!(!is_s256_challenge(&"A".repeat(42)));
    assert!(!is_s256_challenge(&"A".repeat(44)));
    assert!(!is_s256_challenge(&format!("{}=", "A".repeat(42))));
    assert!(!is_s256_challenge(&format!("{}+", "A".repeat(42))));
    assert!(!is_s256_challenge(&format!("{}/", "A".repeat(42))));
}

#[test]
fn a_wrong_or_malformed_proof_never_matches() {
    let other = "x".repeat(43);
    assert!(!verifier_matches(&other, RFC_CHALLENGE));
    assert!(!verifier_matches("short", RFC_CHALLENGE));
    // `plain` would compare the verifier itself: it is refused.
    assert!(!verifier_matches(RFC_VERIFIER, RFC_VERIFIER));
    assert!(!verifier_matches(RFC_VERIFIER, &RFC_CHALLENGE[..42]));
    assert_eq!(S256, "S256");
}
