use super::*;

#[test]
fn new_passwords_are_bounded_by_scalars_and_bytes_and_refuse_nul() {
    let policy = PasswordPolicy::default();
    let eleven_wide = "ü".repeat(11);
    let cases: &[(&str, Result<(), PasswordRefusal>)] = &[
        ("correct horse", Ok(())),
        ("twelve chars", Ok(())),
        ("eleven char", Err(PasswordRefusal::TooShort)),
        // Twelve scalars, more bytes: length counts characters, not bytes.
        ("pässwörd-ünï", Ok(())),
        (&eleven_wide, Err(PasswordRefusal::TooShort)),
        ("correct\0horse battery", Err(PasswordRefusal::Invalid)),
        ("", Err(PasswordRefusal::TooShort)),
    ];
    for (password, expected) in cases {
        assert_eq!(policy.check(password), *expected, "{password:?}");
    }
    let longest = "x".repeat(1024);
    assert_eq!(policy.check(&longest), Ok(()));
    assert_eq!(policy.check(&format!("{longest}x")), Err(PasswordRefusal::TooLong));
    // Byte bound on multibyte input: 513 two-byte scalars exceed 1024 bytes.
    assert_eq!(policy.check(&"é".repeat(513)), Err(PasswordRefusal::TooLong));
    for (refusal, code) in [
        (PasswordRefusal::TooShort, "too_short"),
        (PasswordRefusal::TooLong, "too_long"),
        (PasswordRefusal::Invalid, "invalid"),
    ] {
        assert_eq!(refusal.code(), code);
    }
}

#[test]
fn policy_bounds_are_validated() {
    for (min_length, max_bytes, ok) in [
        (12, 1024, true),
        (8, 8, true),
        (8, 4096, true),
        (7, 1024, false),
        (0, 1024, false),
        (13, 12, false),
        (12, 4097, false),
    ] {
        let policy = PasswordPolicy { min_length, max_bytes };
        assert_eq!(policy.validate().is_ok(), ok, "{policy:?}");
    }
}
