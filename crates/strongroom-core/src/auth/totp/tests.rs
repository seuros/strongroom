use super::*;

#[test]
fn rfc_6238_sha1_vectors_and_window() {
    let seed = b"12345678901234567890";
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, seed);
    for (seconds, expected) in [
        (59, 94_287_082),
        (1_111_111_109, 7_081_804),
        (1_111_111_111, 14_050_471),
        (1_234_567_890, 89_005_924),
        (2_000_000_000, 69_279_037),
        (20_000_000_000, 65_353_130),
    ] {
        let step = seconds / STEP_SECONDS;
        assert_eq!(truncated(&key, step) % 100_000_000, expected);
        let code = format!("{:06}", expected % 1_000_000);
        for offset in [-30, 0, 30] {
            assert_eq!(matching_step(seed, seconds + offset, &code), Some(step));
        }
        assert_eq!(matching_step(seed, seconds + 60, &code), None);
    }
    assert_eq!(matching_step(seed, 59, "28708x"), None);
}

#[test]
fn envelope_authenticates_ciphertext_and_binding() {
    let key = TotpKey::new(&[42; 32]).expect("key");
    let credential = Uuid::from_u128(1);
    let user = Uuid::from_u128(2);
    let seed = [11; SEED_BYTES];
    let mut envelope = key.seal(credential, user, &seed).expect("seal");
    assert_eq!(*key.open(credential, user, &envelope).expect("open"), seed);
    assert!(key.open(user, user, &envelope).is_err());
    assert!(key.open(credential, credential, &envelope).is_err());
    envelope[NONCE_BYTES] ^= 1;
    assert!(key.open(credential, user, &envelope).is_err());
    assert_eq!(format!("{key:?}"), "TotpKey(<redacted>)");
}
