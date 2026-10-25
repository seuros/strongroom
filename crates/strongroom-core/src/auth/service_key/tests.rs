use super::*;

const KEY: &str = "srk1_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

#[test]
fn configured_keys_are_strict_and_compare_by_digest() {
    let digest = ServiceKeyDigest::from_key(KEY).expect("configured key");
    assert_eq!(KEY.len(), ServiceKeyDigest::WIRE_LEN);
    assert!(digest.matches(KEY));
    let uniform = format!("srk1_{}", "A".repeat(43));
    let other = KEY.replacen("srk1_AA", "srk1_AB", 1);
    for presented in [
        "",
        &KEY[..47],
        &format!("{KEY}A"),
        &format!(" {KEY}"),
        &KEY.replacen("srk1_", "srk2_", 1),
        &KEY.replacen("srk1_", "sr1_A", 1),
        &KEY.replacen("Hh8", "Hh9", 1),
        &other,
        &uniform,
    ] {
        assert!(!digest.matches(presented), "{presented:?}");
    }
    assert!(ServiceKeyDigest::from_key(&other).expect("another key").matches(&other));
    for configured in ["", &KEY[..47], &uniform, &KEY.replacen("Hh8", "Hh9", 1)] {
        assert_eq!(ServiceKeyDigest::from_key(configured).err(), Some(InvalidServiceKey));
    }
}

#[test]
fn digests_identify_keys_without_showing_them() {
    let digest = ServiceKeyDigest::from_key(KEY).expect("key");
    assert!(digest.same_key(&ServiceKeyDigest::from_key(KEY).expect("same key")));
    let other = KEY.replacen("srk1_AA", "srk1_AB", 1);
    assert!(!digest.same_key(&ServiceKeyDigest::from_key(&other).expect("other key")));
    assert_eq!(format!("{digest:?}"), "ServiceKeyDigest(<redacted>)");
    // The same 32 bytes digest differently as any other kind of secret, so a
    // stored session or link digest can never stand in for a service key's.
    let secret = Secret::parse(&SERVICE_KEY, KEY).expect("key");
    let session = Kind { prefix: "sr1_", domain: b"strongroom:session:v1:" };
    assert_ne!(secret.digest(&session), digest.0);
    assert_eq!(secret.digest(&SERVICE_KEY), digest.0);
}
