use super::*;
use std::assert_matches;
use std::sync::LazyLock;

use argon2::{Algorithm, Version};

mod workers;

// Golden vectors produced by Ruby bcrypt 3.1.22, not this Rust implementation.
const RUBY_UTF8: &str = "$2a$04$jM0YqAwAWqfbqYRKh4gvG.jwpNuYHxS6OeC/BTT7FGjhk1NxjzfW6";
const RUBY_72: &str = "$2a$04$5beqVoPhBNlMyvlVZ8OHbeB4GZWaKK0SgRTidzdrrPHzfOQDa40Ma";
const RUBY_UTF8_72: &str = "$2a$04$Vrb0uBPohuXYZQTOF1ITs.Fmytx476yJMULKurUjmbHBltR8VDH8S";
/// 112 ASCII bytes: `"CommonShare-long-passphrase-".repeat(4)`, truncated by Ruby.
const RUBY_LONG: &str = "$2a$04$V8yoEYY0hsC2hCB9asT02e4hSd4dER9XuQi7qpjnXLC2gSSYy8C4O";
/// 77 bytes: `"a" * 71 + "é" + "tail"`, so byte 72 splits the two-byte char.
const RUBY_SPLIT: &str = "$2a$04$xOvQMrDy7DXJ3Amz5rhcsucfJDJ8uturF9vaBEQtFtn5wlMMH.iRK";

fn long_password() -> String {
    "CommonShare-long-passphrase-".repeat(4)
}

fn cheap_hash(password: &str) -> String {
    argon_hash(password, Algorithm::Argon2id, Params::new(8, 1, 1, None).expect("argon2 params"))
}

fn argon_hash(password: &str, algorithm: Algorithm, params: Params) -> String {
    Argon2::new(algorithm, Version::V0x13, params)
        .hash_password_with_salt(password.as_bytes(), b"strongroom-test-salt")
        .expect("hash password")
        .to_string()
}

/// A record exactly at the current generation policy, hashed once per run.
static POLICY_HASH: LazyLock<String> =
    LazyLock::new(|| argon_hash("password123", Algorithm::Argon2id, Params::DEFAULT));

/// Whether a stored record would be kept as is by the current policy.
fn policy_met(hash: &str) -> bool {
    let (parsed, params) = bounded_argon(hash).expect("bounded record");
    meets_policy(&parsed, &params)
}

#[test]
fn verifies_existing_argon_and_rehashes_records_below_policy() {
    assert_eq!(check_password(&POLICY_HASH, "password123"), Ok(Verified::Keep));
    assert_eq!(check_password(&POLICY_HASH, "wrong"), Err(AuthError::InvalidCredentials));
    assert_eq!(check_password(&POLICY_HASH, ""), Err(AuthError::InvalidCredentials));
    for hash in ["not-a-phc-string", "", "$scrypt$invalid"] {
        assert_eq!(check_password(hash, "password"), Err(AuthError::InvalidCredentialHash));
    }
    let weak = cheap_hash("password123");
    assert_eq!(check_password(&weak, "password123"), Ok(Verified::Rehash), "{weak}");
    assert_eq!(check_password(&weak, "wrong"), Err(AuthError::InvalidCredentials));
}

#[test]
fn policy_comparison_covers_every_argon_parameter() {
    assert!(policy_met(&POLICY_HASH));
    // Parsed-only comparisons: changing a parameter never needs a new KDF run.
    for weaker in [
        POLICY_HASH.replace("m=19456", "m=19455"),
        POLICY_HASH.replace("t=2", "t=1"),
        POLICY_HASH.replace("$argon2id$", "$argon2i$"),
        POLICY_HASH.replace("v=19", "v=16"),
        argon_hash(
            "password123",
            Algorithm::Argon2id,
            Params::new(8, 1, 1, Some(16)).expect("short output"),
        ),
    ] {
        assert!(!policy_met(&weaker), "{weaker}");
    }
    for stronger in [
        POLICY_HASH.replace("m=19456", "m=65536"),
        POLICY_HASH.replace("t=2", "t=10"),
        POLICY_HASH.replace("p=1", "p=4"),
    ] {
        assert!(policy_met(&stronger), "{stronger}");
    }
}

#[test]
fn verifies_rails_bcrypt_formats_and_utf8_bytes() {
    for version in ["2a", "2b", "2y"] {
        let hash = RUBY_UTF8.replacen("2a", version, 1);
        assert_eq!(check_password(&hash, "legacy-pässword"), Ok(Verified::Rehash));
        assert_eq!(check_password(&hash, "wrong"), Err(AuthError::InvalidCredentials));
    }
    assert_eq!(check_password(RUBY_72, &"x".repeat(72)), Ok(Verified::Rehash));
    assert_eq!(check_password(RUBY_UTF8_72, &"é".repeat(36)), Ok(Verified::Rehash));
}

#[tokio::test]
async fn rails_truncated_bcrypt_passwords_verify_without_binding_the_suffix() {
    let long = long_password();
    assert_eq!(long.len(), 112);
    // Every input Rails accepted for this record, and nothing shorter.
    for password in [long.clone(), format!("{}other-suffix", &long[..72])] {
        assert_eq!(check_password(RUBY_LONG, &password), Ok(Verified::Keep), "{password}");
        assert_eq!(
            verify_and_upgrade(RUBY_LONG.into(), password).await.expect("verify"),
            None,
            "a truncated secret must not be bound to an Argon2id replacement"
        );
    }
    for password in [long[..71].to_owned(), format!("X{}", &long[1..]), "wrong".to_owned()] {
        assert_eq!(check_password(RUBY_LONG, &password), Err(AuthError::InvalidCredentials));
    }
    // Truncation is by bytes: the split two-byte character keeps its lead byte.
    let split = format!("{}étail", "a".repeat(71));
    assert_eq!(split.len(), 77);
    assert_eq!(check_password(RUBY_SPLIT, &split), Ok(Verified::Keep));
    assert_eq!(
        check_password(RUBY_SPLIT, &format!("{}è", "a".repeat(71))),
        Ok(Verified::Keep),
        "only the lead byte of the split character was ever hashed"
    );
    assert_eq!(
        check_password(RUBY_SPLIT, &"a".repeat(72)),
        Err(AuthError::InvalidCredentials),
        "the 72nd byte is the lead byte, not an ASCII character"
    );
    // Refusal padding hands bcrypt the untruncated input, so the library's own
    // truncation must key the same 72 bytes as the explicit one above.
    for (hash, password) in [(RUBY_LONG, &long), (RUBY_SPLIT, &split)] {
        assert_matches!(bcrypt::verify(password, hash), Ok(true), "{hash}");
    }
}

#[test]
fn refusal_work_imitates_the_most_expensive_accepted_class() {
    // An inventory read is clamped into the accepted range, never trusted.
    const INVENTORY: &[(Option<u32>, u32)] = &[
        (None, ARGON_CLASS),
        (Some(0), BCRYPT_MIN_COST),
        (Some(4), 4),
        (Some(12), 12),
        (Some(99), BCRYPT_MAX_COST),
    ];
    const CASES: &[(u32, RefusalWork)] = &[
        (UNKNOWN_CLASS, RefusalWork::Argon2),
        (ARGON_CLASS, RefusalWork::Argon2),
        (2, RefusalWork::Argon2),
        (BCRYPT_MIN_COST, RefusalWork::Bcrypt(4)),
        (10, RefusalWork::Bcrypt(10)),
        (BCRYPT_MAX_COST, RefusalWork::Bcrypt(12)),
        (BCRYPT_MAX_COST + 1, RefusalWork::Argon2),
    ];
    for (class, expected) in CASES {
        assert_eq!(refusal_work(*class), *expected, "class {class}");
    }
    assert_eq!(stored_class(RUBY_UTF8), 4, "a bcrypt record sets its own cost");
    assert_eq!(stored_class(&cheap_hash("password")), ARGON_CLASS);
    assert_eq!(stored_class("malformed"), ARGON_CLASS);
    assert_eq!(stored_class(&RUBY_UTF8.replace("$04$", "$13$")), ARGON_CLASS, "cost 13 is refused");
    for (inventory, expected) in INVENTORY {
        assert_eq!(inventory_class(*inventory), *expected, "inventory {inventory:?}");
    }
    // The process-wide mark can only rise, and keeps refusals cheap here.
    set_refusal_cost(Some(BCRYPT_MIN_COST));
    set_refusal_cost(None);
    assert_ne!(REFUSAL_CLASS.load(Ordering::Relaxed), UNKNOWN_CLASS);
    assert!(REFUSAL_CLASS.load(Ordering::Relaxed) >= BCRYPT_MIN_COST);
}

#[test]
fn a_credential_cheaper_than_the_maximum_class_is_padded_up_to_it() {
    let argon = cheap_hash("password123");
    // (stored record, most expensive stored class, class the verification pads with)
    let cases: &[(&str, u32, Option<u32>)] = &[
        (&argon, UNKNOWN_CLASS, None),
        (&argon, ARGON_CLASS, None),
        // An upgraded principal in a bcrypt inventory answered ~20 ms where a
        // refusal took ~240 ms, which told an attacker which users were upgraded.
        (&argon, BCRYPT_MAX_COST, Some(BCRYPT_MAX_COST)),
        (&argon, 10, Some(10)),
        (RUBY_UTF8, BCRYPT_MAX_COST, Some(BCRYPT_MAX_COST)),
        // Equal classes must not double the work: the bound is one extra unit.
        (RUBY_UTF8, BCRYPT_MIN_COST, None),
        (&RUBY_UTF8.replace("$04$", "$12$"), BCRYPT_MAX_COST, None),
        // A malformed record counts as the cheap class, so it is padded too.
        ("malformed", BCRYPT_MAX_COST, Some(BCRYPT_MAX_COST)),
    ];
    for (hash, max, expected) in cases {
        assert_eq!(padding(hash, *max), *expected, "max {max}: {hash}");
    }
}

#[test]
fn the_inventory_class_is_reread_periodically_and_never_lowered() {
    let next = AtomicU64::new(0);
    // The first login of a process sizes the class, then one caller per interval
    // re-reads it: a bcrypt cohort imported after start cannot stay cheap.
    assert!(claim_refresh(&next, 0), "the first attempt must read the inventory");
    for elapsed in [0, 1, 1_000, 59_999] {
        assert!(!claim_refresh(&next, elapsed), "re-read after {elapsed} ms");
    }
    assert!(claim_refresh(&next, 60_000), "due one interval later");
    assert!(!claim_refresh(&next, 60_001));
    assert!(claim_refresh(&next, 200_000), "a long gap is still one claim");
    // Only one of several concurrent callers claims the same interval.
    let next = AtomicU64::new(0);
    assert_eq!((0..8).filter(|_| claim_refresh(&next, 5_000)).count(), 1);
    assert_eq!(INVENTORY_REFRESH, Duration::from_secs(60));

    // A failed read keeps the last class; nothing ever lowers it.
    set_refusal_cost(Some(BCRYPT_MAX_COST));
    for lower in [None, Some(BCRYPT_MIN_COST), Some(0)] {
        set_refusal_cost(lower);
        assert_eq!(REFUSAL_CLASS.load(Ordering::Relaxed), BCRYPT_MAX_COST, "{lower:?}");
    }
}

#[tokio::test]
async fn bcrypt_class_dummy_work_accepts_every_input() {
    for password in [String::new(), "x\0suffix".to_owned(), "x".repeat(73)] {
        bcrypt_dummy_work(&password, BCRYPT_MIN_COST).expect("discarded bcrypt work");
    }
    // A fixed dummy record never verifies, whatever was submitted.
    let hash = format!("$2b$04${DUMMY_BCRYPT_BODY}");
    assert_eq!(check_password(&hash, "password"), Err(AuthError::InvalidCredentials));
}

#[test]
fn rejects_unsupported_bcrypt_inputs_and_records() {
    for password in ["x\0suffix".to_owned(), String::new()] {
        assert_eq!(check_password(RUBY_72, &password), Err(AuthError::InvalidCredentials));
    }
    for hash in [
        RUBY_UTF8.replace("$2a$", "$2x$"),
        RUBY_UTF8.replace("$04$", "$31$"),
        RUBY_UTF8.replace("$04$", "$13$"),
        RUBY_UTF8.replace("$04$", "$16$"),
        RUBY_UTF8.replace("$04$", "$03$"),
        RUBY_UTF8.replace("$04$", "$aa$"),
        RUBY_UTF8.replace("$04$", "$+4$"),
        "$2b$04$malformed".into(),
        RUBY_UTF8.replace("jM0Y", "!!!!"),
    ] {
        assert_eq!(check_password(&hash, "legacy-pässword"), Err(AuthError::InvalidCredentialHash));
    }
    // Canonical prefix and accepted cost, so only bcrypt's own parser refuses
    // these: a two-byte character straddling the salt/output split at byte 29,
    // a `$` inside the body, and nonzero unused bits in the last output character.
    for hash in [
        format!("{}é{}", &RUBY_UTF8[..28], &RUBY_UTF8[30..]),
        format!("{}${}", &RUBY_UTF8[..40], &RUBY_UTF8[41..]),
        format!("{}7", &RUBY_UTF8[..59]),
    ] {
        assert_eq!(bcrypt_cost(&hash), Ok(BCRYPT_MIN_COST), "{hash}");
        assert_eq!(
            check_password(&hash, "legacy-pässword"),
            Err(AuthError::InvalidCredentialHash),
            "{hash}"
        );
    }
}

#[test]
fn rejects_excessive_imported_argon_resource_parameters() {
    let hash = cheap_hash("password");
    for hash in
        [hash.replace("m=8", "m=65537"), hash.replace("t=1", "t=11"), hash.replace("p=1", "p=5")]
    {
        assert_eq!(check_password(&hash, "password"), Err(AuthError::InvalidCredentialHash));
    }
}

#[tokio::test]
async fn successful_bcrypt_verification_returns_a_fresh_argon2id_hash() {
    let replacement = verify_and_upgrade(RUBY_UTF8.into(), "legacy-pässword".into())
        .await
        .expect("verify")
        .expect("bcrypt replacement");
    assert!(replacement.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
    assert_eq!(check_password(&replacement, "legacy-pässword"), Ok(Verified::Keep));
    assert_matches!(
        verify_and_upgrade(RUBY_UTF8.into(), "wrong".into()).await,
        Err(Error::Auth(AuthError::InvalidCredentials))
    );
    assert_eq!(
        verify_and_upgrade(POLICY_HASH.clone(), "password123".into()).await.expect("verify"),
        None
    );
    let rehashed = verify_and_upgrade(cheap_hash("password"), "password".into())
        .await
        .expect("verify")
        .expect("a record below policy is rehashed");
    assert!(rehashed.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
}

#[test]
fn imported_argon_records_must_meet_current_policy() {
    assert!(validate_import_hash(&POLICY_HASH).is_ok());
    assert!(
        validate_import_hash(&POLICY_HASH.replace("m=19456", "m=65536")).is_ok(),
        "stronger than policy is still importable"
    );
    for refused in [
        cheap_hash("password123"),
        POLICY_HASH.replace("t=2", "t=1"),
        POLICY_HASH.replace("$argon2id$", "$argon2i$"),
        POLICY_HASH.replace("m=19456", "m=65537"),
    ] {
        assert_eq!(
            validate_import_hash(&refused),
            Err(AuthError::InvalidCredentialHash),
            "{refused}"
        );
    }
}

#[tokio::test]
async fn new_password_hashes_use_distinct_random_salts() {
    assert_matches!(
        hash_password("").await,
        Err(Error::Auth(AuthError::InvalidCredentials)),
        "an empty password has no verifiable hash"
    );
    let first = hash_password("new-password").await.expect("hash");
    let second = hash_password("new-password").await.expect("hash");
    assert!(first.starts_with("$argon2id$"));
    assert_ne!(first, second);
    assert_eq!(check_password(&first, "new-password"), Ok(Verified::Keep));
    assert_eq!(check_password(&second, "new-password"), Ok(Verified::Keep));
}

#[test]
fn cheap_refusals_require_dummy_work_but_completed_verifications_do_not() {
    let hash = POLICY_HASH.clone();
    for (hash, password, reason, expected) in [
        (hash.as_str(), "", AuthError::InvalidCredentials, true),
        ("malformed", "password", AuthError::InvalidCredentialHash, true),
        (RUBY_72, "x\0suffix", AuthError::InvalidCredentials, true),
        (hash.as_str(), "wrong", AuthError::InvalidCredentials, false),
        (RUBY_72, "wrong", AuthError::InvalidCredentials, false),
    ] {
        assert_eq!(needs_dummy(hash, password, reason), expected);
    }
    assert!(
        !needs_dummy(RUBY_72, &"x".repeat(73), AuthError::InvalidCredentials),
        "an over-long bcrypt input is now a completed verification, not a cheap refusal"
    );
}

#[test]
fn malformed_argon_records_are_not_mistaken_for_completed_verifications() {
    let hash = cheap_hash("password");
    let without_output = hash.rsplit_once('$').expect("PHC output").0;
    let without_salt = without_output.rsplit_once('$').expect("PHC salt").0;
    for malformed in [
        without_output.to_owned(),
        without_salt.to_owned(),
        hash.replacen("argon2id", "unsupported", 1),
        hash.replacen("v=19", "v=99", 1),
    ] {
        let reason = check_password(&malformed, "password").expect_err("malformed credential");
        assert_eq!(reason, AuthError::InvalidCredentialHash);
        assert!(needs_dummy(&malformed, "password", reason));
    }
}

#[tokio::test]
async fn dummy_verification_handles_inputs_without_credential_shortcuts() {
    for password in [String::new(), "x\0suffix".to_owned(), "x".repeat(73)] {
        verify_dummy(password).await.expect("discarded Argon2id work");
    }
    assert_matches!(
        verify_and_upgrade("malformed".into(), "password".into()).await,
        Err(Error::Auth(AuthError::InvalidCredentialHash))
    );
    assert_matches!(
        verify_and_upgrade(RUBY_72.into(), String::new()).await,
        Err(Error::Auth(AuthError::InvalidCredentials))
    );
}

#[tokio::test]
async fn password_worker_failures_remain_infrastructure_errors() {
    assert_matches!(
        password_job("secret".into(), |_| Err::<(), _>(Error::PasswordHashing)).await,
        Err(Error::PasswordHashing)
    );
}

// Golden vectors produced by the source application's WebCrypto implementation
// (HMAC-SHA256 under the pepper of `"<salt>:<password>"`), not this Rust one.
const LEGACY_PEPPER: &[u8] = b"test-pepper-0123456789-abcdefghijklmnopqrstuv";
const LEGACY_ASCII: &str =
    "hmac_sha256$v1$Zm9vYmFyYmF6cXV4cXV1eA$jZ6tjullA7XPJ7AJp0cVvs_enz2DFNAjonGXZD-kN04";
const LEGACY_ASCII_PASSWORD: &str = "correct horse battery staple";
const LEGACY_UNICODE: &str =
    "hmac_sha256$v1$AAAAAAAAAAAAAAAAAAAAAA$E9_-INrCR9ejqyGlMZpInGFLo6blQmXRRGiSm25KYZg";
const LEGACY_UNICODE_PASSWORD: &str = "pässwörd ✓ ünïcode";

/// The pepper is process-wide; every test that needs it installs the same one.
fn with_legacy_pepper() {
    let _ = install_legacy_hmac_pepper(LEGACY_PEPPER.to_vec());
    assert_eq!(LEGACY_HMAC_PEPPER.get().map(|pepper| pepper.as_slice()), Some(LEGACY_PEPPER));
}

#[test]
fn legacy_hmac_records_from_the_source_application_verify_and_rehash() {
    with_legacy_pepper();
    assert_eq!(check_password(LEGACY_ASCII, LEGACY_ASCII_PASSWORD), Ok(Verified::Rehash));
    // UTF-8 bytes, as the source's TextEncoder produced them.
    assert_eq!(check_password(LEGACY_UNICODE, LEGACY_UNICODE_PASSWORD), Ok(Verified::Rehash));
    assert_eq!(
        check_password(LEGACY_ASCII, "correct horse battery stapler"),
        Err(AuthError::InvalidCredentials)
    );
    assert_eq!(check_password(LEGACY_ASCII, ""), Err(AuthError::InvalidCredentials));
}

#[test]
fn a_legacy_record_never_matches_under_another_pepper() {
    let (salt, digest) = legacy_hmac_parts(LEGACY_ASCII).expect("canonical record");
    assert!(legacy_hmac_matches(LEGACY_PEPPER, salt, LEGACY_ASCII_PASSWORD, &digest));
    let other = b"another-pepper-of-at-least-32-bytes!!";
    assert!(!legacy_hmac_matches(other, salt, LEGACY_ASCII_PASSWORD, &digest));
}

#[tokio::test]
async fn successful_legacy_verification_returns_a_fresh_argon2id_hash() {
    with_legacy_pepper();
    let replacement = verify_and_upgrade(LEGACY_ASCII.into(), LEGACY_ASCII_PASSWORD.into())
        .await
        .expect("verified")
        .expect("a legacy record is always replaced");
    assert!(replacement.starts_with("$argon2id$"), "{replacement}");
    assert_eq!(check_password(&replacement, LEGACY_ASCII_PASSWORD), Ok(Verified::Keep));
}

/// HMAC costs next to nothing: an un-upgraded account must not answer faster
/// than an unknown identity, so a legacy record always pays at least Argon2id.
#[test]
fn legacy_records_are_padded_to_at_least_argon2id() {
    assert_eq!(stored_class(LEGACY_ASCII), LEGACY_HMAC_CLASS);
    assert_eq!(padding(LEGACY_ASCII, ARGON_CLASS), Some(ARGON_CLASS));
    assert_eq!(padding(LEGACY_ASCII, BCRYPT_MAX_COST), Some(BCRYPT_MAX_COST));
}

#[test]
fn legacy_imports_are_validated_structurally() {
    assert_eq!(validate_import_hash(LEGACY_ASCII), Ok(()));
    assert_eq!(validate_import_hash(LEGACY_UNICODE), Ok(()));
    let digest = "jZ6tjullA7XPJ7AJp0cVvs_enz2DFNAjonGXZD-kN04";
    let refused = [
        "hmac_sha256$v1$".to_string(),
        "hmac_sha256$v1$Zm9vYmFyYmF6cXV4cXV1eA".to_string(),
        format!("hmac_sha256$v1${digest}"),
        format!("hmac_sha256$v1$sa lt${digest}"),
        format!("hmac_sha256$v1$salt/plus+${digest}"),
        format!("hmac_sha256$v1$Zm9vYmFyYmF6cXV4cXV1eA${digest}="),
        "hmac_sha256$v1$Zm9vYmFyYmF6cXV4cXV1eA$jZ6tjullA7XPJ7AJp0cVvs_enz2DFNAjonGXZD-k".into(),
        format!("hmac_sha256$v2$Zm9vYmFyYmF6cXV4cXV1eA${digest}"),
        format!("hmac_sha256$v1${}${digest}", "a".repeat(129)),
    ];
    for hash in &refused {
        assert_eq!(validate_import_hash(hash), Err(AuthError::InvalidCredentialHash), "{hash}");
    }
}

#[test]
fn a_short_legacy_pepper_is_refused() {
    assert!(install_legacy_hmac_pepper(vec![b'x'; LEGACY_HMAC_MIN_PEPPER_BYTES - 1]).is_err());
}
