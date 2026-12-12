use super::*;

/// Expected values come from Ruby `value.strip.downcase` (bcrypt-era Rails).
const EMAIL_CASES: &[(&str, &str)] = &[
    ("User@Example.COM", "user@example.com"),
    (" \t\r\nuser@example.com \n", "user@example.com"),
    ("\0user@example.com\0", "user@example.com"),
    ("user@example.com", "user@example.com"),
    ("ΑΣ@X.COM", "ας@x.com"),
    ("İSTANBUL@EXAMPLE.TR", "i\u{307}stanbul@example.tr"),
    ("STRASSE@ẞ.DE", "strasse@ß.de"),
    ("Ünïcödé@Ëxample.com", "ünïcödé@ëxample.com"),
];

#[test]
fn email_identities_match_rails_strip_and_downcase() {
    for (input, expected) in EMAIL_CASES {
        assert_eq!(canonical(EMAIL_KIND, input).as_deref(), Ok(*expected), "input: {input:?}");
        // Canonicalization is idempotent, so stored values stay lookup-stable.
        assert_eq!(canonical(EMAIL_KIND, expected).as_deref(), Ok(*expected));
    }
}

#[test]
fn other_kinds_are_trimmed_without_folding_case() {
    for kind in ["username", "phone", "external_subject"] {
        assert_eq!(canonical(kind, "  Casey.Jones  ").as_deref(), Ok("Casey.Jones"), "{kind}");
        assert_eq!(canonical(kind, "+1 555 0100").as_deref(), Ok("+1 555 0100"));
    }
}

#[test]
fn empty_oversized_and_control_bearing_values_are_refused() {
    for value in ["", " ", "\0\t\n", "user\u{7}@example.com", "a\u{1}b"] {
        assert_eq!(canonical(EMAIL_KIND, value), Err(IdentityError::Invalid), "{value:?}");
    }
    let longest = format!("{}@example.com", "a".repeat(MAX_VALUE_BYTES - 12));
    assert_eq!(longest.len(), MAX_VALUE_BYTES);
    assert_eq!(canonical(EMAIL_KIND, &longest).as_deref(), Ok(longest.as_str()));
    assert_eq!(canonical(EMAIL_KIND, &format!("a{longest}")), Err(IdentityError::Invalid));
    // Lowercasing can lengthen a value; the bound applies to what is stored.
    let grows = "İ".repeat(MAX_VALUE_BYTES / 2);
    assert_eq!(grows.len(), MAX_VALUE_BYTES);
    assert_eq!(canonical(EMAIL_KIND, &grows), Err(IdentityError::Invalid));
    assert_eq!(canonical("username", &grows).as_deref(), Ok(grows.as_str()));
}

#[test]
fn registrable_usernames_are_short_lowercase_ascii_names() {
    for name in ["abc", "seuros", "a-b_c", "0day", "x".repeat(32).as_str(), "mac-mini-2012"] {
        assert!(registrable_username(name), "{name:?}");
    }
    for name in [
        "",
        "ab",
        "x".repeat(33).as_str(),
        "Seuros",
        "SEUROS",
        "-abc",
        "_abc",
        "a b",
        " abc",
        "abc ",
        "a.b",
        "a@b",
        "user@example.test",
        "a/b",
        "ab\n",
        "ab\0",
        "åbc",
        "аbc", // Cyrillic а
    ] {
        assert!(!registrable_username(name), "{name:?}");
    }
}
