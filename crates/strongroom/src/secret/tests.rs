use super::*;

#[test]
fn prefixes_are_distinct_and_versioned() {
    let prefixes = [
        AUTHORIZATION_CODE_PREFIX,
        ACCESS_TOKEN_PREFIX,
        REFRESH_TOKEN_PREFIX,
        PERSONAL_TOKEN_PREFIX,
        SESSION_TOKEN_PREFIX,
    ];
    for (index, prefix) in prefixes.iter().enumerate() {
        assert!(prefix.starts_with("sr") && prefix.ends_with("1_"), "{prefix}");
        // None is a prefix of another, so the prefix alone names the kind.
        for other in &prefixes[index + 1..] {
            assert!(!prefix.starts_with(other) && !other.starts_with(prefix), "{prefix} {other}");
        }
    }
}

#[test]
fn bearer_kind_routes_by_prefix_and_length() {
    let body = "A".repeat(ENCODED_LEN);
    assert_eq!(bearer_kind(&format!("srd1_{body}")), Some(BearerKind::Access));
    assert_eq!(bearer_kind(&format!("srp1_{body}")), Some(BearerKind::Personal));
    for token in [
        format!("srf1_{body}"),
        format!("sra1_{body}"),
        format!("sr1_{body}"),
        format!("srd1_{body}A"),
        format!("srd1_{}", &body[1..]),
        "srd1_".to_owned(),
        String::new(),
    ] {
        assert_eq!(bearer_kind(&token), None, "{token}");
    }
}
