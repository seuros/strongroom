use super::*;

#[test]
fn scope_syntax_follows_rfc_6749() {
    for scope in ["", "read", "read write", "mcp:tools files/read", "a!#[]~"] {
        assert_eq!(validate_scope(scope), Ok(()), "{scope:?}");
    }
    for scope in [" ", "read ", " read", "read  write", "re\"ad", "re\\ad", "r\u{e9}ad", "a\tb"] {
        assert_eq!(validate_scope(scope), Err(ScopeError::Syntax), "{scope:?}");
    }
    assert_eq!(validate_scope("read read"), Err(ScopeError::Duplicate));
    assert_eq!(validate_scope(&"a".repeat(MAX_SCOPE_BYTES + 1)), Err(ScopeError::Length));
    assert_eq!(validate_scope(&"a".repeat(MAX_SCOPE_BYTES)), Ok(()));
}

#[test]
fn a_narrower_or_equal_scope_is_a_subset() {
    assert!(is_subset("read", "read write"));
    assert!(is_subset("write read", "read write"));
    assert!(is_subset("", "read"));
    assert!(is_subset("", ""));
    assert!(!is_subset("admin", "read write"));
    assert!(!is_subset("read admin", "read write"));
    assert!(!is_subset("read", ""));
    assert!(!is_subset("read  write", "read write"), "malformed requests are never subsets");
    assert_eq!(scope_tokens("a b").collect::<Vec<_>>(), ["a", "b"]);
    assert_eq!(scope_tokens("").count(), 0);
}
