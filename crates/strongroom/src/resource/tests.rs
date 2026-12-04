use super::*;

#[test]
fn canonical_resources_are_admitted() {
    for resource in [
        "https://rog.usaid.com/mcp",
        "https://rog.usaid.com",
        "https://a.test/mcp/",
        "https://a.test:8443/mcp",
        "https://127.0.0.1/mcp",
        "https://a.test/a%20b",
    ] {
        assert_eq!(validate_resource(resource), Ok(()), "{resource}");
        assert!(is_canonical_resource(resource));
    }
}

#[test]
fn other_spellings_and_shapes_are_refused() {
    let long = format!("https://a.test/{}", "x".repeat(MAX_RESOURCE_BYTES));
    for (resource, error) in [
        ("", ResourceError::Length),
        (long.as_str(), ResourceError::Length),
        ("http://a.test/mcp", ResourceError::Shape),
        ("HTTPS://a.test/mcp", ResourceError::Shape),
        ("https://a.test/mcp#x", ResourceError::Shape),
        ("https://a.test/mcp?x=1", ResourceError::Shape),
        ("https://a.test/mcp?", ResourceError::Shape),
        ("https://u@a.test/mcp", ResourceError::Shape),
        ("https://a.test/m p", ResourceError::Shape),
        ("mcp", ResourceError::Shape),
        ("https://", ResourceError::Shape),
        ("https://A.test/mcp", ResourceError::NotCanonical),
        ("https://a.test:443/mcp", ResourceError::NotCanonical),
        ("https://a.test/", ResourceError::NotCanonical),
        ("https://a.test/a/../mcp", ResourceError::NotCanonical),
    ] {
        assert_eq!(validate_resource(resource), Err(error), "{resource}");
    }
}
