use super::*;

#[test]
fn a_document_url_is_a_client_identifier() {
    for url in [
        "https://app.example.test/oauth/client-metadata.json",
        "https://app.example.test:8443/client",
        "https://app.example.test/",
        "https://app.example.test/a/b%20c/..d",
        "https://xn--bcher-kva.example/client.json",
    ] {
        assert_eq!(validate_client_id_url(url), Ok(()), "{url}");
        assert!(is_url_form(url));
    }
}

#[test]
fn every_broken_rule_is_refused() {
    let long = format!("https://a.test/{}", "x".repeat(MAX_CLIENT_ID_URL_BYTES));
    for (url, error) in [
        ("", ClientIdUrlError::Length),
        (long.as_str(), ClientIdUrlError::Length),
        ("https://a.test/a b", ClientIdUrlError::NotVisibleAscii),
        ("https://bücher.example/c", ClientIdUrlError::NotVisibleAscii),
        ("http://a.test/client", ClientIdUrlError::NotHttps),
        // A parser reads `client` as the host here: refused all the same.
        ("https:///client", ClientIdUrlError::NotNormalized),
        ("ftp://a.test/client", ClientIdUrlError::NotHttps),
        ("0190a6c2-7b3e-7c5e-9d2b-3f1e2a4b5c6d", ClientIdUrlError::NotHttps),
        ("https://user@a.test/client", ClientIdUrlError::Userinfo),
        ("https://user:pw@a.test/client", ClientIdUrlError::Userinfo),
        ("https://a.test/client#", ClientIdUrlError::Fragment),
        ("https://a.test/client#frag", ClientIdUrlError::Fragment),
        ("https://a.test/client?", ClientIdUrlError::Query),
        ("https://a.test/client?v=1", ClientIdUrlError::Query),
        ("https://a.test", ClientIdUrlError::NoPath),
        ("https://a.test:8443", ClientIdUrlError::NoPath),
        ("https://a.test/a/../client", ClientIdUrlError::DotSegment),
        ("https://a.test/./client", ClientIdUrlError::DotSegment),
        ("https://a.test/a/%2e%2E/client", ClientIdUrlError::DotSegment),
        ("https://a.test/a/.%2e", ClientIdUrlError::DotSegment),
        ("https://A.test/client", ClientIdUrlError::NotNormalized),
        ("https://a.test:443/client", ClientIdUrlError::NotNormalized),
        ("https://a.test:/client", ClientIdUrlError::NotNormalized),
        ("HTTPS://a.test/client", ClientIdUrlError::NotNormalized),
    ] {
        assert_eq!(validate_client_id_url(url), Err(error), "{url}");
    }
}

#[test]
fn only_https_claims_the_url_form() {
    for id in ["0190a6c2-7b3e-7c5e-9d2b-3f1e2a4b5c6d", "http://a.test/c", "", "HTTPS://a.test/c"] {
        assert!(!is_url_form(id), "{id}");
    }
}
