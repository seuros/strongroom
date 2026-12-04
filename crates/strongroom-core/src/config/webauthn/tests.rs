use super::*;

#[test]
fn accepts_exact_https_origins_and_only_opted_in_localhost_http() {
    for (rp, origin, opt_in, accepted) in [
        ("example.test", "https://login.example.test", false, true),
        ("example.test", "https://notexample.test", false, false),
        ("example.test", "https://example.test/path", false, false),
        ("example.test", "http://example.test", true, false),
        ("localhost", "http://localhost:3000", false, false),
        ("localhost", "http://localhost:3000", true, true),
    ] {
        let config = PasskeyConfig {
            rp_id: rp.into(),
            rp_name: "Strongroom".into(),
            origins: vec![Url::parse(origin).expect("origin URL")],
            allow_insecure_localhost: opt_in,
        };
        assert_eq!(config.build().is_ok(), accepted, "{origin}");
    }
}
