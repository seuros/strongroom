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
            authenticators: Vec::new(),
        };
        assert_eq!(config.build().is_ok(), accepted, "{origin}");
    }
}

#[test]
fn an_attested_namespace_names_each_model_once_with_a_root_that_parses() {
    const ROOT: &str = include_str!("../../../tests/fixtures/attestation_root.pem");
    let model = |name: &str, aaguid: u128, ca_pem: &str| Authenticator {
        name: name.into(),
        aaguid: Uuid::from_u128(aaguid),
        ca_pem: ca_pem.into(),
    };
    let config = |authenticators| PasskeyConfig {
        rp_id: "example.test".into(),
        rp_name: "Strongroom".into(),
        origins: vec![Url::parse("https://example.test").expect("origin URL")],
        allow_insecure_localhost: false,
        authenticators,
    };
    assert!(matches!(config(Vec::new()).attestation(), Ok(None)), "no list, no attestation");
    let accepted = config(vec![model("Key A", 1, ROOT), model("Key B", 2, ROOT)]);
    let roots = accepted.attestation().expect("valid").expect("a list");
    let [root] = roots.cas().values().collect::<Vec<_>>()[..] else { panic!("one root") };
    let models: Vec<_> =
        root.aaguids().iter().map(|(id, model)| (id.as_u128(), model.description_en())).collect();
    assert_eq!(models, [(1, "Key A"), (2, "Key B")], "two models under one root");
    for bad in [
        vec![model("Key A", 1, ROOT), model("Again", 1, ROOT)],
        vec![model(" ", 1, ROOT)],
        vec![model("Key\u{0}", 1, ROOT)],
        vec![model("Key A", 0, ROOT)],
        vec![model("Key A", 1, "not a certificate")],
        (1..=65).map(|n| model("Key", n, ROOT)).collect(),
    ] {
        assert!(config(bad.clone()).attestation().is_err(), "{:?}", bad.first().map(|m| &m.name));
    }
}
