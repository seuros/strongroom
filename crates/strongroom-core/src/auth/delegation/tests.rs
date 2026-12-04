use super::*;
use crate::auth::personal_token::PersonalAccessToken;
use crate::auth::secret::Secret;

const BODY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

#[test]
fn delegation_secrets_parse_strictly_under_their_own_prefix() {
    let code = format!("sra1_{BODY}");
    let access = format!("srd1_{BODY}");
    let refresh = format!("srf1_{BODY}");
    assert_eq!(code.len(), AuthorizationCode::WIRE_LEN);
    assert_eq!(code.parse::<AuthorizationCode>().expect("code").expose().as_str(), code);
    assert_eq!(access.parse::<AccessToken>().expect("access").expose().as_str(), access);
    assert_eq!(refresh.parse::<RefreshToken>().expect("refresh").expose().as_str(), refresh);
    // The same bytes under another kind's prefix are not this kind.
    assert!(access.parse::<AuthorizationCode>().is_err());
    assert!(code.parse::<AccessToken>().is_err());
    assert!(code.parse::<RefreshToken>().is_err());
    assert!(refresh.parse::<AccessToken>().is_err());
    assert!(format!("sr1_{BODY}").parse::<AccessToken>().is_err());
    for wire in [String::new(), code[1..].to_owned(), format!("{code}A"), format!(" {code}")] {
        assert_eq!(wire.parse::<AuthorizationCode>().err(), Some(InvalidAuthorizationCode));
    }
    assert_eq!(InvalidAccessToken.to_string(), "invalid access token");
    assert_eq!(
        format!("{:?}", code.parse::<AuthorizationCode>().expect("code")),
        "AuthorizationCode(<redacted>)"
    );
}

#[test]
fn each_kind_digests_in_its_own_domain() {
    let bytes = Secret::parse(&CODE, &format!("sra1_{BODY}")).expect("secret");
    let digests = [bytes.digest(&CODE), bytes.digest(&ACCESS), bytes.digest(&REFRESH)];
    assert_ne!(digests[0], digests[1]);
    assert_ne!(digests[1], digests[2]);
    assert_ne!(digests[0], digests[2]);
    assert_eq!(CODE.domain, b"strongroom:delegation-code:v1:");
    assert_eq!(ACCESS.domain, b"strongroom:delegation-access:v1:");
    assert_eq!(REFRESH.domain, b"strongroom:delegation-refresh:v1:");
    // A personal token never parses as an access token, nor the reverse.
    assert!(format!("srp1_{BODY}").parse::<AccessToken>().is_err());
    assert!(format!("srd1_{BODY}").parse::<PersonalAccessToken>().is_err());
}

#[test]
fn generated_secrets_are_fresh_and_redacted() {
    let one = AccessToken::generate().expect("random");
    let two = AccessToken::generate().expect("random");
    assert_ne!(one.digest(), two.digest());
    let wire = one.expose();
    assert!(wire.starts_with("srd1_") && wire.len() == AccessToken::WIRE_LEN);
    assert_eq!(wire.parse::<AccessToken>().expect("round trip").digest(), one.digest());
    assert_eq!(format!("{one:?}"), "AccessToken(<redacted>)");
}

#[test]
fn names_are_bounded_printable_text() {
    assert!(valid_name("Claude"));
    assert!(valid_name(&"é".repeat(MAX_NAME_CHARS)));
    for name in ["", "tab\there", "line\nbreak", "nul\0"] {
        assert!(!valid_name(name), "{name:?}");
    }
    assert!(!valid_name(&"a".repeat(MAX_NAME_CHARS + 1)));
}

#[test]
fn client_origins_round_trip_and_constants_match_the_design() {
    for origin in [ClientOrigin::Dynamic, ClientOrigin::Preregistered] {
        assert_eq!(ClientOrigin::parse(origin.as_str()).expect("origin"), origin);
    }
    assert!(ClientOrigin::parse("operator").is_err());
    assert_eq!(DISCONNECT_RETRY_WINDOW, Duration::from_secs(3600));
    assert_eq!(LOCK_TIMEOUT, "2s");
    assert!(LOCK_TIMEOUT_SQL.contains(LOCK_TIMEOUT));
    assert_eq!(MAX_REDIRECT_URIS, 5);
}

#[test]
fn only_lock_waits_and_conflicts_are_busy() {
    assert!(matches!(db(sqlx::Error::RowNotFound), DelegationError::Core(_)));
    assert!(!is_busy(&sqlx::Error::PoolTimedOut));
}

#[test]
fn request_debug_output_never_shows_secrets() {
    let exchange = ExchangeRequest {
        client_id: uuid::Uuid::nil(),
        code: "sra1_secret-code",
        code_verifier: "verifier-secret-verifier-secret-verifier-secret",
        redirect_uri: Some("https://claude.ai/cb"),
        resources: &[],
    };
    let shown = format!("{exchange:?}");
    assert!(!shown.contains("secret"), "{shown}");
    assert!(shown.contains("claude.ai"));
    let refresh = RefreshRequest {
        client_id: uuid::Uuid::nil(),
        refresh_token: "srf1_secret-refresh",
        scope: None,
        resources: &[],
    };
    assert!(!format!("{refresh:?}").contains("secret"));
}

#[test]
fn list_cursors_round_trip_and_refuse_anything_else() {
    let cursor = ListCursor::after(
        Timestamp::from_microsecond(1_796_392_863_373_598).expect("time"),
        Uuid::from_u128(0x0193_0000_0000_7000_8000_0000_0000_0042),
    );
    let wire = cursor.encode();
    assert_eq!(wire.len(), 34);
    assert_eq!(wire.parse::<ListCursor>(), Ok(cursor));
    let mut flipped = wire.clone().into_bytes();
    flipped[0] = if flipped[0] == b'A' { b'B' } else { b'A' };
    let flipped = String::from_utf8(flipped).expect("ascii");
    for tampered in [
        String::new(),
        wire[1..].to_owned(),
        format!("{wire}A"),
        format!(" {wire}"),
        wire.replace('A', "+"),
        flipped,
        "not a cursor".to_owned(),
    ] {
        assert_eq!(tampered.parse::<ListCursor>(), Err(InvalidListCursor), "{tampered:?}");
    }
    assert_eq!(ListLimit::new(0), None);
    assert_eq!(ListLimit::new(201), None);
    assert_eq!(ListLimit::new(200).map(ListLimit::get), Some(200));
    assert_eq!(ListLimit::DEFAULT.get(), 50);
}

#[test]
fn a_page_points_at_its_last_row_only_when_more_remain() {
    let at = |n: i64| {
        (Timestamp::from_second(n).expect("time"), Uuid::from_u128(n.unsigned_abs().into()))
    };
    let limit = ListLimit::new(2).expect("limit");
    let full = page(vec![at(1), at(2), at(3)], limit, |row| *row);
    assert_eq!(full.items, [at(1), at(2)]);
    assert_eq!(full.next, Some(ListCursor::after(at(2).0, at(2).1)));
    let last = page(vec![at(3)], limit, |row| *row);
    assert_eq!((last.items.len(), last.next), (1, None));
    let exact = page(vec![at(1), at(2)], limit, |row| *row);
    assert_eq!(exact.next, None, "exactly the limit: nothing more was fetched");
}
