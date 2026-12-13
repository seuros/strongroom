use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Mutex;

use serde_json::json;

use super::*;

const TOKEN: &str = "sr1_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
const NEXT: &str = "sr1_ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8";
const SESSION: &str = "00000000-0000-7000-8000-000000000011";
const USER: &str = "00000000-0000-7000-8000-000000000003";

/// MOCKED: answers from a script and records what it was sent.
#[derive(Default)]
struct Scripted {
    answers: Mutex<VecDeque<PublicResponse>>,
    seen: Mutex<Vec<PublicRequest>>,
}

impl Scripted {
    fn answer(self, status: u16, body: &serde_json::Value, cookies: &[&str]) -> Self {
        let body = if body.is_null() { Vec::new() } else { body.to_string().into_bytes() };
        self.answers.lock().expect("script").push_back(PublicResponse {
            answer: WireResponse { status, retry_after: Some(Duration::from_secs(7)), body },
            session: SessionToken::from_cookies(cookies),
        });
        self
    }
}

impl PublicTransport for &Scripted {
    fn send(
        &self,
        request: PublicRequest,
    ) -> impl Future<Output = Result<PublicResponse, TransportError>> + Send {
        self.seen.lock().expect("seen").push(request);
        let answer = self.answers.lock().expect("script").pop_front();
        std::future::ready(answer.ok_or(TransportError::Connect))
    }
}

fn client(script: &Scripted) -> PublicClient<&Scripted> {
    PublicClient::with_transport(script, "users").expect("namespace")
}

fn token() -> SessionToken {
    SessionToken::new(TOKEN).expect("token")
}

fn session() -> serde_json::Value {
    json!({
        "session_id": SESSION, "org_id": USER, "app_id": USER, "user_id": USER,
        "expires_at": "2027-01-01T00:00:00Z", "identity_verified": true,
    })
}

fn sent(
    script: &Scripted,
) -> (Method, String, Option<serde_json::Value>, Option<String>, Option<IpAddr>) {
    let request = script.seen.lock().expect("seen").pop().expect("a request was sent");
    let body = request.wire.body.as_deref().map(|body| serde_json::from_slice(body).expect("json"));
    (request.wire.method, request.wire.path, body, request.bearer, request.visitor)
}

#[tokio::test]
async fn a_login_reads_its_token_from_the_cookie_and_never_from_the_body() {
    let wire = json!({
        "session_id": SESSION, "user_id": USER,
        "expires_at": "2027-01-01T00:00:00Z", "identity_verified": true,
    });
    let cookie = format!("__Host-sr_users={TOKEN}; Path=/; HttpOnly; Secure; SameSite=Lax");
    let script = Scripted::default().answer(200, &wire, &[&cookie]);
    let visitor = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
    let login = client(&script)
        .login(IdentityKind::Username, "ada", "correct horse", Some(visitor))
        .await
        .expect("login");
    let Login::Session { token, issued } = login else { panic!("a session") };
    assert_eq!(token.expose(), TOKEN);
    assert_eq!(issued.user_id.to_string(), USER);
    assert_eq!(
        sent(&script),
        (
            Method::Post,
            "/accounts/users/auth/login".to_owned(),
            Some(
                json!({"identity_kind": "username", "identity": "ada", "password": "correct horse"})
            ),
            None,
            Some(visitor),
        )
    );

    // A second factor is owed: no session yet, and that is not an error.
    let script =
        Scripted::default().answer(200, &json!({"mfa_required": true, "challenge": "c1"}), &[]);
    let owed = client(&script).login(IdentityKind::Email, "a@example.test", "pw", None).await;
    assert!(matches!(owed, Ok(Login::SecondFactor(owed)) if owed.challenge == "c1"));

    // A success without its cookie is a broken deployment, not a login.
    let script = Scripted::default().answer(200, &wire, &[]);
    let bare = client(&script).login(IdentityKind::Username, "ada", "pw", None).await;
    assert_eq!(bare.err(), Some(PublicError::Malformed));
}

#[tokio::test]
async fn session_calls_present_the_token_as_a_bearer() {
    let script = Scripted::default().answer(200, &session(), &[]);
    let info = client(&script).me(&token()).await.expect("me");
    assert_eq!(info.session_id.to_string(), SESSION);
    assert_eq!(
        sent(&script),
        (Method::Get, "/accounts/users/me".to_owned(), None, Some(TOKEN.to_owned()), None)
    );

    let cookie = format!("sr_users={NEXT}; Path=/");
    let script = Scripted::default().answer(200, &session(), &[&cookie]);
    let rotated = client(&script).rotate(&token(), None).await.expect("rotated");
    assert_eq!(rotated.token.expose(), NEXT);
    assert_eq!(sent(&script).0, Method::Post);

    let script = Scripted::default().answer(200, &session(), &[&cookie]);
    let changed = client(&script)
        .change_password(&token(), "old one", "a new one", None)
        .await
        .expect("changed");
    assert_eq!(changed.token.expose(), NEXT);
    assert_eq!(
        sent(&script),
        (
            Method::Post,
            "/accounts/users/auth/password".to_owned(),
            Some(json!({"current_password": "old one", "new_password": "a new one"})),
            Some(TOKEN.to_owned()),
            None,
        )
    );

    let script =
        Scripted::default().answer(204, &serde_json::Value::Null, &["sr_users=; Max-Age=0"]);
    client(&script).logout(&token()).await.expect("logout");
    assert_eq!(
        sent(&script),
        (
            Method::Delete,
            "/accounts/users/auth/logout".to_owned(),
            None,
            Some(TOKEN.to_owned()),
            None
        )
    );
}

#[tokio::test]
async fn refusals_keep_their_documented_meaning() {
    let cases = [
        (401, json!({"error": "invalid credentials"}), PublicError::InvalidCredentials),
        (401, json!({"error": "invalid session"}), PublicError::InvalidSession),
        (409, json!({"error": "identity_unverified"}), PublicError::IdentityUnverified),
        (409, json!({"error": "credential_changed"}), PublicError::CredentialChanged),
        (
            422,
            json!({"error": "invalid_password", "reason": "too_short"}),
            PublicError::InvalidPassword { reason: "too_short".to_owned() },
        ),
        (
            429,
            json!({"error": "password change rate limited"}),
            PublicError::RateLimited { retry_after: Duration::from_secs(7) },
        ),
        (503, json!({"error": "busy"}), PublicError::Busy { retry_after: Duration::from_secs(7) }),
        (403, json!({"error": "forbidden"}), PublicError::Forbidden),
        (
            418,
            json!({"error": "teapot"}),
            PublicError::Unexpected { status: 418, code: Some("teapot".to_owned()) },
        ),
    ];
    for (status, body, expected) in cases {
        let script = Scripted::default().answer(status, &body, &[]);
        let refused = client(&script).change_password(&token(), "a", "b", None).await;
        assert_eq!(refused.err(), Some(expected), "{status} {body}");
    }
    assert!(PublicError::Busy { retry_after: Duration::ZERO }.is_retryable());
    assert!(!PublicError::InvalidSession.is_retryable());
    let unreachable = client(&Scripted::default()).me(&token()).await;
    assert_eq!(unreachable.err(), Some(PublicError::Transport(TransportError::Connect)));
}

#[test]
fn tokens_are_shaped_redacted_and_found_only_when_unambiguous() {
    assert_eq!(format!("{:?}", token()), "SessionToken(sr1_<redacted>)");
    for bad in ["", "sr1_", "srd1_abc", "sr1_a b", "sr1_a\r\nx-evil: 1", "sr1_é"] {
        assert_eq!(SessionToken::new(bad), Err(InvalidSessionToken), "{bad:?}");
    }
    let session = format!("sr_users={TOKEN}; HttpOnly");
    assert_eq!(SessionToken::from_cookies(&["theme=dark", &session]), Some(token()));
    assert_eq!(SessionToken::from_cookies(&["sr_users=; Max-Age=0"]), None);
    assert_eq!(SessionToken::from_cookies::<&str>(&[]), None);
    let other = format!("sr_admin={NEXT}");
    assert_eq!(SessionToken::from_cookies(&[&session, &other]), None);
    assert!(PublicClient::with_transport(&Scripted::default(), "Users").is_err());
    assert!(PublicClient::new("https://strongroom.example", "users").is_err());
}
