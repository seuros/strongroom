use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Mutex;

use serde_json::json;

use super::*;
use crate::login::OidcUnlink;

const TOKEN: &str = "sr1_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
const NEXT: &str = "sr1_ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8";
const SESSION: &str = "00000000-0000-7000-8000-000000000011";
const USER: &str = "00000000-0000-7000-8000-000000000003";
const DEVICE: &str = "00000000-0000-7000-8000-000000000021";

/// MOCKED: answers from a script and records what it was sent.
#[derive(Default)]
struct Scripted {
    answers: Mutex<VecDeque<PublicResponse>>,
    seen: Mutex<Vec<PublicRequest>>,
}

impl Scripted {
    fn answer(self, status: u16, body: &serde_json::Value, cookies: &[&str]) -> Self {
        self.queue(status, body, cookies);
        self
    }

    fn queue(&self, status: u16, body: &serde_json::Value, cookies: &[&str]) {
        let body = if body.is_null() { Vec::new() } else { body.to_string().into_bytes() };
        self.answers.lock().expect("script").push_back(PublicResponse {
            answer: WireResponse { status, retry_after: Some(Duration::from_secs(7)), body },
            session: SessionToken::from_cookies(cookies),
        });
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
async fn every_sign_in_declares_its_device_and_reads_the_one_linked() {
    let linked = json!({
        "session_id": SESSION, "user_id": USER, "expires_at": "2027-01-01T00:00:00Z",
        "identity_verified": true, "device_id": DEVICE,
    });
    let cookie = format!("sr_users={TOKEN}; Path=/");
    let device = DeviceDeclaration { id: "d1", label: "Pixel 9", kind: DeviceKind::Native };
    let declared = json!({"id": "d1", "label": "Pixel 9", "kind": "native"});
    let proof = json!({"id": "k"});
    let factor = PasskeyAssertion { challenge: Some("c1"), ceremony: "cer", assertion: &proof };
    let passwordless = PasskeyAssertion { challenge: None, ..factor };
    let oidc = OidcAssertion { provider: "p", id_token: "t", nonce: "n" };

    let script = Scripted::default();
    let members = client(&script);
    let visitor = None;
    for (path, mut fields) in [
        (
            "/auth/login",
            json!({"identity_kind": "email", "identity": "a@b.test", "password": "pw"}),
        ),
        ("/auth/mfa", json!({"challenge": "c1", "code": "123456"})),
        (
            "/auth/mfa/passkey/finish",
            json!({"challenge": "c1", "ceremony": "cer", "assertion": proof}),
        ),
        ("/auth/passkey/finish", json!({"ceremony": "cer", "assertion": proof})),
        ("/auth/oidc", json!({"provider": "p", "id_token": "t", "nonce": "n"})),
    ] {
        script.queue(200, &linked, &[&cookie]);
        let device = Some(device);
        let login = match path {
            "/auth/login" => {
                members.login_on(IdentityKind::Email, "a@b.test", "pw", device, visitor).await
            }
            "/auth/mfa" => members.second_factor("c1", "123456", device, visitor).await,
            "/auth/mfa/passkey/finish" => members.passkey(&factor, device, visitor).await,
            "/auth/passkey/finish" => members.passkey(&passwordless, device, visitor).await,
            _ => members.federated_login(&oidc, device, visitor).await,
        };
        let Ok(Login::Session { issued, .. }) = login else { panic!("{path}: a session") };
        assert_eq!(issued.device_id.map(|id| id.to_string()).as_deref(), Some(DEVICE), "{path}");
        fields["device"] = declared.clone();
        let (_, sent_to, body, ..) = sent(&script);
        assert_eq!((sent_to, body), (format!("/accounts/users{path}"), Some(fields)));
    }

    // Without a device the body is the assertion alone, and a federated
    // sign-in may owe a second factor like a password one.
    script.queue(202, &json!({"mfa_required": true, "challenge": "c2"}), &[]);
    let owed = members.federated_login(&oidc, None, visitor).await;
    assert!(matches!(owed, Ok(Login::SecondFactor(owed)) if owed.challenge == "c2"));
    assert_eq!(sent(&script).2, Some(json!({"provider": "p", "id_token": "t", "nonce": "n"})));

    // Passkey options: passwordless without a challenge, a factor with one.
    let options = json!({"ceremony": "cer", "options": {}});
    for (challenge, path, body) in [
        (None, "/accounts/users/auth/passkey/begin", json!({})),
        (Some("c1"), "/accounts/users/auth/mfa/passkey/begin", json!({"challenge": "c1"})),
    ] {
        script.queue(200, &options, &[]);
        let begun = members.begin_passkey(challenge, visitor).await.expect("options");
        assert_eq!(begun.ceremony, "cer");
        let (_, sent_to, sent_body, ..) = sent(&script);
        assert_eq!((sent_to.as_str(), sent_body), (path, Some(body)));
    }
}

#[tokio::test]
async fn guarded_changes_present_the_session_and_their_proof() {
    let script = Scripted::default();
    let members = client(&script);
    let token = token();
    let proof_json = json!({"id": "k"});
    let proof = OidcStepUp {
        password: Some("pw"),
        ceremony: Some("cer"),
        assertion: Some(&proof_json),
        code: None,
    };
    let stepped = json!({"password": "pw", "ceremony": "cer", "assertion": proof_json});
    let with = |extra: serde_json::Value| {
        let mut body = stepped.clone();
        body.as_object_mut().expect("object").extend(extra.as_object().expect("object").clone());
        body
    };
    let options = json!({"ceremony": "cer", "options": {}});
    let sent_to = |path: &str, body: serde_json::Value| {
        let (method, sent_path, sent_body, bearer, _) = sent(&script);
        assert_eq!((method, sent_path), (Method::Post, format!("/accounts/users{path}")));
        assert_eq!((sent_body, bearer), (Some(body), Some(TOKEN.to_owned())), "{path}");
    };

    script.queue(200, &options, &[]);
    members.begin_passkey_step_up(&token).await.expect("step-up");
    sent_to("/auth/passkey/step-up/begin", json!({}));

    script.queue(200, &options, &[]);
    members.begin_passkey_registration(&token, &proof, Some("Ada")).await.expect("options");
    sent_to("/auth/passkey/register/begin", with(json!({"display_name": "Ada"})));

    script.queue(200, &options, &[]);
    members.begin_security_key_registration(&token, &proof, None).await.expect("options");
    sent_to("/auth/passkey/register/begin", with(json!({"second_factor_only": true})));

    script.queue(201, &json!({"credential_id": DEVICE, "recovery_codes": []}), &[]);
    let registration =
        PasskeyRegistration { ceremony: "cer", attestation: &proof_json, label: "Key" };
    let registered = members.register_passkey(&token, &registration).await.expect("registered");
    assert_eq!(registered.credential_id.to_string(), DEVICE);
    sent_to(
        "/auth/passkey/register/finish",
        json!({"ceremony": "cer", "attestation": proof_json, "label": "Key"}),
    );

    let id = registered.credential_id;
    script.queue(204, &serde_json::Value::Null, &[]);
    let removal = PasskeyRemove {
        credential_id: id,
        proof: OidcStepUp { password: Some("pw"), ..OidcStepUp::default() },
    };
    members.remove_passkey(&token, &removal).await.expect("removed");
    sent_to("/auth/passkey/remove", json!({"credential_id": DEVICE, "password": "pw"}));

    script.queue(201, &json!({"identity_id": DEVICE}), &[]);
    let link = OidcLink {
        assertion: OidcAssertion { provider: "p", id_token: "t", nonce: "n" },
        proof: OidcStepUp { code: Some("123456"), ..OidcStepUp::default() },
    };
    assert_eq!(members.link_oidc(&token, &link).await.expect("linked"), id);
    sent_to(
        "/oidc/link",
        json!({"provider": "p", "id_token": "t", "nonce": "n", "code": "123456"}),
    );

    script.queue(204, &serde_json::Value::Null, &[]);
    let unlink =
        OidcUnlinkRequest { target: OidcUnlink { identity_id: id }, proof: OidcStepUp::default() };
    members.unlink_oidc(&token, &unlink).await.expect("unlinked");
    sent_to("/oidc/unlink", json!({"identity_id": DEVICE}));

    let minted = json!({"token": "a.b.c", "token_type": "Bearer", "audience": "api", "expires_at": "2027-01-01T00:00:00Z"});
    script.queue(200, &minted, &[]);
    let audience = members.audience_token(&token, "api").await.expect("token");
    assert_eq!((audience.token.expose(), audience.audience.as_str()), ("a.b.c", "api"));
    assert!(!format!("{audience:?}").contains("a.b.c"));
    sent_to("/token", json!({"audience": "api"}));

    script.queue(409, &json!({"error": "mfa_enrolled"}), &[]);
    assert_eq!(members.begin_totp(&token).await.err(), Some(PublicError::MfaEnrolled));
}

#[tokio::test]
async fn a_managed_provider_signs_in_through_its_callback_on_a_device() {
    let script = Scripted::default();
    let members = client(&script);
    script.queue(
        200,
        &json!({"authorization_url": "https://idp.test/a", "transaction": "tx"}),
        &[],
    );
    let begun = members.begin_oidc_login("google", None).await.expect("redirect");
    assert_eq!(
        (begun.authorization_url.as_str(), begun.transaction.expose()),
        ("https://idp.test/a", "tx")
    );
    assert_eq!(sent(&script).1, "/accounts/users/auth/oidc/google/begin");

    script.queue(202, &json!({"mfa_required": true, "challenge": "c1"}), &[]);
    let callback = OidcCallback { transaction: "tx", state: "s", code: Some("c"), error: None };
    let device = DeviceDeclaration { id: "d1", label: "Pixel 9", kind: DeviceKind::Native };
    let owed = members.complete_oidc_login("google", &callback, Some(device), None).await;
    assert!(matches!(owed, Ok(Login::SecondFactor(_))));
    let (_, path, body, ..) = sent(&script);
    assert_eq!(path, "/accounts/users/auth/oidc/google/complete");
    assert_eq!(
        body,
        Some(json!({"transaction": "tx", "state": "s", "code": "c",
                    "device": {"id": "d1", "label": "Pixel 9", "kind": "native"}}))
    );

    // A provider name never reaches the path unless it is a plain name.
    for provider in ["", "a/b", "../x", "a b"] {
        let refused = members.begin_oidc_login(provider, None).await;
        assert!(matches!(refused, Err(PublicError::InvalidRequest { reason: None })), "{provider}");
    }
    assert!(script.seen.lock().expect("seen").is_empty());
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
