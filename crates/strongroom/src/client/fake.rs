//! MOCKED: a transport that answers from a script and records what it was
//! sent, for unit tests that must not open sockets.

use std::collections::VecDeque;
use std::sync::Mutex;

use super::{Method, Transport, TransportError, WireRequest, WireResponse};

/// One recorded request: method, path, JSON body, key.
pub type Seen = (Method, String, Option<serde_json::Value>, String);

#[derive(Debug, Default)]
pub struct Scripted {
    answers: Mutex<VecDeque<Result<WireResponse, TransportError>>>,
    pub seen: Mutex<Vec<Seen>>,
}

impl Scripted {
    /// Queues an answer with `status` and a JSON `body`.
    pub fn answer(&self, status: u16, body: &serde_json::Value) -> &Self {
        let body = if body.is_null() { Vec::new() } else { body.to_string().into_bytes() };
        self.queue(Ok(WireResponse { status, retry_after: None, body }))
    }

    pub fn queue(&self, answer: Result<WireResponse, TransportError>) -> &Self {
        self.answers.lock().expect("script").push_back(answer);
        self
    }

    pub fn last(&self) -> Seen {
        self.seen.lock().expect("seen").last().cloned().expect("a request was sent")
    }
}

impl Transport for Scripted {
    fn send(
        &self,
        request: WireRequest,
        key: &str,
    ) -> impl Future<Output = Result<WireResponse, TransportError>> + Send {
        let body =
            request.body.as_deref().map(|body| serde_json::from_slice(body).expect("JSON body"));
        self.seen.lock().expect("seen").push((request.method, request.path, body, key.to_owned()));
        let answer = self.answers.lock().expect("script").pop_front().expect("a scripted answer");
        std::future::ready(answer)
    }
}

pub const KEY: &str = "srk1_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

/// A client of namespace `users` over `transport`.
pub fn client(transport: Scripted) -> super::ServiceClient<Scripted> {
    super::ServiceClient::with_transport(
        transport,
        "users",
        super::ServiceKey::new(KEY).expect("key"),
    )
    .expect("namespace")
}
