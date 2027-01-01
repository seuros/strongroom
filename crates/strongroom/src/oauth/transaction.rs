//! Authorization transactions.
//!
//! The validated request, kept server-side (never
//! in a cookie session, which may be client-side) between the consent page
//! and the member's decision, bound to the browser session that saw it, and
//! consumed **atomically**: of any callers racing for one transaction, at most
//! one gets it.
//!
//! The consent form carries only the transaction ID, the decision and the
//! application's CSRF proof; [`approve`] calls `/codes` with the fields of the
//! consumed transaction, never with anything the form posted.

use std::collections::HashMap;
use std::fmt;
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use base64ct::{Base64UrlUnpadded, Encoding as _};
use uuid::Uuid;

use super::authorize::{ValidatedAuthorization, redirect_back};
use super::{OAuthConfig, OAuthError};
use crate::client::{CodeRequest, Resources, ServiceClient, ServiceError, Transport};

/// How long a member has to decide, by default.
pub const DEFAULT_TTL: Duration = Duration::from_mins(10);

/// An unguessable transaction reference (32 random bytes, base64url). It is
/// bound to a browser session, so it is not a bearer secret on its own;
/// `Debug` still shows only a prefix.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct TransactionId(String);

impl TransactionId {
    /// A fresh ID from the OS random source.
    ///
    /// # Errors
    ///
    /// The OS random source failed.
    pub fn generate() -> Result<Self, getrandom::Error> {
        let mut bytes = [0_u8; 32];
        getrandom::fill(&mut bytes)?;
        Ok(Self(Base64UrlUnpadded::encode_string(&bytes)))
    }

    /// What the consent form posted back.
    #[must_use]
    pub fn from_form(value: &str) -> Self {
        Self(value.to_owned())
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for TransactionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TransactionId({}…)", self.0.get(..6).unwrap_or_default())
    }
}

/// One pending authorization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationTransaction {
    pub id: TransactionId,
    /// The application's opaque reference to the browser session that saw the
    /// consent page (a session ID or its digest).
    pub browser_session: String,
    pub request: ValidatedAuthorization,
    pub expires_at: SystemTime,
}

impl AuthorizationTransaction {
    /// A new transaction for `request`, seen by `browser_session`.
    ///
    /// # Errors
    ///
    /// The OS random source failed.
    pub fn new(
        request: ValidatedAuthorization,
        browser_session: impl Into<String>,
        ttl: Duration,
    ) -> Result<Self, getrandom::Error> {
        Ok(Self {
            id: TransactionId::generate()?,
            browser_session: browser_session.into(),
            request,
            expires_at: SystemTime::now() + ttl,
        })
    }
}

/// The store could not keep a transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the authorization transaction store is full or unavailable")]
pub struct StoreError;

/// Where transactions wait for the member's decision. Implement it over your
/// cache or database; `consume` must be atomic.
pub trait TransactionStore: Send + Sync {
    /// Keeps `transaction` until it is consumed or expires.
    fn put(
        &self,
        transaction: AuthorizationTransaction,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// Removes and returns the transaction `id` if it exists, is unexpired and
    /// belongs to `browser_session`; `None` otherwise. Of concurrent callers,
    /// at most one gets it. A caller with another browser session gets nothing
    /// and leaves it in place.
    fn consume(
        &self,
        id: &TransactionId,
        browser_session: &str,
    ) -> impl Future<Output = Option<AuthorizationTransaction>> + Send;
}

/// An in-process store: one process only, lost on restart. A reference for
/// tests and single-instance deployments.
#[derive(Debug)]
pub struct MemoryTransactionStore {
    pending: Mutex<HashMap<TransactionId, AuthorizationTransaction>>,
    capacity: usize,
}

impl MemoryTransactionStore {
    /// A store holding at most `capacity` pending transactions.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self { pending: Mutex::new(HashMap::new()), capacity }
    }

    fn pending(
        &self,
    ) -> std::sync::MutexGuard<'_, HashMap<TransactionId, AuthorizationTransaction>> {
        self.pending.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl Default for MemoryTransactionStore {
    fn default() -> Self {
        Self::new(10_000)
    }
}

impl MemoryTransactionStore {
    fn keep(&self, transaction: AuthorizationTransaction) -> Result<(), StoreError> {
        let mut pending = self.pending();
        // Consumption checks expiry independently. Sweep only when we need space.
        if pending.len() >= self.capacity {
            let now = SystemTime::now();
            pending.retain(|_, waiting| waiting.expires_at > now);
            if pending.len() >= self.capacity {
                return Err(StoreError);
            }
        }
        pending.insert(transaction.id.clone(), transaction);
        drop(pending);
        Ok(())
    }

    fn take(&self, id: &TransactionId, browser_session: &str) -> Option<AuthorizationTransaction> {
        let mut pending = self.pending();
        let owned =
            pending.get(id).is_some_and(|waiting| waiting.browser_session == browser_session);
        let taken = if owned { pending.remove(id) } else { None };
        drop(pending);
        taken.filter(|taken| taken.expires_at > SystemTime::now())
    }
}

impl TransactionStore for MemoryTransactionStore {
    fn put(
        &self,
        transaction: AuthorizationTransaction,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(self.keep(transaction))
    }

    fn consume(
        &self,
        id: &TransactionId,
        browser_session: &str,
    ) -> impl Future<Output = Option<AuthorizationTransaction>> + Send {
        std::future::ready(self.take(id, browser_session))
    }
}

/// Why an approval did not produce a redirect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalError {
    /// The member's session is gone: log in again, then authorize afresh.
    LoginRequired,
    /// The device named is not an active device of the member: the consent
    /// page's mistake, not the client's, so never redirected.
    InvalidDevice,
    /// Strongroom could not answer: show an error page.
    Unavailable,
}

/// The member approved: the `Location` that carries their code.
///
/// Asks Strongroom for a code with the transaction's fields and the member's
/// own session token, and answers the `Location` to
/// send the browser to (`code`, `state`, `iss`, in the request's
/// `response_mode`). A refusal Strongroom
/// attributes to the request is redirected back as an OAuth error.
/// `client_device_id` ties the grant to one of the member's devices, the one
/// the tokens go to.
///
/// # Errors
///
/// [`ApprovalError`] when no redirect can be made.
pub async fn approve<T: Transport>(
    client: &ServiceClient<T>,
    config: &OAuthConfig,
    transaction: &AuthorizationTransaction,
    session_token: &str,
    client_device_id: Option<Uuid>,
) -> Result<String, ApprovalError> {
    let request = &transaction.request;
    let resources = [request.resource.as_str()];
    let code = CodeRequest {
        session_token,
        client_id: &request.client_id,
        redirect_uri: &request.redirect_uri,
        resource: Resources(&resources),
        code_challenge: &request.code_challenge,
        approved_scope: &request.scope,
        client_device_id,
    };
    let error = match client.issue_code(&code).await {
        Ok(issued) => {
            return Ok(redirect_back(
                &request.redirect_uri,
                request.response_mode,
                &[("code", issued.code.expose())],
                request.state.as_deref(),
                config.issuer(),
            ));
        }
        Err(ServiceError::InvalidSession) => return Err(ApprovalError::LoginRequired),
        Err(ServiceError::InvalidRequest { reason })
            if reason.as_deref() == Some("invalid_device") =>
        {
            return Err(ApprovalError::InvalidDevice);
        }
        Err(ServiceError::InvalidTarget { .. }) => "invalid_target",
        Err(ServiceError::InvalidClient | ServiceError::InvalidRequest { .. }) => "invalid_request",
        Err(_) => return Err(ApprovalError::Unavailable),
    };
    Ok(redirect_back(
        &request.redirect_uri,
        request.response_mode,
        &[("error", error)],
        request.state.as_deref(),
        config.issuer(),
    ))
}

/// The member declined: the `Location` carrying `access_denied`.
#[must_use]
pub fn deny(config: &OAuthConfig, transaction: &AuthorizationTransaction) -> String {
    let request = &transaction.request;
    redirect_back(
        &request.redirect_uri,
        request.response_mode,
        &[("error", OAuthError::new(302, "access_denied").error)],
        request.state.as_deref(),
        config.issuer(),
    )
}
