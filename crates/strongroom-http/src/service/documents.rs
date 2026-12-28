//! Client ID Metadata Documents: fetched once, remembered while fresh.
//!
//! A namespace that accepts them resolves a URL-form client identifier to the
//! client its document describes. The fetch and the admission are paid on the
//! first sight of a URL and again when what was learned goes stale; in between
//! the identifier maps straight to its client. Failures and invalid documents
//! are never remembered (draft-ietf-oauth-client-id-metadata-document §4.4).

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use strongroom::oauth::metadata_document::{self, DocumentError, MAX_DOCUMENT_BYTES};
use strongroom::oauth::registration::ClientMetadata;
use uuid::Uuid;

use crate::fetch::{FetchError, Fetcher};

/// One fetch, connection and body included.
const DEADLINE: Duration = Duration::from_secs(3);
/// How long a document is trusted when its server names no lifetime.
const DEFAULT_FRESH: Duration = Duration::from_mins(5);
/// The bounds on the lifetime a server may name: short enough that a changed
/// document is seen within a day, long enough that one client cannot make
/// every authorization a fetch.
const MIN_FRESH: Duration = Duration::from_mins(1);
const MAX_FRESH: Duration = Duration::from_hours(24);
/// Identifiers remembered at once.
const CAPACITY: usize = 4096;
/// Make room for several admissions without discarding the whole cache.
const EVICTION_BATCH: usize = CAPACITY / 16;

/// Why a document did not describe a client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Refusal {
    Unavailable(FetchError),
    Invalid(DocumentError),
}

pub(super) struct Documents {
    fetcher: Fetcher,
    fresh: Mutex<HashMap<String, (Uuid, Instant)>>,
}

impl std::fmt::Debug for Documents {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Documents").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests;

impl Documents {
    pub(super) fn new(fetcher: Fetcher) -> Self {
        Self { fetcher, fresh: Mutex::default() }
    }

    /// The client a URL was last resolved to, while that is still fresh.
    pub(super) fn known(&self, client_id: &str) -> Option<Uuid> {
        let fresh = self.fresh.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        fresh.get(client_id).filter(|(_, until)| *until > Instant::now()).map(|(client, _)| *client)
    }

    /// Fetches and validates the document at `client_id`.
    pub(super) async fn fetch(
        &self,
        client_id: &str,
    ) -> Result<(ClientMetadata, Duration), Refusal> {
        let fetched = self
            .fetcher
            .json(client_id, MAX_DOCUMENT_BYTES, DEADLINE)
            .await
            .map_err(Refusal::Unavailable)?;
        let metadata =
            metadata_document::validate(client_id, &fetched.body).map_err(Refusal::Invalid)?;
        let fresh = fetched.max_age.unwrap_or(DEFAULT_FRESH).clamp(MIN_FRESH, MAX_FRESH);
        Ok((metadata, fresh))
    }

    /// Remembers which client `client_id` resolved to, for `fresh`.
    pub(super) fn remember(&self, client_id: &str, client: Uuid, fresh: Duration) {
        let now = Instant::now();
        let mut known = self.fresh.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = (client, now + fresh);
        if let Some(current) = known.get_mut(client_id) {
            *current = entry;
            return;
        }
        if known.len() >= CAPACITY {
            known.retain(|_, (_, until)| *until > now);
        }
        if known.len() >= CAPACITY {
            // Arbitrary victims keep lookups free of recency bookkeeping.
            known.extract_if(|_, _| true).take(EVICTION_BATCH).for_each(drop);
        }
        known.insert(client_id.to_owned(), entry);
    }

    /// Forgets `client_id`: its client is gone, so the next sight refetches.
    pub(super) fn forget(&self, client_id: &str) {
        self.fresh.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(client_id);
    }
}
