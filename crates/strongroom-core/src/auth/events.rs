//! The event feed: one namespace's account events in commit-safe order.
//!
//! Each event records the ID of the transaction that wrote it. The feed only
//! returns events of transactions older than the oldest one still running, so
//! a transaction that started first and commits last can never be skipped by a
//! cursor that already moved past a later one. Order is `(transaction, id)`.
//!
//! A cursor naming a transaction the database has not reached yet (after a
//! restore, a failover to a lagging replica, or a logical copy to another
//! server) is refused, never silently waited on: the consumer must reset.

use std::fmt;
use std::str::FromStr;

use base64ct::{Base64UrlUnpadded, Encoding};
use jiff::Timestamp;
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use super::session::SessionScope;
use crate::error::Error;

/// Event types the feed leaves out: per-request session noise that stays in
/// the audit log. Every other type is an account event the feed carries, so a
/// new one needs no index rebuild.
pub const FEED_EXCLUDED: [&str; 2] = ["Issue", "Rotate"];

/// Records a refused ceremony as the app's `event` (`PasskeyRejected`,
/// `OidcRejected`), with `reason` and nothing the caller presented.
pub(super) async fn record_app_rejection(
    pool: &PgPool,
    scope: SessionScope,
    event: &'static str,
    reason: &'static str,
) -> Result<(), Error> {
    sqlx::query(
        "INSERT INTO events (org_id, app_id, actor_type, subject_type, subject_id, event_type, at, meta)
         SELECT org_id, id, 'system', 'app', id, $3, clock_timestamp(),
                jsonb_build_object('reason', $4::text)
         FROM apps WHERE org_id = $1 AND id = $2",
    ).bind(scope.org_id).bind(scope.app_id).bind(event).bind(reason).execute(pool).await?;
    Ok(())
}

/// A position in the feed: after this event. Opaque on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EventCursor {
    xact: u64,
    id: Uuid,
}

/// A cursor string this build did not issue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid event cursor")]
pub struct InvalidCursor;

/// Events per page: 1 to 500.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EventLimit(u16);

/// One account event. `meta` is a JSON object holding no secrets, hashes or
/// tokens: the session, credential or token it concerns and similar IDs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub id: Uuid,
    pub event_type: String,
    pub user_id: Option<Uuid>,
    pub identity_id: Option<Uuid>,
    pub at: Timestamp,
    pub meta: String,
    pub cursor: EventCursor,
}

/// A page of events and the cursor after its last one; `None` when the page
/// is empty, in which case the caller keeps its cursor and asks again later.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventPage {
    pub events: Vec<Event>,
    pub next: Option<EventCursor>,
    /// When the oldest event the namespace's feed still holds happened, or
    /// `None` when it holds none. Retention prunes from here: a consumer whose
    /// last event is older than this has lost the events in between.
    pub oldest_at: Option<Timestamp>,
}

/// Why a page could not be read.
#[derive(Debug, thiserror::Error)]
pub enum FeedError {
    /// The cursor names a transaction this database has not reached: it was
    /// restored, failed over or copied. Events after it would never come.
    #[error("event cursor is ahead of the database")]
    CursorAhead,
    #[error(transparent)]
    Core(#[from] Error),
}

#[derive(FromRow)]
struct EventRow {
    id: Uuid,
    event_type: String,
    user_id: Option<Uuid>,
    identity_id: Option<Uuid>,
    at: jiff_sqlx::Timestamp,
    meta: String,
    xact: String,
}

/// The predicates must stay identical to `events_feed_idx` in migration 011,
/// or the planner cannot use it.
macro_rules! feed_sql {
    ($after:literal) => {
        concat!(
            "SELECT e.id, e.event_type, e.user_id, e.identity_id, e.at,
       (coalesce(e.meta, '{}'::jsonb) || CASE
            WHEN e.subject_type IN ('session', 'credential', 'token') AND e.subject_id IS NOT NULL
            THEN jsonb_build_object(e.subject_type || '_id', e.subject_id)
            ELSE '{}'::jsonb END)::text AS meta,
       e.xact_id::text AS xact
FROM events e
WHERE e.app_id = $1 AND e.org_id = $2 AND e.xact_id IS NOT NULL
  AND e.event_type NOT IN ('Issue', 'Rotate')
  AND e.xact_id < pg_snapshot_xmin(pg_current_snapshot())",
            $after,
            "
ORDER BY e.xact_id, e.id
LIMIT $3"
        )
    };
}

const FIRST_PAGE_SQL: &str = feed_sql!("");
const NEXT_PAGE_SQL: &str = feed_sql!("\n  AND (e.xact_id, e.id) > ($4::text::xid8, $5::uuid)");

/// Every ID this server has handed out is below the snapshot's `xmax`, so a
/// cursor at or past it came from somewhere else in time.
const CURSOR_AHEAD_SQL: &str = "SELECT $1::text::xid8 >= pg_snapshot_xmax(pg_current_snapshot())";

/// The feed index's first entry for the namespace; its predicate is the feed's.
const OLDEST_SQL: &str = "\
SELECT e.at FROM events e
WHERE e.app_id = $1 AND e.org_id = $2 AND e.xact_id IS NOT NULL
  AND e.event_type NOT IN ('Issue', 'Rotate')
ORDER BY e.xact_id, e.id
LIMIT 1";

impl EventCursor {
    const VERSION: u8 = 1;
    const LEN: usize = 1 + 8 + 16;

    /// The opaque wire form.
    #[must_use]
    pub fn encode(&self) -> String {
        let mut bytes = [0; Self::LEN];
        bytes[0] = Self::VERSION;
        bytes[1..9].copy_from_slice(&self.xact.to_be_bytes());
        bytes[9..].copy_from_slice(self.id.as_bytes());
        Base64UrlUnpadded::encode_string(&bytes)
    }
}

impl FromStr for EventCursor {
    type Err = InvalidCursor;

    fn from_str(wire: &str) -> Result<Self, Self::Err> {
        // 25 bytes are 34 unpadded base64url characters; bound before decoding.
        (wire.len() == 34).ok_or(InvalidCursor)?;
        let mut bytes = [0; Self::LEN];
        let decoded = Base64UrlUnpadded::decode(wire, &mut bytes).map_err(|_| InvalidCursor)?;
        (decoded.len() == Self::LEN && bytes[0] == Self::VERSION).ok_or(InvalidCursor)?;
        let (xact, id) = bytes[1..].split_at(8);
        Ok(Self {
            xact: u64::from_be_bytes(xact.try_into().map_err(|_| InvalidCursor)?),
            id: Uuid::from_slice(id).map_err(|_| InvalidCursor)?,
        })
    }
}

impl fmt::Display for EventCursor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.encode())
    }
}

impl EventLimit {
    pub const DEFAULT: Self = Self(100);
    pub const MAX: u16 = 500;

    /// A page size from 1 to [`Self::MAX`].
    #[must_use]
    pub const fn new(limit: u16) -> Option<Self> {
        if limit >= 1 && limit <= Self::MAX { Some(Self(limit)) } else { None }
    }

    #[must_use]
    pub const fn get(self) -> u16 {
        self.0
    }
}

/// Reads the next page of `scope`'s feed after `after`, or from its start.
///
/// No locks. A long-running transaction anywhere on the server delays the feed
/// (its events, and every later one, wait for it) but never makes it skip an
/// event.
///
/// # Errors
///
/// [`FeedError::CursorAhead`] for a cursor from a later point in the
/// database's history; [`FeedError::Core`] on query failure.
pub async fn list_events(
    pool: &PgPool,
    scope: SessionScope,
    after: Option<EventCursor>,
    limit: EventLimit,
) -> Result<EventPage, FeedError> {
    if let Some(cursor) = after {
        let ahead: bool = sqlx::query_scalar(CURSOR_AHEAD_SQL)
            .bind(cursor.xact.to_string())
            .fetch_one(pool)
            .await
            .map_err(Error::from)?;
        (!ahead).ok_or(FeedError::CursorAhead)?;
    }
    let query =
        sqlx::query_as::<_, EventRow>(if after.is_some() { NEXT_PAGE_SQL } else { FIRST_PAGE_SQL })
            .bind(scope.app_id)
            .bind(scope.org_id)
            .bind(i64::from(limit.get()));
    let query = match after {
        Some(cursor) => query.bind(cursor.xact.to_string()).bind(cursor.id),
        None => query,
    };
    let events = query
        .fetch_all(pool)
        .await
        .map_err(Error::from)?
        .into_iter()
        .map(Event::try_from)
        .collect::<Result<Vec<_>, _>>()?;
    let next = events.last().map(|event| event.cursor);
    let oldest: Option<jiff_sqlx::Timestamp> = sqlx::query_scalar(OLDEST_SQL)
        .bind(scope.app_id)
        .bind(scope.org_id)
        .fetch_optional(pool)
        .await
        .map_err(Error::from)?;
    Ok(EventPage { events, next, oldest_at: oldest.map(jiff_sqlx::Timestamp::to_jiff) })
}

impl TryFrom<EventRow> for Event {
    type Error = Error;

    fn try_from(row: EventRow) -> Result<Self, Error> {
        let xact = row.xact.parse().map_err(|_| {
            Error::Db(sqlx::Error::Protocol("unsupported transaction ID in the event feed".into()))
        })?;
        Ok(Self {
            id: row.id,
            event_type: row.event_type,
            user_id: row.user_id,
            identity_id: row.identity_id,
            at: row.at.to_jiff(),
            meta: row.meta,
            cursor: EventCursor { xact, id: row.id },
        })
    }
}

#[cfg(test)]
mod tests;
