//! Requests and answers of the service API, field for field as on the wire.
//! Request structs borrow; any that carry a secret redact it in `Debug`.

use std::fmt;

use jiff::Timestamp;
use serde::ser::{SerializeSeq, Serializer};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::Secret;

/// A `resource` parameter: one value is sent as a string, several as an
/// array, none not at all (the wire accepts either form; see the README).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Resources<'a>(pub &'a [&'a str]);

impl Resources<'_> {
    /// Whether the field is omitted.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl Serialize for Resources<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            [one] => serializer.serialize_str(one),
            many => {
                let mut seq = serializer.serialize_seq(Some(many.len()))?;
                for resource in many {
                    seq.serialize_element(resource)?;
                }
                seq.end()
            }
        }
    }
}

macro_rules! redacted {
    ($name:ident { $($shown:ident),* } hides { $($hidden:ident),* }) => {
        impl fmt::Debug for $name<'_> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($name))
                    $(.field(stringify!($shown), &self.$shown))*
                    $(.field(stringify!($hidden), &"<redacted>"))*
                    .finish()
            }
        }
    };
}

#[derive(Serialize)]
pub(super) struct UserBody {
    pub user_id: Uuid,
}

#[derive(Serialize)]
pub(super) struct TokenAction<'a> {
    pub session_token: &'a str,
    pub token_id: Uuid,
}

/// `POST /registrations`.
#[derive(Clone, Copy, Serialize)]
pub struct Registration<'a> {
    pub external_id: &'a str,
    pub identity_kind: &'a str,
    pub identity: &'a str,
    /// For email, `None` omits the password until a recovery link sets it
    /// after verification. Usernames require a password. `Some("")` is
    /// refused by the password policy for either kind.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<&'a str>,
}
redacted!(Registration { external_id, identity_kind } hides { identity, password });

/// A registration's receipt.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Registered {
    pub user_id: Uuid,
    pub identity_id: Uuid,
    pub identity_state: String,
    /// `201` (a new account) rather than `200` (a replay of its receipt).
    #[serde(skip)]
    pub created: bool,
}

/// A verification link's secret and expiry.
#[derive(Debug, PartialEq, Eq, Deserialize)]
pub struct IssuedLink {
    pub token: Secret,
    pub expires_at: Timestamp,
}

/// A recovery link's secret, expiry and member.
#[derive(Debug, PartialEq, Eq, Deserialize)]
pub struct IssuedRecovery {
    pub token: Secret,
    pub expires_at: Timestamp,
    pub user_id: Uuid,
}

/// What a suspension did.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Suspension {
    pub state: String,
    pub changed: bool,
    pub revoked_sessions: u64,
}

/// What a reinstatement did.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Reinstatement {
    pub state: String,
    pub changed: bool,
}

/// What a username change did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub struct UsernameChange {
    /// The identity that carries the name: the same before and after.
    pub identity_id: Uuid,
    /// `false` when it was the member's name already.
    pub changed: bool,
}

/// What closing an account did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub struct Closure {
    /// `false` when the account was closed already: nothing changed.
    pub changed: bool,
    /// How many live sessions ended.
    pub revoked_sessions: u64,
}

/// One live session of a member: a sign-in, as its current row describes it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct LiveSession {
    /// The current row: what `/me` names for the session that presents it.
    pub session_id: Uuid,
    /// The sign-in, constant across rotations. What a revocation takes.
    pub family_id: Uuid,
    pub signed_in_at: Timestamp,
    /// When the session last rotated; `None` if it never did.
    pub rotated_at: Option<Timestamp>,
    pub expires_at: Timestamp,
    /// How it authenticated: `pwd`, then `otp` or `recovery` with a second factor.
    pub amr: Vec<String>,
    /// The device the sign-in was linked to, if the login declared one.
    #[serde(default)]
    pub device_id: Option<Uuid>,
}

/// One active device of a member: where they sign in, as the application
/// declared it at login. A label for listing and revocation, never proof.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Device {
    pub device_id: Uuid,
    /// The application's own identifier for it.
    pub external_id: String,
    pub label: String,
    /// `browser`, `native`, `cli` or `other`.
    pub kind: String,
    pub created_at: Timestamp,
    /// The last sign-in that declared it.
    pub last_seen_at: Timestamp,
    /// Live sessions linked to it.
    pub sessions: u64,
    /// Live delegated grants issued to it.
    pub grants: u64,
}

/// One active passkey or security key of a member. A credential, not a
/// device: a hardware key roams between them.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Passkey {
    /// What [`crate::public::PublicClient::remove_passkey`] takes.
    pub credential_id: Uuid,
    pub label: String,
    pub created_at: Timestamp,
    pub last_used_at: Option<Timestamp>,
    /// A second factor and step-up proof only: it never signs in alone.
    pub second_factor_only: bool,
    /// Whether the authenticator may sync the credential to other devices.
    pub backup_eligible: bool,
    /// Whether it is synced now.
    pub backed_up: bool,
    /// The authenticator model its attestation proved, when the namespace
    /// asked for one at registration.
    pub aaguid: Option<Uuid>,
    /// That model's configured name, while the namespace still lists it.
    pub model: Option<String>,
}

/// What revoking a device ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub struct DeviceRevocation {
    /// `false` for an unknown device, another member's, or one revoked already.
    pub revoked: bool,
    pub revoked_sessions: u64,
    pub revoked_grants: u64,
}

/// One account event of the feed.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Event {
    pub id: Uuid,
    #[serde(rename = "type")]
    pub event_type: String,
    pub user_id: Option<Uuid>,
    pub identity_id: Option<Uuid>,
    pub at: Timestamp,
    pub meta: serde_json::Value,
}

/// A page of the feed and the cursor after it (`None`: keep yours).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct EventPage {
    pub events: Vec<Event>,
    pub next: Option<String>,
    pub oldest_at: Option<Timestamp>,
}

/// A registered client, as `POST /delegation/clients` answers.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct RegisteredClient {
    pub client_id: Uuid,
    pub name: String,
    pub redirect_uris: Vec<String>,
}

/// A client, as `GET /delegation/clients/{id}` answers.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ClientInfo {
    pub client_id: Uuid,
    pub name: String,
    pub redirect_uris: Vec<String>,
    /// `dynamic` (an unverified label) or `preregistered`.
    pub origin: String,
}

/// `POST /delegation/authorizations/check`: the parsed authorization request.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct AuthorizationCheck<'a> {
    pub client_id: &'a str,
    pub response_type: &'a str,
    pub redirect_uri: &'a str,
    #[serde(skip_serializing_if = "Resources::is_empty")]
    pub resource: Resources<'a>,
    pub code_challenge: &'a str,
    pub code_challenge_method: &'a str,
    pub scope: &'a str,
}

/// What an authorization request may proceed with.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Approval {
    /// The concrete redirect URI to store and send the member back to.
    pub redirect_uri: String,
    pub client_name: String,
    /// `dynamic`: show `client_name` as an unverified label.
    pub client_origin: String,
}

/// Why Strongroom refused an authorization request.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct CheckRefusal {
    /// `invalid_request` or `invalid_target`.
    pub error: String,
    /// `unknown_client`, `redirect_mismatch`, `missing_resource`,
    /// `several_resources`, `unlisted_resource`, `unsupported_response_type`,
    /// `invalid_challenge` or `invalid_scope`.
    pub reason: Option<String>,
    /// The concrete redirect URI Strongroom matched against the client's
    /// registration: present exactly when the refusal may be sent back to
    /// the client, and the only URI an adapter may redirect to.
    pub redirect_uri: Option<String>,
}

/// `POST /delegation/codes`: the fields of the validated transaction, and the
/// member's own session token.
#[derive(Clone, Copy, Serialize)]
pub struct CodeRequest<'a> {
    pub session_token: &'a str,
    pub client_id: &'a str,
    pub redirect_uri: &'a str,
    pub resource: Resources<'a>,
    pub code_challenge: &'a str,
    pub approved_scope: &'a str,
    /// The member's device the grant is for: the one that receives the
    /// tokens, not the one that consented. Revoking the device ends the grant.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_device_id: Option<Uuid>,
}
redacted!(CodeRequest { client_id, redirect_uri, resource, code_challenge, approved_scope, client_device_id } hides { session_token });

/// A code to send back to the client, once.
#[derive(Debug, PartialEq, Eq, Deserialize)]
pub struct IssuedCode {
    pub code: Secret,
    pub expires_at: Timestamp,
}

/// `POST /delegation/exchanges`.
#[derive(Clone, Copy, Serialize)]
pub struct ExchangeRequest<'a> {
    pub client_id: &'a str,
    pub code: &'a str,
    pub code_verifier: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redirect_uri: Option<&'a str>,
    #[serde(skip_serializing_if = "Resources::is_empty")]
    pub resource: Resources<'a>,
}
redacted!(ExchangeRequest { client_id, redirect_uri, resource } hides { code, code_verifier });

/// `POST /delegation/refreshes`.
#[derive(Clone, Copy, Serialize)]
pub struct RefreshRequest<'a> {
    pub client_id: &'a str,
    pub refresh_token: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<&'a str>,
    #[serde(skip_serializing_if = "Resources::is_empty")]
    pub resource: Resources<'a>,
}
redacted!(RefreshRequest { client_id, scope, resource } hides { refresh_token });

/// A grant's fresh secrets, to hand to the client once.
#[derive(Debug, PartialEq, Eq, Deserialize)]
pub struct GrantTokens {
    pub grant_id: Uuid,
    pub access_token: Secret,
    pub access_expires_at: Timestamp,
    pub refresh_token: Secret,
    pub refresh_expires_at: Timestamp,
    pub resource: String,
    /// The access token's scope.
    pub scope: String,
}

/// Whose a live bearer token is.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ActiveToken {
    /// An access token of a delegated grant.
    Grant {
        grant_id: Uuid,
        client_id: Uuid,
        user_id: Uuid,
        scope: String,
        expires_at: Timestamp,
        identity_verified: bool,
        /// The device the grant was issued to, when its consent named one.
        #[serde(default)]
        device_id: Option<Uuid>,
    },
    /// A personal access token.
    Personal {
        token_id: Uuid,
        user_id: Uuid,
        scope: String,
        expires_at: Timestamp,
        identity_verified: bool,
    },
}

impl ActiveToken {
    #[must_use]
    pub const fn user_id(&self) -> Uuid {
        match self {
            Self::Grant { user_id, .. } | Self::Personal { user_id, .. } => *user_id,
        }
    }

    /// The space-separated scope the token carries.
    #[must_use]
    pub fn scope(&self) -> &str {
        match self {
            Self::Grant { scope, .. } | Self::Personal { scope, .. } => scope,
        }
    }

    /// Whether the token carries every token of `required`.
    #[must_use]
    pub fn allows(&self, required: &str) -> bool {
        crate::scope::is_subset(required, self.scope())
    }
}

/// What introspection found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Introspection {
    Active(ActiveToken),
    /// Unknown, expired, revoked, denied or for another resource.
    Inactive,
}

impl<'de> Deserialize<'de> for Introspection {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = serde_json::Value::deserialize(deserializer)?;
        match value.get("active").and_then(serde_json::Value::as_bool) {
            Some(true) => {
                serde_json::from_value(value).map(Self::Active).map_err(serde::de::Error::custom)
            }
            Some(false) => Ok(Self::Inactive),
            None => Err(serde::de::Error::custom("introspection without `active`")),
        }
    }
}

/// Which page of a member's list: the default limit (50) and the first page
/// unless said otherwise.
#[derive(Debug, Clone, Copy, Default)]
pub struct PageRequest<'a> {
    pub limit: Option<u16>,
    /// A `next_cursor` from the previous page.
    pub cursor: Option<&'a str>,
}

impl PageRequest<'_> {
    pub(super) fn query(&self, user_id: Uuid) -> String {
        let mut query = format!("user_id={user_id}");
        if let Some(limit) = self.limit {
            query.push_str("&limit=");
            query.push_str(&limit.to_string());
        }
        if let Some(cursor) = self.cursor {
            query.push_str("&cursor=");
            query.push_str(cursor);
        }
        query
    }
}

/// A member's live grant.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct GrantItem {
    pub grant_id: Uuid,
    pub client_id: Uuid,
    pub client_name: String,
    pub client_origin: String,
    pub resource: String,
    pub approved_scope: String,
    pub created_at: Timestamp,
    pub last_used_at: Option<Timestamp>,
    /// The device the grant was issued to, when its consent named one.
    #[serde(default)]
    pub device_id: Option<Uuid>,
}

/// One page of a member's grants.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct GrantPage {
    pub grants: Vec<GrantItem>,
    /// Pass back as [`PageRequest::cursor`]; `None` on the last page.
    pub next_cursor: Option<String>,
}

/// `POST /delegation/revocations`.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct Disconnect {
    /// A `UUIDv7`; see [`super::operation_id`].
    pub operation_id: Uuid,
    pub user_id: Uuid,
    pub client_id: Uuid,
}

/// `POST /delegation/personal-tokens`.
#[derive(Clone, Copy, Serialize)]
pub struct PersonalTokenRequest<'a> {
    pub session_token: &'a str,
    pub name: &'a str,
    pub resource: Resources<'a>,
    pub scope: &'a str,
}
redacted!(PersonalTokenRequest { name, resource, scope } hides { session_token });

/// A personal token's ID and secret, shown to the member once.
#[derive(Debug, PartialEq, Eq, Deserialize)]
pub struct IssuedPersonalToken {
    pub token_id: Uuid,
    pub token: Secret,
    pub expires_at: Timestamp,
}

/// A member's personal token, as listed (never its secret).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct PersonalTokenItem {
    pub token_id: Uuid,
    pub name: String,
    pub resource: String,
    pub scope: String,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
    pub last_used_at: Option<Timestamp>,
}

/// One page of a member's personal tokens.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct PersonalTokenPage {
    pub personal_tokens: Vec<PersonalTokenItem>,
    pub next_cursor: Option<String>,
}
