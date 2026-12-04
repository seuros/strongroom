//! JSON response types for the public password-login API.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Assertion submitted to `/auth/oidc` or `/oidc/link`.
#[derive(Serialize)]
pub struct OidcAssertion<'a> {
    pub provider: &'a str,
    pub id_token: &'a str,
    pub nonce: &'a str,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcLinked {
    pub identity_id: Uuid,
}

#[derive(Debug, Serialize)]
pub struct OidcUnlink {
    pub identity_id: Uuid,
}

/// Password and/or second factor submitted with a link or unlink.
#[derive(Default, Serialize)]
pub struct OidcStepUp<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<&'a str>,
}

#[derive(Serialize)]
pub struct OidcLink<'a> {
    #[serde(flatten)]
    pub assertion: OidcAssertion<'a>,
    #[serde(flatten)]
    pub proof: OidcStepUp<'a>,
}

#[derive(Serialize)]
pub struct OidcUnlinkRequest<'a> {
    #[serde(flatten)]
    pub target: OidcUnlink,
    #[serde(flatten)]
    pub proof: OidcStepUp<'a>,
}

/// A successful password check either completed login or requires another factor.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum LoginResponse {
    Session(SessionIssued),
    Mfa(MfaRequired),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionIssued {
    pub session_id: Uuid,
    pub user_id: Uuid,
    pub expires_at: Timestamp,
    pub identity_verified: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MfaRequired {
    pub mfa_required: bool,
    pub challenge: String,
}

impl std::fmt::Debug for MfaRequired {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MfaRequired")
            .field("mfa_required", &self.mfa_required)
            .field("challenge", &"<redacted>")
            .finish()
    }
}
