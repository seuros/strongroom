//! JSON response types for the public password-login API.

use jiff::Timestamp;
use serde::Deserialize;
use uuid::Uuid;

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
