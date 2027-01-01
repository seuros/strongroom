//! JSON response types for the public password-login API.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::client::Secret;

#[derive(Deserialize)]
pub struct PasskeyOptions {
    pub ceremony: String,
    pub options: serde_json::Value,
}

#[derive(Serialize)]
pub struct PasskeyFactorBegin<'a> {
    pub challenge: &'a str,
}

#[derive(Serialize)]
pub struct PasskeyAssertion<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub challenge: Option<&'a str>,
    pub ceremony: &'a str,
    pub assertion: &'a serde_json::Value,
}

#[derive(Serialize)]
pub struct PasskeyRegistration<'a> {
    pub ceremony: &'a str,
    pub attestation: &'a serde_json::Value,
    pub label: &'a str,
}

#[derive(Deserialize)]
pub struct PasskeyRegistered {
    pub credential_id: Uuid,
    pub recovery_codes: Vec<String>,
}

#[derive(Serialize)]
pub struct PasskeyRemove<'a> {
    pub credential_id: Uuid,
    #[serde(flatten)]
    pub proof: OidcStepUp<'a>,
}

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

/// The step-up proof a guarded change needs: the current password when the
/// member has one, plus a TOTP or recovery `code`, or a passkey `ceremony`
/// and `assertion` together, when a second factor is active.
#[derive(Default, Serialize)]
pub struct OidcStepUp<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ceremony: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assertion: Option<&'a serde_json::Value>,
}

/// A pending TOTP seed: show `otpauth_uri` as a QR code, `secret` for manual
/// entry. Both are the secret.
#[derive(Debug, Deserialize)]
pub struct TotpEnrollment {
    pub secret: Secret,
    pub otpauth_uri: Secret,
}

/// Recovery codes, shown once: ten, or none when another second factor
/// already holds a set.
#[derive(Debug, Deserialize)]
pub struct RecoveryCodes {
    pub recovery_codes: Vec<Secret>,
}

/// Where to send the browser for a provider Strongroom manages, and the
/// `transaction` to keep server-side for the callback.
#[derive(Deserialize)]
pub struct OidcRedirect {
    pub authorization_url: String,
    pub transaction: Secret,
}

impl std::fmt::Debug for OidcRedirect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The URL carries the provider `state` and `nonce`.
        f.debug_struct("OidcRedirect").finish_non_exhaustive()
    }
}

/// The provider's callback: `state` with `code`, or with `error`.
#[derive(Serialize)]
pub struct OidcCallback<'a> {
    pub transaction: &'a str,
    pub state: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<&'a str>,
}

/// A short-lived signed token for one audience, minted from a session.
#[derive(Debug, Deserialize)]
pub struct AudienceToken {
    pub token: Secret,
    pub audience: String,
    pub expires_at: Timestamp,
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
    /// The device the session was linked to. `None` when the login declared
    /// none, or declared one Strongroom did not link (a revoked device).
    pub device_id: Option<Uuid>,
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
