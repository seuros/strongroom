//! Errors raised by kernel operations.

use thiserror::Error;

/// Failure of an authentication or session operation.
#[derive(Debug, Error)]
pub enum Error {
    /// The database rejected or failed a query.
    #[error(transparent)]
    Db(#[from] sqlx::Error),
    /// Detailed refusal for trusted callers; public adapters must mask the reason.
    #[error(transparent)]
    Auth(#[from] AuthError),
    /// A blocking password hashing/verifying task panicked or was cancelled.
    #[error("password worker task failed")]
    Verifier(#[from] tokio::task::JoinError),
    /// Hash generation or its random salt source failed. No secret is exposed.
    #[error("password hash generation failed")]
    PasswordHashing,
    /// OS randomness failed while issuing a session secret.
    #[error("session token generation failed")]
    SessionTokenGeneration,
    /// OS randomness failed while issuing a verification link.
    #[error("verification token generation failed")]
    VerificationTokenGeneration,
    /// OS randomness failed while issuing a recovery link.
    #[error("recovery token generation failed")]
    RecoveryTokenGeneration,
    /// OS randomness failed while minting an audience token's identifier.
    #[error("audience token generation failed")]
    AudienceTokenGeneration,
    /// OS randomness failed while issuing an authorization code, an access or
    /// refresh token, or a personal access token.
    #[error("delegation token generation failed")]
    DelegationTokenGeneration,
    /// A stored TOTP secret did not open under the configured MFA key: the key
    /// file is wrong or was rotated. A server fault, never the user's failure.
    #[error("stored MFA secret could not be decrypted")]
    MfaSecretUnreadable,
}

/// Internal reason an authentication attempt or session lookup was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum AuthError {
    #[error("identity not found")]
    IdentityNotFound,
    #[error("app is not active")]
    AppInactive,
    #[error("account is not active")]
    AccountInactive,
    #[error("app grant is not active")]
    GrantInactive,
    #[error("identity is disabled")]
    IdentityDisabled,
    #[error("identity is not verified")]
    IdentityUnverified,
    #[error("credential is not active")]
    CredentialInactive,
    #[error("invalid credential hash")]
    InvalidCredentialHash,
    #[error("invalid credentials")]
    InvalidCredentials,
    #[error("session not found")]
    SessionNotFound,
}
