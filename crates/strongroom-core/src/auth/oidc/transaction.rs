//! Short-lived, single-use authorization code transactions.

use super::{Base64UrlUnpadded, Sha256};
use base64ct::Encoding as _;
use sha2::Digest as _;
use sqlx::PgPool;

use crate::auth::session::SessionScope;
use crate::config::AuthorizationCode;
use crate::{AuthError, Error};

pub struct Binding<'a> {
    pub scope: SessionScope,
    pub namespace: &'a str,
    pub provider: &'a str,
    pub issuer: &'a str,
    pub flow: &'a AuthorizationCode,
}

pub struct Pending {
    pub transaction: String,
    pub state: String,
    pub nonce: String,
    pub challenge: String,
}
crate::redacted::redacted_debug!(Pending);

fn random() -> Result<String, Error> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(|_| Error::DelegationTokenGeneration)?;
    Ok(Base64UrlUnpadded::encode_string(&bytes))
}

impl Binding<'_> {
    // Length-prefix each field so neither callback input nor configuration
    // can shift a boundary. Neither browser secret is stored in the clear.
    fn digest(&self, transaction: &str, state: &str) -> Vec<u8> {
        let mut hash = Sha256::new();
        hash.update(self.scope.org_id.as_bytes());
        hash.update(self.scope.app_id.as_bytes());
        for value in [
            self.namespace,
            self.provider,
            self.issuer,
            &self.flow.client_id,
            &self.flow.redirect_uri,
            transaction,
            state,
        ] {
            hash.update(value.len().to_be_bytes());
            hash.update(value.as_bytes());
        }
        hash.finalize().to_vec()
    }

    /// # Errors
    /// Fails if randomness or storage is unavailable.
    pub async fn begin(&self, pool: &PgPool) -> Result<Pending, Error> {
        let verifier = random()?;
        let pending = Pending {
            transaction: random()?,
            state: random()?,
            nonce: random()?,
            challenge: Base64UrlUnpadded::encode_string(&Sha256::digest(verifier.as_bytes())),
        };
        sqlx::query(
            "WITH expired AS (
            DELETE FROM oidc_transactions WHERE digest IN (
                SELECT digest FROM oidc_transactions WHERE expires_at <= now()
                ORDER BY expires_at LIMIT 128 FOR UPDATE SKIP LOCKED
            )
        ) INSERT INTO oidc_transactions (digest, nonce, verifier) VALUES ($1, $2, $3)",
        )
        .bind(self.digest(&pending.transaction, &pending.state))
        .bind(&pending.nonce)
        .bind(verifier)
        .execute(pool)
        .await?;
        Ok(pending)
    }

    /// Consume before any network I/O, including for provider cancellations.
    ///
    /// # Errors
    /// Rejects unknown, mismatched, expired or previously consumed transactions.
    pub async fn consume(
        &self,
        pool: &PgPool,
        transaction: &str,
        state: &str,
    ) -> Result<(String, String), Error> {
        sqlx::query_as(
            "DELETE FROM oidc_transactions
            WHERE digest = $1 AND expires_at > clock_timestamp() RETURNING nonce, verifier",
        )
        .bind(self.digest(transaction, state))
        .fetch_optional(pool)
        .await?
        .ok_or_else(|| AuthError::InvalidCredentials.into())
    }
}
