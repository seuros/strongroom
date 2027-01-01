use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;
use webauthn_rs::prelude::{
    AttestationCaList, AttestationMetadata, AttestedPasskeyRegistration, Passkey,
    PasskeyRegistration, RegisterPublicKeyCredential, Webauthn,
};

use super::{Ceremony, encode, event, refused};
use crate::Error;
use crate::auth::oidc::{StepUp, session::lock_member};
use crate::auth::session::{SessionScope, SessionToken};

/// What a registration ceremony keeps on the server between its two steps.
/// An ordinary registration is stored bare, as it always was.
#[derive(Serialize, Deserialize)]
enum Pending {
    SecondFactorOnly(PasskeyRegistration),
    Attested {
        registration: Box<AttestedPasskeyRegistration>,
        second_factor_only: bool,
    },
    #[serde(untagged)]
    Standard(PasskeyRegistration),
}

/// How a passkey is to be registered.
#[derive(Debug, Default)]
pub struct NewPasskey<'a> {
    /// The account name the authenticator shows.
    pub display_name: Option<&'a str>,
    /// Enrolls a hardware key without asking it for a resident credential.
    /// Such a key answers the second-factor prompt and step-up; it never
    /// signs in alone.
    pub second_factor_only: bool,
    /// Accepts only an authenticator whose attestation chains to this list
    /// and names one of its models.
    pub attested_by: Option<AttestationCaList>,
}

impl Pending {
    /// Verifies the browser's answer: the passkey, whether it is
    /// second-factor only, and the model its attestation proved.
    fn finish(
        self,
        rp: &Webauthn,
        answer: &RegisterPublicKeyCredential,
    ) -> Option<(Passkey, bool, Option<Uuid>)> {
        let plain = |registration, second_factor_only| {
            let key = rp.finish_passkey_registration(answer, &registration).ok()?;
            Some((key, second_factor_only, None))
        };
        match self {
            Self::SecondFactorOnly(registration) => plain(registration, true),
            Self::Standard(registration) => plain(registration, false),
            Self::Attested { registration, second_factor_only } => {
                let key = rp.finish_attested_passkey_registration(answer, &registration).ok()?;
                let (AttestationMetadata::Packed { aaguid }
                | AttestationMetadata::Tpm { aaguid, .. }) = key.attestation().metadata
                else {
                    return None;
                };
                Some((key.into(), second_factor_only, Some(aaguid)))
            }
        }
    }
}

/// Active passkeys a member may hold in an org: what one second-factor
/// prompt can offer.
pub(super) const MAX_PASSKEYS: i64 = 64;

/// Starts registration after step-up. Only the browser options and handle leave
/// the server.
///
/// # Errors
///
/// Refuses invalid sessions or step-up proofs and propagates storage failures.
pub async fn begin_registration(
    pool: &PgPool,
    scope: SessionScope,
    rp: &Webauthn,
    member: &SessionToken,
    proof: StepUp<'_>,
) -> Result<Ceremony, Error> {
    begin_registration_named(pool, scope, rp, member, proof, NewPasskey::default()).await
}

/// Starts the registration `new` describes.
///
/// # Errors
///
/// Refuses malformed names and invalid sessions or proofs.
pub async fn begin_registration_named(
    pool: &PgPool,
    scope: SessionScope,
    rp: &Webauthn,
    member: &SessionToken,
    proof: StepUp<'_>,
    new: NewPasskey<'_>,
) -> Result<Ceremony, Error> {
    let NewPasskey { display_name, second_factor_only, attested_by } = new;
    if !display_name.is_none_or(display_name_valid) {
        return Err(refused());
    }
    let (mut tx, user) = lock_member(pool, scope, member, proof).await?;
    let ids: Vec<Vec<u8>> = sqlx::query_scalar(
        "SELECT c.webauthn_id FROM credentials c JOIN identities i ON i.id = c.identity_id
         WHERE c.user_id = $1 AND i.org_id = $2 AND c.kind = 'webauthn' AND c.state = 'Active'",
    )
    .bind(user)
    .bind(scope.org_id)
    .fetch_all(&mut *tx)
    .await?;
    let name: String = sqlx::query_scalar(
        "SELECT i.value FROM identities i JOIN sessions s ON s.user_id = i.user_id AND s.org_id = i.org_id
         WHERE s.token_digest = $1 AND (i.id = s.identity_id OR i.state = 'Verified')
         ORDER BY (i.kind = 'email') DESC, (i.id = s.identity_id) DESC, i.id LIMIT 1",
    ).bind(&member.digest().as_bytes()[..]).fetch_one(&mut *tx).await?;
    let shown = display_name.unwrap_or(&name);
    let (options, state) = if let Some(roots) = attested_by {
        let (options, registration) = rp
            .start_attested_passkey_registration(user, &name, shown, Some(ids), roots, None)
            .map_err(|_| refused())?;
        let registration = Box::new(registration);
        (options, Pending::Attested { registration, second_factor_only })
    } else {
        let (options, registration) =
            rp.start_passkey_registration(user, &name, shown, Some(ids)).map_err(|_| refused())?;
        let state = if second_factor_only {
            Pending::SecondFactorOnly(registration)
        } else {
            Pending::Standard(registration)
        };
        (options, state)
    };
    let mut options = serde_json::to_value(options).map_err(|_| refused())?;
    // Residency is a browser request, not a signed registration property.
    // Primary login checks the user handle in the discoverable ceremony.
    let selection = &mut options["publicKey"]["authenticatorSelection"];
    selection["residentKey"] = if second_factor_only { "discouraged" } else { "required" }.into();
    selection["requireResidentKey"] = (!second_factor_only).into();
    if second_factor_only {
        // Advisory: the browser leads with the hardware-key prompt rather
        // than its own platform passkey.
        options["publicKey"]["hints"] = serde_json::json!(["security-key"]);
    }
    let token = SessionToken::generate().map_err(|_| Error::SessionTokenGeneration)?;
    sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO tokens (org_id, app_id, user_id, identity_id, kind, state, token_digest,
                             expires_at, ceremony_state)
         SELECT org_id, app_id, user_id, identity_id, 'webauthn_registration', 'Issued', $2,
                clock_timestamp() + interval '5 minutes', $3::text::jsonb
         FROM sessions WHERE token_digest = $1 RETURNING id",
    )
    .bind(&member.digest().as_bytes()[..])
    .bind(&token.digest().as_bytes()[..])
    .bind(encode(&state)?)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ceremony::new(&token, options)
}

/// Finishes a registration started by the same member in the same namespace.
///
/// # Errors
///
/// Refuses expired, consumed or invalid ceremonies and duplicate credentials.
pub async fn finish_registration(
    pool: &PgPool,
    scope: SessionScope,
    rp: &Webauthn,
    member: &SessionToken,
    ceremony: &str,
    attestation: &Value,
    label: &str,
) -> Result<(Uuid, crate::auth::mfa::RecoveryCodes), Error> {
    if !display_name_valid(label) {
        return Err(refused());
    }
    let token: SessionToken = ceremony.parse().map_err(|_| refused())?;
    let digest = member.digest();
    let mut tx = pool.begin_with("BEGIN ISOLATION LEVEL READ COMMITTED").await?;
    let user: Uuid = sqlx::query_scalar(
        "SELECT u.id FROM users u JOIN sessions s ON s.user_id = u.id
         WHERE s.token_digest = $1 FOR UPDATE OF u",
    )
    .bind(&digest.as_bytes()[..])
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(refused)?;
    let row: (Uuid, String) = sqlx::query_as(
        "WITH prior AS MATERIALIZED (
            SELECT t.id, t.identity_id, t.ceremony_state
            FROM tokens t JOIN session_context($1, $2) s
              ON s.user_id = t.user_id AND s.org_id = t.org_id AND s.app_id = t.app_id
            WHERE t.org_id = $3 AND t.app_id = $4 AND t.token_digest = $5
              AND t.kind = 'webauthn_registration' AND t.state = 'Issued'
              AND t.expires_at > clock_timestamp()
            FOR UPDATE OF t
         )
         UPDATE tokens t SET state = 'Consumed', consumed_at = clock_timestamp(),
             updated_at = clock_timestamp(), ceremony_state = NULL
         FROM prior p WHERE t.id = p.id RETURNING p.identity_id, p.ceremony_state::text",
    )
    .bind(&digest.as_bytes()[..])
    .bind(scope.unverified_grace.as_secs())
    .bind(scope.org_id)
    .bind(scope.app_id)
    .bind(&token.digest().as_bytes()[..])
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(refused)?;
    let state: Pending = serde_json::from_str(&row.1).map_err(|_| refused())?;
    let attestation: RegisterPublicKeyCredential =
        serde_json::from_value(attestation.clone()).map_err(|_| refused())?;
    let Some((key, second_factor_only, aaguid)) = state.finish(rp, &attestation) else {
        tx.commit().await?;
        return Err(refused());
    };
    let discoverable = if second_factor_only {
        Some(false)
    } else {
        attestation.extensions.cred_props.as_ref().and_then(|props| props.rk)
    };
    let serialized = encode(&key)?;
    let identity: Uuid = sqlx::query_scalar(
        "INSERT INTO identities (org_id, user_id, kind, value, state)
         VALUES ($1, $2, 'webauthn', uuidv7()::text, 'Verified') RETURNING id",
    )
    .bind(scope.org_id)
    .bind(user)
    .fetch_one(&mut *tx)
    .await?;
    let id = sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO credentials (user_id, identity_id, kind, state, secret_hash, passkey,
                                webauthn_id, sign_count, backup_eligible, backup_state, label, discoverable,
                                aaguid)
         SELECT $1, $2, 'webauthn', 'Active', '', saved, $4,
                (saved->'cred'->>'counter')::bigint,
                (saved->'cred'->>'backup_eligible')::boolean,
                (saved->'cred'->>'backup_state')::boolean, $5, $6, $9
         FROM (SELECT $3::text::jsonb AS saved) payload
         WHERE (SELECT count(*) FROM credentials c JOIN identities i ON i.id = c.identity_id
                WHERE c.user_id = $1 AND i.org_id = $7 AND c.kind = 'webauthn'
                  AND c.state = 'Active') < $8
         ON CONFLICT DO NOTHING RETURNING id",
    )
    .bind(user)
    .bind(identity)
    .bind(serialized)
    .bind::<&[u8]>(key.cred_id().as_ref())
    .bind(label)
    .bind(discoverable)
    .bind(scope.org_id)
    .bind(MAX_PASSKEYS)
    .bind(aaguid)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(id) = id else {
        sqlx::query("DELETE FROM identities WHERE id = $1")
            .bind(identity)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        return Err(refused());
    };
    event(&mut tx, scope, user, id, "PasskeyRegistered").await?;
    let recovery =
        crate::auth::mfa::first_recovery_set(&mut tx, user).await.map_err(|err| match err {
            crate::auth::mfa::EnrollmentError::Db(error) => Error::from(error),
            _ => Error::SessionTokenGeneration,
        })?;
    tx.commit().await?;
    Ok((id, recovery))
}

/// Whether a member-supplied passkey display name is acceptable: non-blank,
/// at most 128 bytes, no control characters.
#[must_use]
pub fn display_name_valid(name: &str) -> bool {
    !name.trim().is_empty() && name.len() <= 128 && !name.chars().any(char::is_control)
}
