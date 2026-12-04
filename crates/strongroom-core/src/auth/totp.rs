//! RFC 6238 SHA-1 TOTP and the at-rest envelope for a 160-bit seed.

use ring::{aead, hmac, rand};
use subtle::ConstantTimeEq as _;
use uuid::Uuid;
use zeroize::Zeroizing;

const STEP_SECONDS: i64 = 30;
const NONCE_BYTES: usize = 12;
pub const SEED_BYTES: usize = 20;

#[derive(Debug, thiserror::Error)]
pub enum TotpError {
    #[error("TOTP key must contain exactly 32 raw bytes")]
    Key,
    #[error("TOTP randomness unavailable")]
    Random,
    #[error("TOTP secret encryption or authentication failed")]
    Envelope,
}

/// Key encryption key, loaded separately from the database.
#[derive(Clone)]
pub struct TotpKey(Zeroizing<[u8; 32]>);

crate::redacted::redacted_debug!(TotpKey);

impl TotpKey {
    /// Builds a key from 32 raw bytes.
    ///
    /// # Errors
    ///
    /// Returns [`TotpError::Key`] for a wrong-length key.
    pub fn new(bytes: &[u8]) -> Result<Self, TotpError> {
        Ok(Self(Zeroizing::new(bytes.try_into().map_err(|_| TotpError::Key)?)))
    }

    /// Seals a seed as a nonce followed by ciphertext and authentication tag.
    ///
    /// # Errors
    ///
    /// Returns an error if randomness or encryption fails.
    pub fn seal(
        &self,
        credential_id: Uuid,
        user_id: Uuid,
        seed: &[u8; SEED_BYTES],
    ) -> Result<Vec<u8>, TotpError> {
        let nonce = rand::generate::<[u8; NONCE_BYTES]>(&rand::SystemRandom::new())
            .map_err(|_| TotpError::Random)?
            .expose();
        let mut envelope = Vec::with_capacity(NONCE_BYTES + SEED_BYTES + aead::MAX_TAG_LEN);
        envelope.extend_from_slice(&nonce);
        envelope.extend_from_slice(seed);
        let tag = self
            .aead()?
            .seal_in_place_separate_tag(
                aead::Nonce::assume_unique_for_key(nonce),
                aad(credential_id, user_id),
                &mut envelope[NONCE_BYTES..],
            )
            .map_err(|_| TotpError::Envelope)?;
        envelope.extend_from_slice(tag.as_ref());
        Ok(envelope)
    }

    /// Opens an envelope for the same credential and user.
    ///
    /// # Errors
    ///
    /// Returns [`TotpError::Envelope`] for invalid or mismatched ciphertext.
    pub fn open(
        &self,
        credential_id: Uuid,
        user_id: Uuid,
        envelope: &[u8],
    ) -> Result<Zeroizing<[u8; SEED_BYTES]>, TotpError> {
        if envelope.len() != NONCE_BYTES + SEED_BYTES + aead::MAX_TAG_LEN {
            return Err(TotpError::Envelope);
        }
        let (nonce, body) = envelope.split_at(NONCE_BYTES);
        let nonce =
            aead::Nonce::try_assume_unique_for_key(nonce).map_err(|_| TotpError::Envelope)?;
        let mut body = Zeroizing::new(body.to_vec());
        let seed = self
            .aead()?
            .open_in_place(nonce, aad(credential_id, user_id), &mut body)
            .map_err(|_| TotpError::Envelope)?;
        let mut result = Zeroizing::new([0; SEED_BYTES]);
        result.copy_from_slice(seed);
        Ok(result)
    }

    fn aead(&self) -> Result<aead::LessSafeKey, TotpError> {
        aead::UnboundKey::new(&aead::CHACHA20_POLY1305, &self.0[..])
            .map(aead::LessSafeKey::new)
            .map_err(|_| TotpError::Key)
    }
}

fn aad(credential_id: Uuid, user_id: Uuid) -> aead::Aad<[u8; 32]> {
    let mut bytes = [0; 32];
    bytes[..16].copy_from_slice(credential_id.as_bytes());
    bytes[16..].copy_from_slice(user_id.as_bytes());
    aead::Aad::from(bytes)
}

/// Finds the newest accepted step within ±1 step of the supplied Unix time.
/// Callers must atomically enforce that the step exceeds the last used step.
#[must_use]
pub fn matching_step(seed: &[u8; SEED_BYTES], unix_seconds: i64, code: &str) -> Option<i64> {
    if unix_seconds < 0 || code.len() != 6 || !code.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, seed);
    let step = unix_seconds / STEP_SECONDS;
    let mut matched = None;
    for candidate in (step - 1).max(0)..=step + 1 {
        let value = truncated(&key, candidate) % 1_000_000;
        let mut digits = [b'0'; 6];
        let mut remaining = value;
        for digit in digits.iter_mut().rev() {
            *digit += u8::try_from(remaining % 10).unwrap_or_default();
            remaining /= 10;
        }
        if bool::from(digits.as_slice().ct_eq(code.as_bytes())) {
            matched = Some(candidate);
        }
    }
    matched
}

fn truncated(key: &hmac::Key, step: i64) -> u32 {
    let mac = hmac::sign(key, &step.to_be_bytes());
    let bytes = mac.as_ref();
    let offset = usize::from(bytes[19] & 0xf);
    u32::from_be_bytes([bytes[offset], bytes[offset + 1], bytes[offset + 2], bytes[offset + 3]])
        & 0x7fff_ffff
}

#[cfg(test)]
mod tests;
