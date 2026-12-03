//! Argon2id generation and bounded legacy password verification.
//!
//! Imported bcrypt and legacy peppered HMAC-SHA256 credentials are verify-only.
//! Successful verification returns a fresh Argon2id replacement; the login
//! transaction persists it atomically.
//! Passwords longer than bcrypt's 72-byte limit verify against the same prefix
//! bcrypt-ruby stored, and keep their record rather than binding the suffix.

use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{LazyLock, OnceLock};
use std::time::{Duration, Instant};

use argon2::{Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier};
use base64ct::{Base64UrlUnpadded, Encoding as _};
use hmac::{Hmac, KeyInit as _, Mac as _};
use sha2::Sha256;
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

use crate::{AuthError, Error};

/// Bound running *and queued blocking* hash jobs across all pools in this process.
static PASSWORD_WORKERS: Semaphore = Semaphore::const_new(4);
const BCRYPT_MIN_COST: u32 = 4;
/// Highest imported bcrypt cost this kernel verifies. Cost 12 is the
/// `CommonShare` stored cost and the most expensive class a refusal can imitate
/// on every attempt; cost 16 is ~16x that work, so one imported row would turn
/// every refusal into a denial-of-service primitive.
const BCRYPT_MAX_COST: u32 = 12;
/// Class a refusal must pay for: unknown, Argon2id only, or a bcrypt cost.
const UNKNOWN_CLASS: u32 = 0;
const ARGON_CLASS: u32 = 1;
/// A legacy HMAC record costs next to nothing to check, below every real
/// class, so its verification always pads to at least Argon2id: a cheap
/// answer would reveal an existing, not yet upgraded account.
const LEGACY_HMAC_CLASS: u32 = UNKNOWN_CLASS;
const _: () = assert!(LEGACY_HMAC_CLASS < ARGON_CLASS, "legacy records must pad up");
/// `hmac_sha256$v1$<salt>$<digest>`: base64url (unpadded) HMAC-SHA256 under an
/// application-wide pepper of `"<salt>:<password>"`, the salt used as written.
/// The scheme of a Cloudflare Worker application whose accounts are imported.
const LEGACY_HMAC_PREFIX: &str = "hmac_sha256$v1$";
/// Bounds on the imported salt string: base64url, as the source minted it.
const LEGACY_HMAC_MAX_SALT: usize = 128;
const LEGACY_HMAC_DIGEST_BYTES: usize = 32;
/// The source application refused a pepper shorter than this.
pub const LEGACY_HMAC_MIN_PEPPER_BYTES: usize = 32;
/// Installed once at boot from the environment; never stored or logged.
static LEGACY_HMAC_PEPPER: OnceLock<Zeroizing<Vec<u8>>> = OnceLock::new();
/// Monotonic high-water mark, so refusals never cost less than the most
/// expensive verifier class this process has seen in the stored inventory.
static REFUSAL_CLASS: AtomicU32 = AtomicU32::new(UNKNOWN_CLASS);
/// How often the stored inventory is re-read. A bcrypt cohort imported after
/// start must not stay cheap to probe for the life of the process.
const INVENTORY_REFRESH: Duration = Duration::from_secs(60);
/// Process start, so a refresh check is one relaxed atomic read.
static STARTED: LazyLock<Instant> = LazyLock::new(Instant::now);
/// Milliseconds since [`STARTED`] at which the inventory may be read again.
static NEXT_INVENTORY: AtomicU64 = AtomicU64::new(0);
// Public and fixed: this is discarded denial work, never a stored credential.
const DUMMY_SALT: &[u8] = b"strongroom-dummy-v1";
const DUMMY_BCRYPT_BODY: &str = "nk9j5eUT6Bv/rihsof245.k6lUkiEbG4yhMSJRESgy988YBx9HESS";
/// bcrypt's key limit, which bcrypt-ruby reaches by silent truncation.
const BCRYPT_MAX_PASSWORD_BYTES: usize = 72;
/// Only Argon2 version 0x13 (19) is supported, as generated and as imported.
const ARGON_VERSION: u32 = 19;
/// Resource ceilings for imported Argon2 records, which are not instructions.
const ARGON_MAX_M_COST: u32 = 65_536;
const ARGON_MAX_T_COST: u32 = 10;
const ARGON_MAX_P_COST: u32 = 4;
const ARGON_MAX_OUTPUT_LEN: usize = 64;

/// What a successful verification implies for the stored record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Verified {
    /// Keep the record: it already meets policy, or only a truncated prefix of
    /// the submitted password was proven and must not be bound to more.
    Keep,
    /// Replace it with a fresh Argon2id hash of the submitted password.
    Rehash,
}

/// Work a refusal performs so it cannot be told apart from a real verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RefusalWork {
    Argon2,
    Bcrypt(u32),
}

/// Generates a PHC-format Argon2id hash with a fresh OS-random salt.
///
/// This is a hashing primitive, not registration policy or a database write.
///
/// # Errors
///
/// Returns [`AuthError::InvalidCredentials`] for an empty password, which no
/// verifier accepts, [`Error::PasswordHashing`] if hashing/randomness fails, or
/// [`Error::Verifier`] if its worker panics or is cancelled.
pub async fn hash_password(password: &str) -> Result<String, Error> {
    // Verification refuses an empty password, so never mint a hash for one.
    (!password.is_empty()).ok_or(AuthError::InvalidCredentials)?;
    password_job(password.to_owned(), generate_hash).await
}

/// Verifies `hash`, paying about the most expensive stored class either way.
///
/// A credential cheaper than that class (an already-upgraded Argon2id record in
/// a bcrypt inventory) is padded with one dummy at the maximum class, so how
/// long an answer takes does not reveal which verifier a principal has. At most
/// one dummy runs per verification, so the work stays bounded.
pub(super) async fn verify_and_upgrade(
    hash: String,
    password: String,
) -> Result<Option<String>, Error> {
    password_job(password, move |password| {
        // Never pad below Argon2id, even before the inventory was first read.
        let pad = padding(&hash, REFUSAL_CLASS.load(Ordering::Relaxed).max(ARGON_CLASS));
        let verified = match check_password(&hash, password) {
            Ok(verified) => verified,
            Err(reason) => {
                // Invalid formats and unsupported password inputs can refuse
                // before a KDF runs. Do not leave those as cheap probes either.
                if needs_dummy(&hash, password, reason) {
                    dummy_work(password)?;
                } else if let Some(class) = pad {
                    class_work(password, class)?;
                }
                return Err(reason.into());
            }
        };
        if let Some(class) = pad {
            class_work(password, class)?;
        }
        match verified {
            Verified::Rehash => generate_hash(password).map(Some),
            Verified::Keep => Ok(None),
        }
    })
    .await
}

/// Class a verification of `hash` must additionally pay to cost about as much
/// as `max`, or `None` when its own class already does.
fn padding(hash: &str, max: u32) -> Option<u32> {
    (max > stored_class(hash)).then_some(max)
}

/// Pays an unusable credential's own verification cost, discarding the outcome.
///
/// Refusing an inactive account must not be cheaper than refusing a wrong
/// password for the same stored hash.
pub(super) async fn verify_discarded(hash: String, password: String) -> Result<(), Error> {
    match verify_and_upgrade(hash, password).await {
        // The replacement is never stored: no upgrade may follow a refusal.
        Ok(_) | Err(Error::Auth(_)) => Ok(()),
        Err(infrastructure) => Err(infrastructure),
    }
}

/// Runs denial work matching the most expensive stored verifier class.
/// Completing this work never proves a credential or authorizes issuance.
pub(super) async fn verify_dummy(password: String) -> Result<(), Error> {
    password_job(password, dummy_work).await
}

/// Claims the next inventory read, at most one per [`INVENTORY_REFRESH`].
///
/// The caller that claims it re-reads the stored inventory; every other caller
/// keeps using the current class. A caller whose read fails has already claimed
/// the interval, so a failing query is retried once per interval, not per login.
pub(super) fn inventory_refresh_due() -> bool {
    claim_refresh(&NEXT_INVENTORY, elapsed_millis())
}

fn elapsed_millis() -> u64 {
    u64::try_from(STARTED.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn claim_refresh(next: &AtomicU64, now: u64) -> bool {
    let due = now.saturating_add(INVENTORY_REFRESH.as_secs().saturating_mul(1_000));
    next.try_update(Ordering::Relaxed, Ordering::Relaxed, |at| (now >= at).then_some(due)).is_ok()
}

/// Sizes refusal work from the stored password inventory, never downward.
pub(super) fn set_refusal_cost(max_bcrypt_cost: Option<u32>) {
    REFUSAL_CLASS.fetch_max(inventory_class(max_bcrypt_cost), Ordering::Relaxed);
}

/// Class implied by the inventory's highest stored bcrypt cost, if any.
fn inventory_class(max_bcrypt_cost: Option<u32>) -> u32 {
    max_bcrypt_cost.map_or(ARGON_CLASS, |cost| cost.clamp(BCRYPT_MIN_COST, BCRYPT_MAX_COST))
}

/// Raises the refusal cost to a credential the login path actually read.
pub(super) fn observe_credential_cost(hash: &str) {
    REFUSAL_CLASS.fetch_max(stored_class(hash), Ordering::Relaxed);
}

/// Verifier class a stored hash belongs to; unsupported records stay cheap.
fn stored_class(hash: &str) -> u32 {
    if is_legacy_hmac(hash) {
        return LEGACY_HMAC_CLASS;
    }
    bcrypt_cost(hash).unwrap_or(ARGON_CLASS)
}

/// Installs the pepper legacy `hmac_sha256$v1` records verify under.
///
/// Call once at boot, before serving. Without it such records refuse as an
/// unusable credential hash, after the same padded work as any refusal.
///
/// # Errors
///
/// Returns the pepper back if it is shorter than
/// [`LEGACY_HMAC_MIN_PEPPER_BYTES`] or one is already installed.
pub fn install_legacy_hmac_pepper(pepper: Vec<u8>) -> Result<(), Zeroizing<Vec<u8>>> {
    let pepper = Zeroizing::new(pepper);
    if pepper.len() < LEGACY_HMAC_MIN_PEPPER_BYTES {
        return Err(pepper);
    }
    LEGACY_HMAC_PEPPER.set(pepper)
}

fn is_legacy_hmac(hash: &str) -> bool {
    hash.starts_with(LEGACY_HMAC_PREFIX)
}

/// The salt as written and the decoded digest of a canonical legacy record.
fn legacy_hmac_parts(hash: &str) -> Result<(&str, [u8; LEGACY_HMAC_DIGEST_BYTES]), AuthError> {
    let rest = hash.strip_prefix(LEGACY_HMAC_PREFIX).ok_or(AuthError::InvalidCredentialHash)?;
    let (salt, digest) = rest.split_once('$').ok_or(AuthError::InvalidCredentialHash)?;
    (!salt.is_empty()
        && salt.len() <= LEGACY_HMAC_MAX_SALT
        && salt.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
    .ok_or(AuthError::InvalidCredentialHash)?;
    let mut decoded = [0; LEGACY_HMAC_DIGEST_BYTES];
    let written = Base64UrlUnpadded::decode(digest, &mut decoded)
        .map_err(|_| AuthError::InvalidCredentialHash)?;
    (written.len() == LEGACY_HMAC_DIGEST_BYTES).ok_or(AuthError::InvalidCredentialHash)?;
    Ok((salt, decoded))
}

fn check_legacy_hmac(hash: &str, password: &str) -> Result<Verified, AuthError> {
    let (salt, expected) = legacy_hmac_parts(hash)?;
    // No pepper means the record can never be proven: an unusable hash.
    let pepper = LEGACY_HMAC_PEPPER.get().ok_or(AuthError::InvalidCredentialHash)?;
    legacy_hmac_matches(pepper, salt, password, &expected)
        .then_some(Verified::Rehash)
        .ok_or(AuthError::InvalidCredentials)
}

/// Constant-time comparison of the source scheme's digest.
fn legacy_hmac_matches(pepper: &[u8], salt: &str, password: &str, expected: &[u8]) -> bool {
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(pepper) else { return false };
    mac.update(salt.as_bytes());
    mac.update(b":");
    mac.update(password.as_bytes());
    mac.verify_slice(expected).is_ok()
}

/// Work needed to imitate `class`. Unknown and Argon2id classes use the
/// current default Argon2id parameters.
const fn refusal_work(class: u32) -> RefusalWork {
    match class {
        cost @ BCRYPT_MIN_COST..=BCRYPT_MAX_COST => RefusalWork::Bcrypt(cost),
        _ => RefusalWork::Argon2,
    }
}

async fn password_job<T: Send + 'static>(
    password: String,
    work: impl FnOnce(&str) -> Result<T, Error> + Send + 'static,
) -> Result<T, Error> {
    let password = Zeroizing::new(password);
    let permit = PASSWORD_WORKERS.acquire().await.map_err(|_| Error::PasswordHashing)?;
    tokio::task::spawn_blocking(move || {
        // Cancellation of the caller must not release a still-running job's slot.
        let _permit = permit;
        work(&password)
    })
    .await?
}

fn dummy_work(password: &str) -> Result<(), Error> {
    class_work(password, REFUSAL_CLASS.load(Ordering::Relaxed))
}

/// Runs one unit of discarded work at `class`.
fn class_work(password: &str, class: u32) -> Result<(), Error> {
    match refusal_work(class) {
        RefusalWork::Bcrypt(cost) => bcrypt_dummy_work(password, cost),
        RefusalWork::Argon2 => argon_dummy_work(password),
    }
}

fn argon_dummy_work(password: &str) -> Result<(), Error> {
    let mut output = Zeroizing::new([0; 32]);
    Argon2::default()
        .hash_password_into(password.as_bytes(), DUMMY_SALT, &mut output[..])
        .map_err(|_| Error::PasswordHashing)
}

/// Verifies a fixed, never-stored bcrypt record so the refusal costs one key
/// schedule at `cost`. The comparison always fails and its result is discarded.
fn bcrypt_dummy_work(password: &str, cost: u32) -> Result<(), Error> {
    let hash = format!("$2b${cost:02}${DUMMY_BCRYPT_BODY}");
    bcrypt::verify(password.as_bytes(), &hash).map_err(|_| Error::PasswordHashing)?;
    Ok(())
}

/// Inputs no verifier can prove: empty, or a NUL byte bcrypt-ruby never hashed.
fn unsupported_password(hash: &str, password: &str) -> bool {
    password.is_empty() || (is_bcrypt(hash) && password.contains('\0'))
}

fn is_bcrypt(hash: &str) -> bool {
    hash.starts_with("$2")
}

fn needs_dummy(hash: &str, password: &str, refusal: AuthError) -> bool {
    refusal == AuthError::InvalidCredentialHash || unsupported_password(hash, password)
}

fn generate_hash(password: &str) -> Result<String, Error> {
    Argon2::default()
        .hash_password(password.as_bytes())
        .map(|hash| hash.to_string())
        .map_err(|_| Error::PasswordHashing)
}

/// Verifies the password and reports whether the record must be replaced.
fn check_password(hash: &str, password: &str) -> Result<Verified, AuthError> {
    (!unsupported_password(hash, password)).ok_or(AuthError::InvalidCredentials)?;
    if is_bcrypt(hash) {
        return check_bcrypt(hash, password);
    }
    if is_legacy_hmac(hash) {
        return check_legacy_hmac(hash, password);
    }
    let (parsed, params) = bounded_argon(hash)?;
    Argon2::default().verify_password(password.as_bytes(), &parsed).map_err(
        |error| match error {
            argon2::password_hash::Error::PasswordInvalid => AuthError::InvalidCredentials,
            _ => AuthError::InvalidCredentialHash,
        },
    )?;
    // Records weaker than current policy are replaced on successful login.
    Ok(if meets_policy(&parsed, &params) { Verified::Keep } else { Verified::Rehash })
}

/// Whether a stored Argon2 record already meets the generation policy, which is
/// the current Argon2id default and the OWASP floor: 19 MiB, t=2, p=1, 32 bytes.
fn meets_policy(parsed: &PasswordHash, params: &Params) -> bool {
    parsed.algorithm.as_str() == "argon2id"
        && parsed.version == Some(ARGON_VERSION)
        && params.m_cost() >= Params::DEFAULT_M_COST
        && params.t_cost() >= Params::DEFAULT_T_COST
        && params.p_cost() >= Params::DEFAULT_P_COST
        && params.output_len().is_some_and(|len| len >= Params::DEFAULT_OUTPUT_LEN)
}

fn bounded_argon(hash: &str) -> Result<(PasswordHash, Params), AuthError> {
    let parsed = PasswordHash::new(hash).map_err(|_| AuthError::InvalidCredentialHash)?;
    // The PHC verifier returns PasswordInvalid without hashing if either field
    // is absent. Classify that malformed record as a cheap refusal explicitly.
    (parsed.salt.is_some() && parsed.hash.is_some()).ok_or(AuthError::InvalidCredentialHash)?;
    let params = Params::try_from(&parsed).map_err(|_| AuthError::InvalidCredentialHash)?;
    // Imported hash parameters are not trusted resource-allocation instructions.
    (params.m_cost() <= ARGON_MAX_M_COST
        && params.t_cost() <= ARGON_MAX_T_COST
        && params.p_cost() <= ARGON_MAX_P_COST
        && params.output_len().is_some_and(|len| len <= ARGON_MAX_OUTPUT_LEN))
    .ok_or(AuthError::InvalidCredentialHash)?;
    Ok((parsed, params))
}

/// Returns the accepted cost of a canonical bcrypt record.
fn bcrypt_cost(hash: &str) -> Result<u32, AuthError> {
    // Reject obsolete/buggy versions (notably 2x) and noncanonical formats.
    (hash.len() == 60
        && (hash.starts_with("$2a$") || hash.starts_with("$2b$") || hash.starts_with("$2y$"))
        && hash.as_bytes()[4..6].iter().all(u8::is_ascii_digit)
        && hash.as_bytes().get(6) == Some(&b'$'))
    .ok_or(AuthError::InvalidCredentialHash)?;
    let cost: u32 = hash
        .get(4..6)
        .and_then(|value| value.parse().ok())
        .ok_or(AuthError::InvalidCredentialHash)?;
    (BCRYPT_MIN_COST..=BCRYPT_MAX_COST).contains(&cost).ok_or(AuthError::InvalidCredentialHash)?;
    Ok(cost)
}

fn check_bcrypt(hash: &str, password: &str) -> Result<Verified, AuthError> {
    bcrypt_cost(hash)?;
    // bcrypt-ruby silently truncated at 72 bytes, so this is exactly the secret
    // the Rails application accepted. Truncation is by bytes, not characters.
    let bytes = password.as_bytes();
    let proven = &bytes[..bytes.len().min(BCRYPT_MAX_PASSWORD_BYTES)];
    bcrypt::verify(proven, hash)
        .map_err(|_| AuthError::InvalidCredentialHash)?
        .ok_or(AuthError::InvalidCredentials)?;
    // Never bind an unverified suffix into an Argon2id replacement, which has
    // no length limit: such a record keeps its bcrypt hash.
    Ok(if bytes.len() > BCRYPT_MAX_PASSWORD_BYTES { Verified::Keep } else { Verified::Rehash })
}

/// Structural/resource validation only: importing a hash does not verify a password.
pub(super) fn validate_import_hash(hash: &str) -> Result<(), AuthError> {
    use base64ct::{Base64Bcrypt, Encoding};

    (hash.is_ascii() && hash.len() <= 512).ok_or(AuthError::InvalidCredentialHash)?;
    if hash.starts_with("$2") {
        bcrypt_cost(hash)?;
        // Validate both encodings, including unused trailing bits, without KDF work.
        let salt =
            Base64Bcrypt::decode_vec(&hash[7..29]).map_err(|_| AuthError::InvalidCredentialHash)?;
        let output =
            Base64Bcrypt::decode_vec(&hash[29..]).map_err(|_| AuthError::InvalidCredentialHash)?;
        return (salt.len() == 16 && output.len() == 23).ok_or(AuthError::InvalidCredentialHash);
    }
    if is_legacy_hmac(hash) {
        // Structural only: a pepper is a serving secret the importer never needs.
        return legacy_hmac_parts(hash).map(drop);
    }
    let (parsed, params) = bounded_argon(hash)?;
    // An import may exceed current policy, never fall below it: a weaker record
    // would be accepted here and then rewritten on the owner's next login.
    (meets_policy(&parsed, &params) && parsed.salt.as_ref().is_some_and(|salt| salt.len() >= 8))
        .ok_or(AuthError::InvalidCredentialHash)
}

#[cfg(test)]
mod tests;
