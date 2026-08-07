//! The proof-of-work solver (also used by the wasm export and the CLI).

use bcrypt::{Version, hash_with_salt};

use crate::captcha::{CaptchaChallenge, SolvedCaptcha};
use crate::difficulty::{SALT_STR_LEN, decode_salt, difficulty_ok};
use crate::error::{Error, Result};

/// Builds the bcrypt password for a given nonce: `"{salt}:{nonce}"`.
pub fn password_for_nonce(salt: &str, nonce: u64) -> String {
    debug_assert_eq!(salt.len(), SALT_STR_LEN);
    let mut pw = String::with_capacity(SALT_STR_LEN + 1 + 20);
    pw.push_str(salt);
    pw.push(':');
    pw.push_str(&nonce.to_string());
    pw
}

/// Computes the bcrypt hash (version 2b) for a challenge and a nonce.
pub fn compute_hash(challenge: &CaptchaChallenge, nonce: u64) -> Result<String> {
    compute_hash_parts(&challenge.salt, challenge.cost, nonce)
}

/// Computes the bcrypt hash string for a raw salt, cost and nonce.
pub fn compute_hash_parts(salt: &str, cost: u32, nonce: u64) -> Result<String> {
    let salt_raw = decode_salt(salt)?;
    let pw = password_for_nonce(salt, nonce);
    let parts = hash_with_salt(pw, cost, salt_raw)?;
    Ok(parts.format_for_version(Version::TwoB))
}

/// Solves a challenge by brute-forcing `nonce = 0, 1, 2, …` until the difficulty predicate
/// holds. Respects `max_attempts` (passed by the caller; `None` = unlimited).
pub fn solve(challenge: &CaptchaChallenge, max_attempts: Option<u64>) -> Result<SolvedCaptcha> {
    challenge.validate()?;

    let mut nonce: u64 = 0;
    loop {
        let hash = compute_hash(challenge, nonce)?;
        if difficulty_ok(&hash, challenge.captcha_type, challenge.size)? {
            return Ok(SolvedCaptcha::from_challenge(challenge, hash, nonce));
        }
        nonce = nonce.checked_add(1).ok_or(Error::Unsolvable)?;
        if let Some(limit) = max_attempts
            && nonce > limit
        {
            return Err(Error::Unsolvable);
        }
    }
}
