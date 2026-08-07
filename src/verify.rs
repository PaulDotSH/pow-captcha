//! Mode-agnostic proof-of-work verification.

use crate::captcha::{CaptchaType, SolvedCaptcha};
use crate::difficulty::{ct_eq, difficulty_ok, extract_checksum};
use crate::error::{Error, Result};
use crate::solve::compute_hash_parts;

/// Verifies that `solved` satisfies the proof of work for the given authoritative parameters:
///
/// 1. Recomputes `bcrypt(salt:answer, cost)`.
/// 2. Constant-time compares the recomputed checksum against `solved.hash`.
/// 3. Runs the difficulty predicate on the freshly computed hash.
pub fn verify_pow(
    salt: &str,
    size: usize,
    cost: u32,
    captcha_type: CaptchaType,
    solved: &SolvedCaptcha,
) -> Result<()> {
    if solved.captcha_type != captcha_type {
        return Err(Error::InvalidSolution(
            "captcha_type does not match the challenge".into(),
        ));
    }
    if solved.size != size || solved.cost != cost {
        return Err(Error::InvalidSolution(
            "size or cost does not match the challenge".into(),
        ));
    }

    let computed = compute_hash_parts(salt, cost, solved.answer)?;

    let expected = extract_checksum(&computed)
        .ok_or_else(|| Error::InvalidChallenge(format!("malformed computed hash: {computed}")))?;
    let submitted = extract_checksum(&solved.hash).ok_or_else(|| {
        Error::InvalidSolution(format!("malformed submitted hash: {}", solved.hash))
    })?;
    if !ct_eq(expected.as_bytes(), submitted.as_bytes()) {
        return Err(Error::HashMismatch);
    }

    if !difficulty_ok(&computed, captcha_type, size)? {
        return Err(Error::DifficultyUnsatisfied);
    }

    Ok(())
}
