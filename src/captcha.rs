use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

/// The type of captcha / proof-of-work predicate.
///
/// Each predicate looks at the 31-character bcrypt checksum (the tail of the `$2b$...` hash).
/// A `.` is index 0 in bcrypt's base64 alphabet, i.e. 6 leading/trailing zero bits.
///
/// - [`CaptchaType::Exact`] — checksum starts with **exactly** `size` `.` characters, and the
///   character after them is not a `.`. Success probability per attempt ≈ `1/64^size × 63/64`.
/// - [`CaptchaType::Prefix`] — checksum starts with **at least** `size` `.` characters.
///   Success probability per attempt ≈ `1/64^size`. Slightly easier to solve than `Exact`.
/// - [`CaptchaType::Suffix`] — checksum ends with **at least** `size` `.` characters.
///   Same difficulty as `Prefix`, but looks at the *trailing* bits instead of the leading ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
#[non_exhaustive]
pub enum CaptchaType {
    #[default]
    Exact,
    Prefix,
    Suffix,
}

impl CaptchaType {
    /// Stable tag used in the canonical signing bytes.
    pub(crate) fn tag(self) -> u8 {
        match self {
            CaptchaType::Exact => 0,
            CaptchaType::Prefix => 1,
            CaptchaType::Suffix => 2,
        }
    }
}

/// A captcha challenge issued by the server.
///
/// `hash` is empty at issuance and filled in by the solver together with `answer`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct CaptchaChallenge {
    /// The bcrypt hash the solver must produce (empty at issuance).
    pub hash: String,
    /// The 22-character bcrypt salt.
    pub salt: String,
    /// The proof-of-work predicate.
    pub captcha_type: CaptchaType,
    /// Difficulty: number of leading `.` characters in the checksum.
    pub size: usize,
    /// bcrypt cost (4..=31).
    pub cost: u32,
    /// Unix seconds after which the challenge is no longer valid.
    pub expires_at: u64,
    /// Base64-encoded Ed25519 signature (Signed mode) or empty (Stored mode).
    pub token_signature: String,
}

impl CaptchaChallenge {
    /// Returns true when the challenge has expired at `now` (unix seconds).
    pub fn is_expired(&self, now: u64) -> bool {
        now >= self.expires_at
    }

    /// Validates that the challenge fields are structurally sound.
    pub fn validate(&self) -> Result<()> {
        crate::difficulty::validate_salt(&self.salt)?;
        if self.size == 0 || self.size > crate::difficulty::MAX_LEADING_CHARS {
            return Err(Error::InvalidChallenge(format!(
                "size {} out of range 1..={}",
                self.size,
                crate::difficulty::MAX_LEADING_CHARS
            )));
        }
        if !(crate::difficulty::MIN_COST..=crate::difficulty::MAX_COST).contains(&self.cost) {
            return Err(Error::InvalidChallenge(format!(
                "cost {} out of range {MIN}..={MAX}",
                self.cost,
                MIN = crate::difficulty::MIN_COST,
                MAX = crate::difficulty::MAX_COST
            )));
        }
        Ok(())
    }
}

/// A solved captcha: the challenge echoed back plus the nonce that satisfies the predicate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct SolvedCaptcha {
    /// The bcrypt hash the solver computed.
    pub hash: String,
    /// The 22-character bcrypt salt.
    pub salt: String,
    /// The proof-of-work predicate.
    pub captcha_type: CaptchaType,
    /// Difficulty: number of leading `.` characters in the checksum.
    pub size: usize,
    /// bcrypt cost (4..=31).
    pub cost: u32,
    /// Unix seconds after which the challenge is no longer valid.
    pub expires_at: u64,
    /// Base64-encoded Ed25519 signature (Signed mode) or empty (Stored mode).
    pub token_signature: String,
    /// The nonce the solver found.
    pub answer: u64,
}

impl SolvedCaptcha {
    /// Builds a solved captcha from a challenge and the solver's result.
    pub fn from_challenge(challenge: &CaptchaChallenge, hash: String, answer: u64) -> Self {
        Self {
            hash,
            salt: challenge.salt.clone(),
            captcha_type: challenge.captcha_type,
            size: challenge.size,
            cost: challenge.cost,
            expires_at: challenge.expires_at,
            token_signature: challenge.token_signature.clone(),
            answer,
        }
    }

    /// The challenge half of the solution (used for signature verification).
    pub fn as_challenge(&self) -> CaptchaChallenge {
        CaptchaChallenge {
            hash: String::new(),
            salt: self.salt.clone(),
            captcha_type: self.captcha_type,
            size: self.size,
            cost: self.cost,
            expires_at: self.expires_at,
            token_signature: self.token_signature.clone(),
        }
    }

    /// Returns true when the solution's challenge has expired at `now` (unix seconds).
    pub fn is_expired(&self, now: u64) -> bool {
        now >= self.expires_at
    }
}
