use base64::Engine;
use subtle::ConstantTimeEq;

use crate::error::{Error, Result};

/// Minimum bcrypt cost accepted.
pub const MIN_COST: u32 = 4;
/// Maximum bcrypt cost accepted.
pub const MAX_COST: u32 = 31;
/// Length of a bcrypt salt (16 raw bytes, 22 base64 chars).
pub const SALT_RAW_LEN: usize = 16;
/// Number of characters in the textual bcrypt salt.
pub const SALT_STR_LEN: usize = 22;
/// Length of the bcrypt checksum (23 raw bytes, 31 base64 chars).
pub const CHECKSUM_STR_LEN: usize = 31;
/// Largest leading-`.` count we allow (`size` cannot exceed the checksum length).
pub const MAX_LEADING_CHARS: usize = CHECKSUM_STR_LEN;

/// Encodes bytes using bcrypt's base64 (standard MSB-first, no padding). Uses the
/// engine exported by the `bcrypt` crate itself, so it always matches byte-for-byte.
pub fn bcrypt_b64_encode(data: &[u8]) -> String {
    bcrypt::BASE_64.encode(data)
}

/// Decodes bytes from bcrypt's base64 (standard MSB-first, no padding).
pub fn bcrypt_b64_decode(s: &str) -> Result<Vec<u8>> {
    bcrypt::BASE_64
        .decode(s)
        .map_err(|e| Error::InvalidSalt(format!("invalid bcrypt base64: {e}")))
}

/// Validates a textual bcrypt salt (exactly 22 valid characters).
pub fn validate_salt(salt: &str) -> Result<()> {
    if salt.len() != SALT_STR_LEN {
        return Err(Error::InvalidSalt(format!(
            "expected {SALT_STR_LEN} characters, got {}",
            salt.len()
        )));
    }
    if bcrypt_b64_decode(salt)?.len() != SALT_RAW_LEN {
        return Err(Error::InvalidSalt(
            "decoded to the wrong number of bytes".into(),
        ));
    }
    Ok(())
}

/// Decodes a 22-character textual bcrypt salt into its 16 raw bytes.
pub fn decode_salt(salt: &str) -> Result<[u8; SALT_RAW_LEN]> {
    validate_salt(salt)?;
    let bytes = bcrypt_b64_decode(salt)?;
    if bytes.len() != SALT_RAW_LEN {
        return Err(Error::InvalidSalt(format!(
            "decoded to {} bytes, expected {SALT_RAW_LEN}",
            bytes.len()
        )));
    }
    let mut raw = [0u8; SALT_RAW_LEN];
    raw.copy_from_slice(&bytes);
    Ok(raw)
}

/// Extracts the 31-character checksum from a full bcrypt hash string (`$2b$<cost>$<salt><checksum>`).
///
/// Returns `None` if the string does not have the expected shape.
pub fn extract_checksum(hash: &str) -> Option<&str> {
    let body = hash.rsplit_once('$')?.1;
    if body.len() != SALT_STR_LEN + CHECKSUM_STR_LEN {
        return None;
    }
    Some(&body[SALT_STR_LEN..])
}

/// Number of leading `.` characters in the checksum (each `.` = 6 leading zero bits).
pub fn leading_zero_chars(hash: &str) -> Result<usize> {
    let checksum = extract_checksum(hash)
        .ok_or_else(|| Error::InvalidChallenge(format!("malformed bcrypt hash: {hash}")))?;
    Ok(checksum.bytes().take_while(|&c| c == b'.').count())
}

/// Number of trailing `.` characters in the checksum (each `.` = 6 trailing zero bits).
pub fn trailing_zero_chars(hash: &str) -> Result<usize> {
    let checksum = extract_checksum(hash)
        .ok_or_else(|| Error::InvalidChallenge(format!("malformed bcrypt hash: {hash}")))?;
    Ok(checksum.bytes().rev().take_while(|&c| c == b'.').count())
}

/// Returns true when `hash` satisfies the given captcha type and difficulty.
pub fn difficulty_ok(hash: &str, captcha_type: crate::CaptchaType, size: usize) -> Result<bool> {
    if size == 0 || size > MAX_LEADING_CHARS {
        return Err(Error::InvalidChallenge(format!(
            "size {size} out of range 1..={MAX_LEADING_CHARS}"
        )));
    }
    let checksum = extract_checksum(hash)
        .ok_or_else(|| Error::InvalidChallenge(format!("malformed bcrypt hash: {hash}")))?;
    let leading = checksum.bytes().take_while(|&c| c == b'.').count();
    let trailing = checksum.bytes().rev().take_while(|&c| c == b'.').count();
    match captcha_type {
        crate::CaptchaType::Exact => {
            // exactly `size` leading dots, and the next character is not a dot
            Ok(leading == size && checksum.as_bytes().get(size).is_none_or(|&c| c != b'.'))
        }
        crate::CaptchaType::Prefix => {
            // at least `size` leading dots
            Ok(leading >= size)
        }
        crate::CaptchaType::Suffix => {
            // at least `size` trailing dots
            Ok(trailing >= size)
        }
    }
}

/// Constant-time comparison of two byte slices. Unequal lengths are handled safely (always
/// treated as not equal, no early return on length mismatch by callers).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    bool::from(a.ct_eq(b))
}
