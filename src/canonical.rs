use crate::CaptchaChallenge;

/// Versioned prefix for the canonical encoding signed by the server.
pub const CANONICAL_PREFIX: &[u8] = b"pow-captcha:v2\0";

/// Deterministic canonical byte encoding of the challenge fields that are signed:
/// `{salt, captcha_type, size, cost, expires_at}`.
///
/// The encoding is stable across crate versions and is identical between `sign` and `verify`.
pub fn canonical_bytes(challenge: &CaptchaChallenge) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + challenge.salt.len());
    out.extend_from_slice(CANONICAL_PREFIX);
    out.extend_from_slice(challenge.salt.as_bytes());
    out.push(0);
    out.push(challenge.captcha_type.tag());
    out.push(0);
    out.extend_from_slice(&challenge.size.to_le_bytes());
    out.extend_from_slice(&challenge.cost.to_le_bytes());
    out.extend_from_slice(&challenge.expires_at.to_le_bytes());
    out
}
