use thiserror::Error;

/// Errors returned by this crate.
#[derive(Debug, Error)]
pub enum Error {
    /// A configuration value (cost, challenge size, ...) is out of range.
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),

    /// A salt string is malformed (wrong length or characters).
    #[error("invalid salt: {0}")]
    InvalidSalt(String),

    /// A challenge is malformed.
    #[error("invalid challenge: {0}")]
    InvalidChallenge(String),

    /// A solution is malformed.
    #[error("invalid solution: {0}")]
    InvalidSolution(String),

    /// The submitted hash does not match a fresh computation.
    #[error("invalid solution: hash mismatch")]
    HashMismatch,

    /// The proof of work predicate was not satisfied.
    #[error("invalid solution: difficulty predicate not satisfied")]
    DifficultyUnsatisfied,

    /// The challenge has expired.
    #[error("captcha expired")]
    Expired,

    /// The challenge was never issued, already redeemed, or expired (Stored mode).
    #[error("captcha already used, expired, or not issued")]
    Replay,

    /// A required signature is missing.
    #[error("signature missing")]
    MissingSignature,

    /// The signature did not verify.
    #[error("signature invalid")]
    BadSignature,

    /// The solver exceeded the configured attempt limit.
    #[error("no solution found within the attempt limit")]
    Unsolvable,

    /// No sync store is configured.
    #[error("no sync store configured")]
    NoStore,

    /// No async store is configured.
    #[error("no async store configured")]
    NoAsyncStore,

    /// A store failed.
    #[error("store error: {0}")]
    Store(String),

    /// Randomness generation failed.
    #[error("rng error: {0}")]
    Rng(String),

    /// bcrypt failed.
    #[error("bcrypt error: {0}")]
    Bcrypt(#[from] bcrypt::BcryptError),

    /// JSON (de)serialization failed.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    /// A store backend is declared but not yet implemented.
    #[error("store backend not implemented yet: {0}")]
    NotImplemented(String),
}

/// A convenience alias.
pub type Result<T> = std::result::Result<T, Error>;

#[cfg(feature = "sign")]
impl From<ed25519_dalek::SignatureError> for Error {
    fn from(_e: ed25519_dalek::SignatureError) -> Self {
        Error::BadSignature
    }
}

#[cfg(feature = "sign")]
impl From<base64::DecodeError> for Error {
    fn from(e: base64::DecodeError) -> Self {
        Error::InvalidChallenge(format!("base64: {e}"))
    }
}
