//! Optional Ed25519 challenge signing (feature `sign`).
//!
//! In [`crate::PowCaptcha<crate::Signed>`] mode the server signs the canonical bytes of each
//! issued challenge. A client cannot tamper with `salt`, `captcha_type`, `size`, `cost` or
//! `expires_at` without invalidating the signature, and verification does not require any
//! storage.
//!
//! A [`Signer`] may hold the secret half (construct via `from_bytes`/`from_base64`/
//! `generate`) for signing and verifying, or only the public half (construct via
//! `from_public_bytes`/`from_public_base64`) for verifying only - e.g. on a server that only
//! received the public key.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use ed25519_dalek::{Signature, Signer as _, SigningKey, Verifier as _, VerifyingKey};

use crate::error::{Error, Result};

/// An Ed25519 signing/verifying key.
#[derive(Clone)]
pub struct Signer {
    /// The 32-byte secret seed, absent when only the public half is available.
    seed: Option<[u8; 32]>,
    verifying: VerifyingKey,
}

impl std::fmt::Debug for Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Signer")
            .field("public_key", &self.public_key_base64())
            .finish_non_exhaustive()
    }
}

impl Signer {
    /// Creates a signer from a 32-byte secret seed.
    pub fn from_bytes(seed: [u8; 32]) -> Self {
        let key = SigningKey::from_bytes(&seed);
        Self {
            seed: Some(seed),
            verifying: key.verifying_key(),
        }
    }

    /// Creates a signer from a 32-byte slice.
    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        let seed: [u8; 32] = bytes
            .try_into()
            .map_err(|_| Error::InvalidConfig("secret key must be exactly 32 bytes".into()))?;
        Ok(Self::from_bytes(seed))
    }

    /// Creates a signer from a standard base64-encoded 32-byte secret seed.
    pub fn from_base64(encoded: &str) -> Result<Self> {
        let bytes = B64.decode(encoded)?;
        Self::from_slice(&bytes)
    }

    /// Generates a fresh random key.
    pub fn generate() -> Result<Self> {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(|e| Error::Rng(e.to_string()))?;
        Ok(Self::from_bytes(seed))
    }

    /// Creates a verify-only signer from a 32-byte public key.
    pub fn from_public_bytes(public: [u8; 32]) -> Result<Self> {
        Ok(Self {
            seed: None,
            verifying: VerifyingKey::from_bytes(&public)?,
        })
    }

    /// Creates a verify-only signer from a standard base64-encoded public key.
    pub fn from_public_base64(encoded: &str) -> Result<Self> {
        let bytes = B64.decode(encoded)?;
        let public: [u8; 32] = bytes
            .try_into()
            .map_err(|_| Error::InvalidConfig("public key must be exactly 32 bytes".into()))?;
        Self::from_public_bytes(public)
    }

    /// Returns true when this signer holds the secret half and can produce signatures.
    pub fn can_sign(&self) -> bool {
        self.seed.is_some()
    }

    /// The raw 32-byte secret seed.
    ///
    /// # Panics
    ///
    /// Panics if this signer only holds the public half.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.seed.expect("signer does not hold a secret key")
    }

    /// The secret seed, standard base64 encoded.
    ///
    /// # Panics
    ///
    /// Panics if this signer only holds the public half.
    pub fn to_base64(&self) -> String {
        B64.encode(self.to_bytes())
    }

    /// The public key (32 bytes).
    pub fn public_key(&self) -> [u8; 32] {
        self.verifying.to_bytes()
    }

    /// The public key, standard base64 encoded.
    pub fn public_key_base64(&self) -> String {
        B64.encode(self.public_key())
    }

    /// Signs a message, returning a standard base64-encoded signature.
    ///
    /// # Errors
    ///
    /// Fails if this signer only holds the public half.
    pub fn sign(&self, msg: &[u8]) -> Result<String> {
        let seed = self.seed.ok_or(Error::MissingSignature)?;
        let key = SigningKey::from_bytes(&seed);
        let sig: Signature = key.sign(msg);
        Ok(B64.encode(sig.to_bytes()))
    }

    /// Verifies a base64-encoded signature over `msg` against this signer's public key.
    pub fn verify(&self, msg: &[u8], sig_b64: &str) -> Result<()> {
        Self::verify_with_key(&self.public_key(), msg, sig_b64)
    }

    /// Verifies a base64-encoded signature over `msg` against an explicit public key.
    pub fn verify_with_key(public: &[u8; 32], msg: &[u8], sig_b64: &str) -> Result<()> {
        let vk = VerifyingKey::from_bytes(public)?;
        let sig_bytes: [u8; 64] = B64
            .decode(sig_b64)?
            .try_into()
            .map_err(|_| Error::InvalidChallenge("signature must be 64 bytes".into()))?;
        let sig = Signature::from_bytes(&sig_bytes);
        vk.verify(msg, &sig)?;
        Ok(())
    }
}
