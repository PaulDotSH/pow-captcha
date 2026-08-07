//! `PowCaptcha<Stored>` (recorded in a store) and `PowCaptcha<Signed>` (proven by an Ed25519
//! signature) are enforced at compile time via a [`PhantomData`] mode tag: a `Signed` captcha
//! has no store methods, and a `Stored` captcha cannot be built without a store.

use std::marker::PhantomData;
use std::sync::Arc;
use std::time::Duration;

#[cfg(feature = "sign")]
use crate::canonical::canonical_bytes;
use crate::captcha::{CaptchaChallenge, SolvedCaptcha};
use crate::common::Common;
use crate::difficulty::bcrypt_b64_encode;
use crate::error::{Error, Result};
use crate::store::{AsyncStore, Store, StoredCaptcha, now_secs};
use crate::verify::verify_pow;

#[cfg(feature = "sign")]
use crate::sign::Signer;

/// Marker type: the challenge is recorded in a [`Store`].
#[derive(Debug, Clone, Copy, Default)]
pub struct Stored;

/// Marker type: the challenge is proven by an Ed25519 signature.
#[derive(Debug, Clone, Copy, Default)]
pub struct Signed;

/// A proof-of-work captcha engine.
///
/// `M` is a [`Stored`] or [`Signed`] mode marker; `_mode: PhantomData<fn() -> M>` keeps the
/// struct `Send` + `Sync` while making the mode part of the type.
pub struct PowCaptcha<M = Stored> {
    common: Common,
    store: Option<Arc<dyn Store>>,
    async_store: Option<Arc<dyn AsyncStore>>,
    #[cfg(feature = "sign")]
    signer: Option<Signer>,
    _mode: PhantomData<fn() -> M>,
}

impl<M> PowCaptcha<M> {
    fn from_parts(
        common: Common,
        store: Option<Arc<dyn Store>>,
        async_store: Option<Arc<dyn AsyncStore>>,
    ) -> Self {
        Self {
            common,
            store,
            async_store,
            #[cfg(feature = "sign")]
            signer: None,
            _mode: PhantomData,
        }
    }

    /// The shared configuration this engine was built with.
    pub fn common(&self) -> &Common {
        &self.common
    }
}

impl<M> std::fmt::Debug for PowCaptcha<M> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PowCaptcha")
            .field("common", &self.common)
            .finish_non_exhaustive()
    }
}

impl PowCaptcha<Stored> {
    /// Starts a [`Builder`]. The builder decides the final mode (`build_stored` / `build_signed`).
    pub fn builder() -> Builder {
        Builder::default()
    }
}

impl PowCaptcha<Stored> {
    /// Creates a stored-mode engine backed by a synchronous store.
    pub fn new(common: Common, store: Arc<dyn Store>) -> Self {
        Self::from_parts(common, Some(store), None)
    }

    /// Creates a stored-mode engine backed by an asynchronous store.
    pub fn new_async(common: Common, store: Arc<dyn AsyncStore>) -> Self {
        Self::from_parts(common, None, Some(store))
    }

    /// The synchronous store, if configured.
    pub fn store(&self) -> Option<&dyn Store> {
        self.store.as_deref()
    }

    /// The asynchronous store, if configured.
    pub fn async_store(&self) -> Option<&dyn AsyncStore> {
        self.async_store.as_deref()
    }

    /// Generates a challenge, recording it in the synchronous store.
    pub fn generate(&self) -> Result<CaptchaChallenge> {
        let store = self.store.as_ref().ok_or(Error::NoStore)?;
        let challenge = build_challenge(&self.common)?;
        store.insert(
            &challenge.salt,
            &stored_meta(&challenge, self.common.ttl),
            self.common.ttl,
        )?;
        Ok(challenge)
    }

    /// Verifies a solution. The store is the authority for "issued by this server": the record
    /// is consumed atomically (replay is rejected) and expired records yield [`Error::Replay`].
    pub fn verify(&self, solved: &SolvedCaptcha) -> Result<()> {
        let store = self.store.as_ref().ok_or(Error::NoStore)?;
        let meta = store.consume(&solved.salt)?.ok_or(Error::Replay)?;
        verify_pow(&meta.salt, meta.size, meta.cost, meta.captcha_type, solved)
    }

    /// Removes all expired challenge records from the store; returns the number removed.
    pub fn clean_expired(&self) -> Result<usize> {
        self.store.as_ref().ok_or(Error::NoStore)?.clean_expired()
    }

    /// Generates a challenge, recording it in the asynchronous store.
    pub async fn generate_async(&self) -> Result<CaptchaChallenge> {
        let store = self.async_store.as_ref().ok_or(Error::NoAsyncStore)?;
        let challenge = build_challenge(&self.common)?;
        store
            .insert(
                &challenge.salt,
                &stored_meta(&challenge, self.common.ttl),
                self.common.ttl,
            )
            .await?;
        Ok(challenge)
    }

    /// Async counterpart of [`PowCaptcha::<Stored>::verify`].
    pub async fn verify_async(&self, solved: &SolvedCaptcha) -> Result<()> {
        let store = self.async_store.as_ref().ok_or(Error::NoAsyncStore)?;
        let meta = store.consume(&solved.salt).await?.ok_or(Error::Replay)?;
        verify_pow(&meta.salt, meta.size, meta.cost, meta.captcha_type, solved)
    }

    /// Async counterpart of [`PowCaptcha::<Stored>::clean_expired`].
    pub async fn clean_expired_async(&self) -> Result<usize> {
        self.async_store
            .as_ref()
            .ok_or(Error::NoAsyncStore)?
            .clean_expired()
            .await
    }
}

#[cfg(feature = "sign")]
impl PowCaptcha<Signed> {
    /// Creates a signed-mode engine with the given secret key.
    pub fn new(common: Common, signer: Signer) -> Self {
        let mut captcha = Self::from_parts(common, None, None);
        captcha.signer = Some(signer);
        captcha
    }

    /// Creates a verify-only signed-mode engine from a public key. Signing is not possible.
    pub fn with_public_key(common: Common, public_key: [u8; 32]) -> Result<Self> {
        let signer = Signer::from_public_bytes(public_key)?;
        Ok(Self::new(common, signer))
    }

    /// Creates a verify-only signed-mode engine from a base64-encoded public key.
    pub fn with_public_key_base64(common: Common, public_key_b64: &str) -> Result<Self> {
        let signer = Signer::from_public_base64(public_key_b64)?;
        Ok(Self::new(common, signer))
    }

    /// The signing key (holds only the public half when built via `with_public_key`).
    pub fn signer(&self) -> &Signer {
        self.signer
            .as_ref()
            .expect("signer is always set in Signed mode")
    }

    /// Generates a challenge, signing its canonical bytes. Nothing is stored.
    pub fn generate(&self) -> Result<CaptchaChallenge> {
        let signer = self
            .signer
            .as_ref()
            .expect("signer is always set in Signed mode");
        let mut challenge = build_challenge(&self.common)?;
        let sig = signer.sign(&canonical_bytes(&challenge))?;
        challenge.token_signature = sig;
        Ok(challenge)
    }

    /// Verifies a solution without any storage: the signature proves this server issued the
    /// challenge and that `expires_at` (and the other parameters) were not tampered with.
    pub fn verify(&self, solved: &SolvedCaptcha) -> Result<()> {
        if solved.token_signature.is_empty() {
            return Err(Error::MissingSignature);
        }
        let signer = self
            .signer
            .as_ref()
            .expect("signer is always set in Signed mode");
        signer.verify(
            &canonical_bytes(&solved.as_challenge()),
            &solved.token_signature,
        )?;
        if solved.is_expired(now_secs()) {
            return Err(Error::Expired);
        }
        verify_pow(
            &solved.salt,
            solved.size,
            solved.cost,
            solved.captcha_type,
            solved,
        )
    }
}

/// Builds a challenge without touching any store.
pub(crate) fn build_challenge(common: &Common) -> Result<CaptchaChallenge> {
    let salt = generate_salt()?;
    let now = now_secs();
    let expires_at = now.saturating_add(common.ttl.as_secs());
    Ok(CaptchaChallenge {
        hash: String::new(),
        salt,
        captcha_type: common.captcha_type,
        size: common.challenge_size,
        cost: common.cost,
        expires_at,
        token_signature: String::new(),
    })
}

fn stored_meta(challenge: &CaptchaChallenge, ttl: Duration) -> StoredCaptcha {
    StoredCaptcha {
        salt: challenge.salt.clone(),
        captcha_type: challenge.captcha_type,
        size: challenge.size,
        cost: challenge.cost,
        issued_at: challenge.expires_at.saturating_sub(ttl.as_secs()),
        expires_at: challenge.expires_at,
    }
}

/// Generates a fresh random 22-character bcrypt salt.
pub(crate) fn generate_salt() -> Result<String> {
    let mut raw = [0u8; 16];
    getrandom::fill(&mut raw).map_err(|e| Error::Rng(e.to_string()))?;
    Ok(bcrypt_b64_encode(&raw))
}

/// Builder for [`PowCaptcha`]. Picks the mode by which credential is provided:
/// a store (`store` / `async_store`) or a signer (`signer`). Setting both, or neither, is an
/// error at build time.
#[derive(Default)]
pub struct Builder {
    common: Option<Common>,
    store: Option<Arc<dyn Store>>,
    async_store: Option<Arc<dyn AsyncStore>>,
    #[cfg(feature = "sign")]
    signer: Option<Signer>,
}

impl Builder {
    /// Sets the shared configuration.
    pub fn common(mut self, common: Common) -> Self {
        self.common = Some(common);
        self
    }

    /// Sets a synchronous store (Stored mode).
    pub fn store(mut self, store: Arc<dyn Store>) -> Self {
        self.store = Some(store);
        self
    }

    /// Sets an asynchronous store (Stored mode).
    pub fn async_store(mut self, store: Arc<dyn AsyncStore>) -> Self {
        self.async_store = Some(store);
        self
    }

    /// Sets a signing key (Signed mode). Mutually exclusive with the store setters.
    #[cfg(feature = "sign")]
    pub fn signer(mut self, signer: Signer) -> Self {
        self.signer = Some(signer);
        self
    }

    /// Builds a stored-mode engine. Fails if no store was provided, or if a signer was set.
    pub fn build_stored(self) -> Result<PowCaptcha<Stored>> {
        #[cfg(feature = "sign")]
        if self.signer.is_some() {
            return Err(Error::InvalidConfig(
                "cannot combine a store and a signer: pick one mode".into(),
            ));
        }
        if self.store.is_none() && self.async_store.is_none() {
            return Err(Error::InvalidConfig(
                "stored mode requires a store (use .store(..) or .async_store(..))".into(),
            ));
        }
        Ok(PowCaptcha::from_parts(
            self.common.unwrap_or_default(),
            self.store,
            self.async_store,
        ))
    }

    /// Builds a signed-mode engine. Fails if no signer was provided, or if a store was set.
    #[cfg(feature = "sign")]
    pub fn build_signed(self) -> Result<PowCaptcha<Signed>> {
        if self.store.is_some() || self.async_store.is_some() {
            return Err(Error::InvalidConfig(
                "cannot combine a store and a signer: pick one mode".into(),
            ));
        }
        let signer = self
            .signer
            .ok_or_else(|| Error::InvalidConfig("signed mode requires a signer".into()))?;
        let mut captcha: PowCaptcha<Signed> =
            PowCaptcha::from_parts(self.common.unwrap_or_default(), None, None);
        captcha.signer = Some(signer);
        Ok(captcha)
    }
}
