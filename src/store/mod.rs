//! Store abstraction for the Stored mode.
//!
//! A `Store` records every issued challenge (keyed by its salt) so the server can verify that
//! it issued the captcha and that it has not already been redeemed. `consume` is the atomic
//! one-time operation that prevents replay. Expired entries are dropped on access and can be
//! swept explicitly with `clean_expired`.
//!
//! Backends are optional: Redis, Skytable and Diesel are behind feature flags. The always
//! available [`InMemoryStore`] covers single-process development and testing.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::captcha::CaptchaType;
use crate::error::{Error, Result};

/// Current unix time in seconds.
pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// A challenge record as kept by a store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredCaptcha {
    /// The challenge salt (store key).
    pub salt: String,
    /// The proof-of-work predicate.
    pub captcha_type: CaptchaType,
    /// Difficulty.
    pub size: usize,
    /// bcrypt cost.
    pub cost: u32,
    /// Unix seconds when the challenge was issued.
    pub issued_at: u64,
    /// Unix seconds when the challenge expires.
    pub expires_at: u64,
}

impl StoredCaptcha {
    /// Returns true when expired at `now` (unix seconds).
    pub fn is_expired(&self, now: u64) -> bool {
        now >= self.expires_at
    }
}

/// A synchronous store.
pub trait Store: Send + Sync {
    /// Inserts a challenge record with a best-effort TTL.
    fn insert(&self, salt: &str, meta: &StoredCaptcha, ttl: Duration) -> Result<()>;

    /// Atomically removes and returns the record for `salt`, or `None` if it is absent,
    /// already consumed, or expired.
    fn consume(&self, salt: &str) -> Result<Option<StoredCaptcha>>;

    /// Deletes a record regardless of expiry.
    fn delete(&self, salt: &str) -> Result<()>;

    /// Removes all expired records; returns the number removed.
    fn clean_expired(&self) -> Result<usize>;
}

/// An asynchronous store (tokio runtime driven by the caller).
#[async_trait]
pub trait AsyncStore: Send + Sync {
    /// Inserts a challenge record with a best-effort TTL.
    async fn insert(&self, salt: &str, meta: &StoredCaptcha, ttl: Duration) -> Result<()>;

    /// Atomically removes and returns the record for `salt`, or `None` if it is absent,
    /// already consumed, or expired.
    async fn consume(&self, salt: &str) -> Result<Option<StoredCaptcha>>;

    /// Deletes a record regardless of expiry.
    async fn delete(&self, salt: &str) -> Result<()>;

    /// Removes all expired records; returns the number removed.
    async fn clean_expired(&self) -> Result<usize>;
}

/// An in-memory store backed by a `Mutex<HashMap>`. Suitable for single-process development,
/// tests, and as a default that needs no services. Cloning shares the underlying map.
#[derive(Debug, Clone, Default)]
pub struct InMemoryStore {
    inner: Arc<Mutex<HashMap<String, StoredCaptcha>>>,
}

impl InMemoryStore {
    /// Creates an empty in-memory store.
    pub fn new() -> Self {
        Self::default()
    }

    /// The number of currently stored (non-expired) records.
    pub fn len(&self) -> usize {
        let now = now_secs();
        self.inner
            .lock()
            .map(|m| m.values().filter(|v| !v.is_expired(now)).count())
            .unwrap_or(0)
    }

    /// Returns true when the store holds no non-expired records.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Store for InMemoryStore {
    fn insert(&self, salt: &str, meta: &StoredCaptcha, _ttl: Duration) -> Result<()> {
        let mut map = self
            .inner
            .lock()
            .map_err(|e| Error::Store(format!("in-memory lock poisoned: {e}")))?;
        map.insert(salt.to_string(), meta.clone());
        Ok(())
    }

    fn consume(&self, salt: &str) -> Result<Option<StoredCaptcha>> {
        let now = now_secs();
        let mut map = self
            .inner
            .lock()
            .map_err(|e| Error::Store(format!("in-memory lock poisoned: {e}")))?;
        match map.remove(salt) {
            Some(meta) if !meta.is_expired(now) => Ok(Some(meta)),
            Some(_) => Ok(None), // expired: treated as not issued
            None => Ok(None),
        }
    }

    fn delete(&self, salt: &str) -> Result<()> {
        let mut map = self
            .inner
            .lock()
            .map_err(|e| Error::Store(format!("in-memory lock poisoned: {e}")))?;
        map.remove(salt);
        Ok(())
    }

    fn clean_expired(&self) -> Result<usize> {
        let now = now_secs();
        let mut map = self
            .inner
            .lock()
            .map_err(|e| Error::Store(format!("in-memory lock poisoned: {e}")))?;
        let before = map.len();
        map.retain(|_, v| !v.is_expired(now));
        Ok(before - map.len())
    }
}

/// Async wrapper around an [`InMemoryStore`]. No tokio runtime is required to drive it.
#[derive(Debug, Clone, Default)]
pub struct InMemoryAsyncStore {
    inner: InMemoryStore,
}

impl InMemoryAsyncStore {
    /// Creates an empty async in-memory store.
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl AsyncStore for InMemoryAsyncStore {
    async fn insert(&self, salt: &str, meta: &StoredCaptcha, ttl: Duration) -> Result<()> {
        Store::insert(&self.inner, salt, meta, ttl)
    }

    async fn consume(&self, salt: &str) -> Result<Option<StoredCaptcha>> {
        Store::consume(&self.inner, salt)
    }

    async fn delete(&self, salt: &str) -> Result<()> {
        Store::delete(&self.inner, salt)
    }

    async fn clean_expired(&self) -> Result<usize> {
        Store::clean_expired(&self.inner)
    }
}

/// Redis-backed stores (sync + async).
#[cfg(feature = "store-redis")]
pub mod redis;

/// Skytable-backed stores (sync + async).
#[cfg(feature = "store-skytable")]
pub mod skytable;

/// Diesel-backed stores (sync + async). Requires `diesel-sqlite` and/or
/// `diesel-pg`; the store selects the backend from the connection string.
#[cfg(any(feature = "diesel-sqlite", feature = "diesel-pg"))]
pub mod diesel;
