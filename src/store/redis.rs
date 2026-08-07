//! Redis-backed stores (sync + async).
//!
//! Keys are namespaced under a fixed prefix (`pow-captcha:`), values are the JSON
//! encoding of [`StoredCaptcha`], and every key carries a native Redis TTL via
//! `SETEX`. `consume` is the atomic one-time `GETDEL`, so an already-consumed or
//! already-expired key returns `None` exactly once.

use std::time::Duration;

use serde_json;

use crate::error::{Error, Result};
use crate::store::{Store, StoredCaptcha, now_secs};

/// Default key prefix for captcha records.
pub const DEFAULT_KEY_PREFIX: &str = "pow-captcha:";

fn store_err<E: std::fmt::Display>(e: E) -> Error {
    Error::Store(e.to_string())
}

/// A synchronous, pooled Redis store.
///
/// Connections are drawn from an `r2d2` pool, so the store is `Send + Sync` and
/// safe to share across threads. Construct it with any Redis connection string,
/// e.g. `redis://127.0.0.1:6379`.
#[derive(Debug, Clone)]
pub struct RedisStore {
    pool: r2d2::Pool<redis::Client>,
    prefix: String,
}

impl RedisStore {
    /// Creates a Redis-backed store from a connection string.
    ///
    /// The URL may contain a username/password/database, e.g.
    /// `redis://user:pass@127.0.0.1:6379/0` or `rediss://...` for TLS.
    pub fn new(url: &str) -> Result<Self> {
        Self::new_with_prefix(url, DEFAULT_KEY_PREFIX)
    }

    /// Creates a Redis-backed store with a custom key prefix.
    pub fn new_with_prefix(url: &str, prefix: &str) -> Result<Self> {
        let client = redis::Client::open(url).map_err(store_err)?;
        let pool = r2d2::Pool::builder()
            .build(client)
            .map_err(|e| Error::Store(format!("redis pool: {e}")))?;
        Ok(Self {
            pool,
            prefix: prefix.to_string(),
        })
    }

    fn key(&self, salt: &str) -> String {
        format!("{}{}", self.prefix, salt)
    }
}

impl Store for RedisStore {
    fn insert(&self, salt: &str, meta: &StoredCaptcha, ttl: Duration) -> Result<()> {
        use redis::Commands;
        let mut con = self.pool.get().map_err(store_err)?;
        let json = serde_json::to_string(meta)?;
        let secs = ttl.as_secs().max(1);
        let _: () = con.set_ex(self.key(salt), json, secs).map_err(store_err)?;
        Ok(())
    }

    fn consume(&self, salt: &str) -> Result<Option<StoredCaptcha>> {
        use redis::Commands;
        let mut con = self.pool.get().map_err(store_err)?;
        let value: Option<String> = con.get_del(self.key(salt)).map_err(store_err)?;
        let Some(json) = value else {
            return Ok(None);
        };
        let meta: StoredCaptcha = serde_json::from_str(&json)?;
        if meta.is_expired(now_secs()) {
            return Ok(None);
        }
        Ok(Some(meta))
    }

    fn delete(&self, salt: &str) -> Result<()> {
        use redis::Commands;
        let mut con = self.pool.get().map_err(store_err)?;
        let _: usize = con.del(self.key(salt)).map_err(store_err)?;
        Ok(())
    }

    fn clean_expired(&self) -> Result<usize> {
        let mut con = self.pool.get().map_err(store_err)?;
        let pattern = format!("{}*", self.prefix);
        let mut removed = 0usize;
        let mut cursor = 0u64;
        loop {
            let (next, keys): (u64, Vec<String>) = redis::cmd("SCAN")
                .arg(cursor)
                .arg("MATCH")
                .arg(&pattern)
                .arg("COUNT")
                .arg(100)
                .query(&mut con)
                .map_err(store_err)?;
            for key in keys {
                let value: Option<String> = redis::cmd("GET")
                    .arg(&key)
                    .query(&mut con)
                    .map_err(store_err)?;
                let expired = match value.as_deref().map(serde_json::from_str::<StoredCaptcha>) {
                    Some(Ok(meta)) => meta.is_expired(now_secs()),
                    _ => {
                        // No parseable value or no TTL: sweep the key defensively.
                        let ttl: i64 = redis::cmd("TTL")
                            .arg(&key)
                            .query(&mut con)
                            .map_err(store_err)?;
                        ttl < 0
                    }
                };
                if expired {
                    let _: usize = redis::cmd("DEL")
                        .arg(&key)
                        .query(&mut con)
                        .map_err(store_err)?;
                    removed += 1;
                }
            }
            cursor = next;
            if cursor == 0 {
                break;
            }
        }
        Ok(removed)
    }
}

/// An asynchronous Redis store backed by a multiplexed connection.
#[cfg(feature = "store-redis-async")]
#[derive(Debug, Clone)]
pub struct RedisAsyncStore {
    client: redis::Client,
    conn: tokio::sync::OnceCell<redis::aio::MultiplexedConnection>,
    prefix: String,
}

#[cfg(feature = "store-redis-async")]
impl RedisAsyncStore {
    /// Creates an async Redis-backed store from a connection string.
    ///
    /// The multiplexed connection is established lazily on first use, so this
    /// constructor is non-blocking.
    pub fn new(url: &str) -> Result<Self> {
        Self::new_with_prefix(url, DEFAULT_KEY_PREFIX)
    }

    /// Creates an async Redis-backed store with a custom key prefix.
    pub fn new_with_prefix(url: &str, prefix: &str) -> Result<Self> {
        let client = redis::Client::open(url).map_err(store_err)?;
        Ok(Self {
            client,
            conn: tokio::sync::OnceCell::new(),
            prefix: prefix.to_string(),
        })
    }

    fn key(&self, salt: &str) -> String {
        format!("{}{}", self.prefix, salt)
    }

    async fn con(&self) -> Result<&redis::aio::MultiplexedConnection> {
        self.conn
            .get_or_try_init(|| self.client.get_multiplexed_async_connection())
            .await
            .map_err(store_err)
    }
}

#[cfg(feature = "store-redis-async")]
#[async_trait::async_trait]
impl crate::store::AsyncStore for RedisAsyncStore {
    async fn insert(&self, salt: &str, meta: &StoredCaptcha, ttl: Duration) -> Result<()> {
        use redis::AsyncCommands;
        let mut con = self.con().await?.clone();
        let json = serde_json::to_string(meta)?;
        let secs = ttl.as_secs().max(1);
        let _: () = con
            .set_ex(self.key(salt), json, secs)
            .await
            .map_err(store_err)?;
        Ok(())
    }

    async fn consume(&self, salt: &str) -> Result<Option<StoredCaptcha>> {
        use redis::AsyncCommands;
        let mut con = self.con().await?.clone();
        let value: Option<String> = con.get_del(self.key(salt)).await.map_err(store_err)?;
        let Some(json) = value else {
            return Ok(None);
        };
        let meta: StoredCaptcha = serde_json::from_str(&json)?;
        if meta.is_expired(now_secs()) {
            return Ok(None);
        }
        Ok(Some(meta))
    }

    async fn delete(&self, salt: &str) -> Result<()> {
        use redis::AsyncCommands;
        let mut con = self.con().await?.clone();
        let _: usize = con.del(self.key(salt)).await.map_err(store_err)?;
        Ok(())
    }

    async fn clean_expired(&self) -> Result<usize> {
        let mut con = self.con().await?.clone();
        let pattern = format!("{}*", self.prefix);
        let mut removed = 0usize;
        let mut cursor = 0u64;
        loop {
            let (next, keys): (u64, Vec<String>) = redis::cmd("SCAN")
                .arg(cursor)
                .arg("MATCH")
                .arg(&pattern)
                .arg("COUNT")
                .arg(100)
                .query_async(&mut con)
                .await
                .map_err(store_err)?;
            for key in keys {
                let value: Option<String> = redis::cmd("GET")
                    .arg(&key)
                    .query_async(&mut con)
                    .await
                    .map_err(store_err)?;
                let expired = match value.as_deref().map(serde_json::from_str::<StoredCaptcha>) {
                    Some(Ok(meta)) => meta.is_expired(now_secs()),
                    _ => {
                        let ttl: i64 = redis::cmd("TTL")
                            .arg(&key)
                            .query_async(&mut con)
                            .await
                            .map_err(store_err)?;
                        ttl < 0
                    }
                };
                if expired {
                    let _: usize = redis::cmd("DEL")
                        .arg(&key)
                        .query_async(&mut con)
                        .await
                        .map_err(store_err)?;
                    removed += 1;
                }
            }
            cursor = next;
            if cursor == 0 {
                break;
            }
        }
        Ok(removed)
    }
}
