//! Skytable-backed stores (sync + async).
//!
//! Skytable has no native TTL for models, so records store `expires_at` explicitly
//! and `clean_expired` sweeps them. `consume` is a read-then-delete: Skytable
//! does not yet ship transactions, so the read/delete pair is best-effort atomic
//! per connection (single-node deployments are fine; distributed setups should
//! rely on the primary key being a partition key).
//!
//! The store lazily creates a dedicated space (`pow`) and model (`captchas`) with
//! the shape `(salt: string, meta: string, expires_at: uint64)` on first use. The
//! first field (`salt`) is the primary key.

use std::time::Duration;

use crate::error::{Error, Result};
use crate::store::{Store, StoredCaptcha, now_secs};
use skytable::Query;
use skytable::response::Rows;

pub const DEFAULT_SPACE: &str = "pow";
pub const DEFAULT_MODEL: &str = "captchas";
/// Skytable server error: DML row not found.
const SERVER_ERR_ROW_NOT_FOUND: u16 = 111;
/// Skytable server error: DDL object already exists.
const SERVER_ERR_ALREADY_EXISTS: u16 = 103;
/// Skytable server error: permission denied.
const SERVER_ERR_PERMISSION_DENIED: u16 = 5;

fn store_err<E: std::fmt::Display>(e: E) -> Error {
    Error::Store(e.to_string())
}

fn is_row_not_found(e: &skytable::error::Error) -> bool {
    matches!(
        e,
        skytable::error::Error::ServerError(SERVER_ERR_ROW_NOT_FOUND)
    )
}

fn row_into_meta((_salt, meta, _expires_at): (String, String, u64)) -> Result<StoredCaptcha> {
    serde_json::from_str(&meta).map_err(Into::into)
}

/// Builds a `SELECT * FROM <space>.<model> WHERE salt = ?` query.
fn select_by_salt(space: &str, model: &str, salt: &str) -> Query {
    let q = format!("select * from {space}.{model} where salt = ?");
    let mut query = Query::new(&q);
    query.push_param(salt);
    query
}

/// Builds a `DELETE FROM <space>.<model> WHERE salt = ?` query.
fn delete_by_salt(space: &str, model: &str, salt: &str) -> Query {
    let q = format!("delete from {space}.{model} where salt = ?");
    let mut query = Query::new(&q);
    query.push_param(salt);
    query
}

/// Builds an `INSERT INTO <space>.<model>(?, ?, ?)` query for the record.
fn insert_query(space: &str, model: &str, salt: &str, meta: &str, expires_at: u64) -> Query {
    let q = format!("insert into {space}.{model}(?, ?, ?)");
    let mut query = Query::new(&q);
    query.push_param(salt);
    query.push_param(meta);
    query.push_param(expires_at);
    query
}

/// Builds a `SELECT ALL * FROM <space>.<model> LIMIT ?` query.
fn select_all(space: &str, model: &str, limit: u64) -> Query {
    let q = format!("select all * from {space}.{model} limit ?");
    let mut query = Query::new(&q);
    query.push_param(limit);
    query
}

/// A synchronous, pooled Skytable store.
///
/// Connections are drawn from an `r2d2` pool managed by the skytable driver, so
/// the store is `Send + Sync` and safe to share across threads.
#[derive(Debug, Clone)]
pub struct SkytableStore {
    pool: r2d2::Pool<skytable::pool::ConnectionMgrTcp>,
    space: String,
    model: String,
}

impl SkytableStore {
    /// Creates a Skytable-backed store for the given endpoint and credentials.
    ///
    /// The space and model are created on demand if they do not already exist
    /// (requires DDL privileges, e.g. `root`).
    pub fn new(host: &str, port: u16, user: &str, pass: &str) -> Result<Self> {
        Self::new_with_names(host, port, user, pass, DEFAULT_SPACE, DEFAULT_MODEL)
    }

    /// Creates a Skytable-backed store using an explicit space/model (the
    /// "database" the captcha records live in).
    pub fn new_with_names(
        host: &str,
        port: u16,
        user: &str,
        pass: &str,
        space: &str,
        model: &str,
    ) -> Result<Self> {
        let config = skytable::Config::new(host, port, user, pass);
        let pool = skytable::pool::get(8, config).map_err(store_err)?;
        let store = Self {
            pool,
            space: space.to_string(),
            model: model.to_string(),
        };
        store.ensure_schema()?;
        Ok(store)
    }

    /// The space this store writes to.
    pub fn space(&self) -> &str {
        &self.space
    }

    /// The model this store writes to.
    pub fn model(&self) -> &str {
        &self.model
    }

    /// Creates the space and model if they do not yet exist. Idempotent; harmless
    /// to call more than once. Requires DDL privileges.
    pub fn ensure_schema(&self) -> Result<()> {
        let mut conn = self.pool.get().map_err(store_err)?;
        let space_q = Query::new(&format!("create space if not exists {}", self.space));
        conn.query_parse::<bool>(&space_q)
            .map_err(|e| Error::Store(format!("create space: {e}")))?;
        let model_sql = format!(
            "create model if not exists {}.{}(salt: string, meta: string, expires_at: uint64)",
            self.space, self.model
        );
        let model_q = Query::new(&model_sql);
        match conn.query_parse::<bool>(&model_q) {
            Ok(_) => Ok(()),
            Err(skytable::error::Error::ServerError(SERVER_ERR_ALREADY_EXISTS))
            | Err(skytable::error::Error::ServerError(SERVER_ERR_PERMISSION_DENIED)) => Ok(()),
            Err(e) => Err(Error::Store(format!("create model: {e}"))),
        }
    }
}

impl Store for SkytableStore {
    fn insert(&self, salt: &str, meta: &StoredCaptcha, _ttl: Duration) -> Result<()> {
        let mut conn = self.pool.get().map_err(store_err)?;
        let json = serde_json::to_string(meta)?;
        let q = insert_query(&self.space, &self.model, salt, &json, meta.expires_at);
        conn.query_parse::<()>(&q).map_err(store_err)?;
        Ok(())
    }

    fn consume(&self, salt: &str) -> Result<Option<StoredCaptcha>> {
        let mut conn = self.pool.get().map_err(store_err)?;
        let q = select_by_salt(&self.space, &self.model, salt);
        let row = match conn.query_parse::<(String, String, u64)>(&q) {
            Ok(row) => row,
            Err(e) if is_row_not_found(&e) => return Ok(None),
            Err(e) => return Err(store_err(e)),
        };
        // Always remove the record; expired rows are treated as "not issued".
        let dq = delete_by_salt(&self.space, &self.model, salt);
        let _ = conn.query_parse::<()>(&dq);
        let meta = row_into_meta(row)?;
        if meta.is_expired(now_secs()) {
            return Ok(None);
        }
        Ok(Some(meta))
    }

    fn delete(&self, salt: &str) -> Result<()> {
        let mut conn = self.pool.get().map_err(store_err)?;
        let q = delete_by_salt(&self.space, &self.model, salt);
        match conn.query_parse::<()>(&q) {
            Ok(_) | Err(skytable::error::Error::ServerError(SERVER_ERR_ROW_NOT_FOUND)) => Ok(()),
            Err(e) => Err(store_err(e)),
        }
    }

    fn clean_expired(&self) -> Result<usize> {
        let mut conn = self.pool.get().map_err(store_err)?;
        let now = now_secs();
        let q = select_all(&self.space, &self.model, 10_000);
        let rows = match conn.query_parse::<Rows<(String, String, u64)>>(&q) {
            Ok(rows) => rows,
            Err(skytable::error::Error::ServerError(SERVER_ERR_ROW_NOT_FOUND)) => return Ok(0),
            Err(e) => return Err(store_err(e)),
        };
        let mut removed = 0usize;
        for (salt, _meta, expires_at) in rows.into_rows() {
            if expires_at < now {
                let dq = delete_by_salt(&self.space, &self.model, &salt);
                if conn.query_parse::<()>(&dq).is_ok() {
                    removed += 1;
                }
            }
        }
        Ok(removed)
    }
}

/// An asynchronous Skytable store backed by a `bb8` pool.
#[cfg(feature = "store-skytable-async")]
#[derive(Debug, Clone)]
pub struct SkytableAsyncStore {
    pool: bb8::Pool<skytable::pool::ConnectionMgrTcp>,
    space: String,
    model: String,
}

#[cfg(feature = "store-skytable-async")]
impl SkytableAsyncStore {
    /// Creates an async Skytable-backed store for the given endpoint and
    /// credentials, ensuring the space/model exist.
    pub async fn new(host: &str, port: u16, user: &str, pass: &str) -> Result<Self> {
        Self::new_with_names(host, port, user, pass, DEFAULT_SPACE, DEFAULT_MODEL).await
    }

    /// Creates an async Skytable-backed store using an explicit space/model.
    pub async fn new_with_names(
        host: &str,
        port: u16,
        user: &str,
        pass: &str,
        space: &str,
        model: &str,
    ) -> Result<Self> {
        let config = skytable::Config::new(host, port, user, pass);
        let pool = skytable::pool::get_async(8, config)
            .await
            .map_err(store_err)?;
        let store = Self {
            pool,
            space: space.to_string(),
            model: model.to_string(),
        };
        store.ensure_schema().await?;
        Ok(store)
    }

    /// The space this store writes to.
    pub fn space(&self) -> &str {
        &self.space
    }

    /// The model this store writes to.
    pub fn model(&self) -> &str {
        &self.model
    }

    /// Creates the space and model if they do not yet exist. Requires DDL
    /// privileges (e.g. `root`).
    pub async fn ensure_schema(&self) -> Result<()> {
        let mut conn = self.pool.get().await.map_err(store_err)?;
        let space_q = Query::new(&format!("create space if not exists {}", self.space));
        conn.query_parse::<bool>(&space_q)
            .await
            .map_err(|e| Error::Store(format!("create space: {e}")))?;
        let model_sql = format!(
            "create model if not exists {}.{}(salt: string, meta: string, expires_at: uint64)",
            self.space, self.model
        );
        let model_q = Query::new(&model_sql);
        match conn.query_parse::<bool>(&model_q).await {
            Ok(_) => Ok(()),
            Err(skytable::error::Error::ServerError(SERVER_ERR_ALREADY_EXISTS))
            | Err(skytable::error::Error::ServerError(SERVER_ERR_PERMISSION_DENIED)) => Ok(()),
            Err(e) => Err(Error::Store(format!("create model: {e}"))),
        }
    }
}

#[cfg(feature = "store-skytable-async")]
#[async_trait::async_trait]
impl crate::store::AsyncStore for SkytableAsyncStore {
    async fn insert(&self, salt: &str, meta: &StoredCaptcha, _ttl: Duration) -> Result<()> {
        let mut conn = self.pool.get().await.map_err(store_err)?;
        let json = serde_json::to_string(meta)?;
        let q = insert_query(&self.space, &self.model, salt, &json, meta.expires_at);
        conn.query_parse::<()>(&q).await.map_err(store_err)?;
        Ok(())
    }

    async fn consume(&self, salt: &str) -> Result<Option<StoredCaptcha>> {
        let mut conn = self.pool.get().await.map_err(store_err)?;
        let q = select_by_salt(&self.space, &self.model, salt);
        let row = match conn.query_parse::<(String, String, u64)>(&q).await {
            Ok(row) => row,
            Err(e) if is_row_not_found(&e) => return Ok(None),
            Err(e) => return Err(store_err(e)),
        };
        let dq = delete_by_salt(&self.space, &self.model, salt);
        let _ = conn.query_parse::<()>(&dq).await;
        let meta = row_into_meta(row)?;
        if meta.is_expired(now_secs()) {
            return Ok(None);
        }
        Ok(Some(meta))
    }

    async fn delete(&self, salt: &str) -> Result<()> {
        let mut conn = self.pool.get().await.map_err(store_err)?;
        let q = delete_by_salt(&self.space, &self.model, salt);
        match conn.query_parse::<()>(&q).await {
            Ok(_) | Err(skytable::error::Error::ServerError(SERVER_ERR_ROW_NOT_FOUND)) => Ok(()),
            Err(e) => Err(store_err(e)),
        }
    }

    async fn clean_expired(&self) -> Result<usize> {
        let mut conn = self.pool.get().await.map_err(store_err)?;
        let now = now_secs();
        let q = select_all(&self.space, &self.model, 10_000);
        let rows = match conn.query_parse::<Rows<(String, String, u64)>>(&q).await {
            Ok(rows) => rows,
            Err(skytable::error::Error::ServerError(SERVER_ERR_ROW_NOT_FOUND)) => return Ok(0),
            Err(e) => return Err(store_err(e)),
        };
        let mut removed = 0usize;
        for (salt, _meta, expires_at) in rows.into_rows() {
            if expires_at < now {
                let dq = delete_by_salt(&self.space, &self.model, &salt);
                if conn.query_parse::<()>(&dq).await.is_ok() {
                    removed += 1;
                }
            }
        }
        Ok(removed)
    }
}
