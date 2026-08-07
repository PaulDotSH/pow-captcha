//! Diesel-backed stores (sync + async).
//!
//! Both SQLite and PostgreSQL are supported behind the `diesel-sqlite` /
//! `diesel-pg` features. The store accepts a connection string (e.g.
//! `sqlite://captchas.db`, `:memory:`, or `postgres://user:pass@host/db`) and
//! selects the backend from the URL scheme. Sync stores use an `r2d2` pool, async
//! stores use a `bb8` pool, so both are safe to share across threads.
//!
//! Schema (created on demand):
//!
//! ```sql
//! CREATE TABLE IF NOT EXISTS pow_captchas (
//!     salt TEXT PRIMARY KEY,
//!     captcha_type TEXT NOT NULL,
//!     size INTEGER NOT NULL,
//!     cost INTEGER NOT NULL,
//!     issued_at BIGINT NOT NULL,
//!     expires_at BIGINT NOT NULL
//! )
//! ```
//!
//! `consume` is `DELETE ... RETURNING *`, the atomic one-time operation.

use std::time::Duration;

use diesel::OptionalExtension;
use diesel::expression_methods::ExpressionMethods;
use diesel::query_dsl::QueryDsl;

use crate::error::{Error, Result};
use crate::store::{Store, StoredCaptcha, now_secs};

#[cfg(feature = "diesel-pg")]
use diesel::pg::PgConnection;
#[cfg(feature = "diesel-sqlite")]
use diesel::sqlite::SqliteConnection;

#[cfg(feature = "diesel-sqlite")]
use diesel::r2d2::ConnectionManager as SqliteManager;
#[cfg(feature = "diesel-pg")]
use diesel::r2d2::ConnectionManager as PgManager;

diesel::table! {
    pow_captchas (salt) {
        salt -> Text,
        captcha_type -> Text,
        size -> Integer,
        cost -> Integer,
        issued_at -> BigInt,
        expires_at -> BigInt,
    }
}

use self::pow_captchas::dsl as pc;

fn store_err<E: std::fmt::Display>(e: E) -> Error {
    Error::Store(e.to_string())
}

fn type_tag(captcha_type: crate::captcha::CaptchaType) -> &'static str {
    match captcha_type {
        crate::captcha::CaptchaType::Exact => "exact",
        crate::captcha::CaptchaType::Prefix => "prefix",
        crate::captcha::CaptchaType::Suffix => "suffix",
    }
}

/// Parses a stored type tag back into a [`CaptchaType`].
fn type_from_tag(tag: &str) -> crate::captcha::CaptchaType {
    match tag {
        "prefix" => crate::captcha::CaptchaType::Prefix,
        "suffix" => crate::captcha::CaptchaType::Suffix,
        _ => crate::captcha::CaptchaType::Exact,
    }
}

fn row_to_meta(
    (salt, captcha_type, size, cost, issued_at, expires_at): (String, String, i32, i32, i64, i64),
) -> StoredCaptcha {
    StoredCaptcha {
        salt,
        captcha_type: type_from_tag(&captcha_type),
        size: size.max(0) as usize,
        cost: cost.max(0) as u32,
        issued_at: issued_at.max(0) as u64,
        expires_at: expires_at.max(0) as u64,
    }
}

fn meta_to_row(meta: &StoredCaptcha) -> (String, String, i32, i32, i64, i64) {
    (
        meta.salt.clone(),
        type_tag(meta.captcha_type).to_string(),
        meta.size as i32,
        meta.cost as i32,
        meta.issued_at as i64,
        meta.expires_at as i64,
    )
}

fn create_table_sql() -> &'static str {
    "CREATE TABLE IF NOT EXISTS pow_captchas (
        salt TEXT PRIMARY KEY,
        captcha_type TEXT NOT NULL,
        size INTEGER NOT NULL,
        cost INTEGER NOT NULL,
        issued_at BIGINT NOT NULL,
        expires_at BIGINT NOT NULL
    )"
}

/// Backend selection for the synchronous store.
#[derive(Debug, Clone)]
enum SyncBackend {
    #[cfg(feature = "diesel-sqlite")]
    Sqlite(r2d2::Pool<SqliteManager<SqliteConnection>>),
    #[cfg(feature = "diesel-pg")]
    Pg(r2d2::Pool<PgManager<PgConnection>>),
}

/// Backend selection for the asynchronous store.
#[cfg(feature = "store-diesel-async")]
#[derive(Debug, Clone)]
enum AsyncBackend {
    #[cfg(feature = "diesel-sqlite")]
    Sqlite(
        diesel_async::pooled_connection::bb8::Pool<
            diesel_async::sync_connection_wrapper::SyncConnectionWrapper<SqliteConnection>,
        >,
    ),
    #[cfg(feature = "diesel-pg")]
    Pg(diesel_async::pooled_connection::bb8::Pool<diesel_async::AsyncPgConnection>),
}

/// Detects whether `url` targets a PostgreSQL server.
fn is_postgres_url(url: &str) -> bool {
    let lower = url.trim().to_ascii_lowercase();
    lower.starts_with("postgres://") || lower.starts_with("postgresql://")
}

/// A synchronous Diesel store backed by an `r2d2` pool.
///
/// Accepts a SQLite or PostgreSQL connection string and creates the `pow_captchas`
/// table on first construction.
#[derive(Debug, Clone)]
pub struct DieselStore {
    backend: SyncBackend,
}

impl DieselStore {
    /// Creates a Diesel-backed store from a connection string. The backend is
    /// selected from the URL scheme: `postgres://`/`postgresql://` → PostgreSQL,
    /// anything else → SQLite.
    pub fn new(database_url: &str) -> Result<Self> {
        if is_postgres_url(database_url) {
            #[cfg(feature = "diesel-pg")]
            {
                let manager = PgManager::new(database_url);
                let pool = r2d2::Pool::builder()
                    .build(manager)
                    .map_err(|e| Error::Store(format!("postgres pool: {e}")))?;
                let store = Self {
                    backend: SyncBackend::Pg(pool),
                };
                store.ensure_schema()?;
                return Ok(store);
            }
            #[cfg(not(feature = "diesel-pg"))]
            {
                let _ = database_url;
                return Err(Error::InvalidConfig(
                    "postgres URL given but the `diesel-pg` feature is not enabled".into(),
                ));
            }
        }

        #[cfg(feature = "diesel-sqlite")]
        {
            let manager = SqliteManager::new(database_url);
            let pool = r2d2::Pool::builder()
                .build(manager)
                .map_err(|e| Error::Store(format!("sqlite pool: {e}")))?;
            let store = Self {
                backend: SyncBackend::Sqlite(pool),
            };
            store.ensure_schema()?;
            Ok(store)
        }
        #[cfg(not(feature = "diesel-sqlite"))]
        {
            let _ = database_url;
            Err(Error::InvalidConfig(
                "sqlite URL given but the `diesel-sqlite` feature is not enabled".into(),
            ))
        }
    }

    /// The connection string scheme in use (for diagnostics).
    pub fn is_postgres(&self) -> bool {
        #[cfg(feature = "diesel-pg")]
        {
            matches!(self.backend, SyncBackend::Pg(_))
        }
        #[cfg(not(feature = "diesel-pg"))]
        {
            let _ = &self.backend;
            false
        }
    }

    /// Creates the `pow_captchas` table if it does not exist.
    pub fn ensure_schema(&self) -> Result<()> {
        use diesel::RunQueryDsl;
        let sql = create_table_sql();
        match &self.backend {
            #[cfg(feature = "diesel-sqlite")]
            SyncBackend::Sqlite(pool) => {
                let mut conn = pool.get().map_err(store_err)?;
                diesel::sql_query(sql)
                    .execute(&mut conn)
                    .map_err(store_err)?;
                Ok(())
            }
            #[cfg(feature = "diesel-pg")]
            SyncBackend::Pg(pool) => {
                let mut conn = pool.get().map_err(store_err)?;
                diesel::sql_query(sql)
                    .execute(&mut conn)
                    .map_err(store_err)?;
                Ok(())
            }
        }
    }
}

impl Store for DieselStore {
    fn insert(&self, _salt: &str, meta: &StoredCaptcha, _ttl: Duration) -> Result<()> {
        use diesel::RunQueryDsl;
        let row = meta_to_row(meta);
        match &self.backend {
            #[cfg(feature = "diesel-sqlite")]
            SyncBackend::Sqlite(pool) => {
                let mut conn = pool.get().map_err(store_err)?;
                diesel::insert_into(pc::pow_captchas)
                    .values((
                        pc::salt.eq(&row.0),
                        pc::captcha_type.eq(&row.1),
                        pc::size.eq(row.2),
                        pc::cost.eq(row.3),
                        pc::issued_at.eq(row.4),
                        pc::expires_at.eq(row.5),
                    ))
                    .execute(&mut conn)
                    .map_err(store_err)?;
                Ok(())
            }
            #[cfg(feature = "diesel-pg")]
            SyncBackend::Pg(pool) => {
                let mut conn = pool.get().map_err(store_err)?;
                diesel::insert_into(pc::pow_captchas)
                    .values((
                        pc::salt.eq(&row.0),
                        pc::captcha_type.eq(&row.1),
                        pc::size.eq(row.2),
                        pc::cost.eq(row.3),
                        pc::issued_at.eq(row.4),
                        pc::expires_at.eq(row.5),
                    ))
                    .execute(&mut conn)
                    .map_err(store_err)?;
                Ok(())
            }
        }
    }

    fn consume(&self, salt: &str) -> Result<Option<StoredCaptcha>> {
        use diesel::RunQueryDsl;
        let now = now_secs();
        let result = match &self.backend {
            #[cfg(feature = "diesel-sqlite")]
            SyncBackend::Sqlite(pool) => {
                let mut conn = pool.get().map_err(store_err)?;
                diesel::delete(pc::pow_captchas.filter(pc::salt.eq(salt)))
                    .returning((
                        pc::salt,
                        pc::captcha_type,
                        pc::size,
                        pc::cost,
                        pc::issued_at,
                        pc::expires_at,
                    ))
                    .get_result::<(String, String, i32, i32, i64, i64)>(&mut conn)
                    .optional()
                    .map_err(store_err)?
            }
            #[cfg(feature = "diesel-pg")]
            SyncBackend::Pg(pool) => {
                let mut conn = pool.get().map_err(store_err)?;
                diesel::delete(pc::pow_captchas.filter(pc::salt.eq(salt)))
                    .returning((
                        pc::salt,
                        pc::captcha_type,
                        pc::size,
                        pc::cost,
                        pc::issued_at,
                        pc::expires_at,
                    ))
                    .get_result::<(String, String, i32, i32, i64, i64)>(&mut conn)
                    .optional()
                    .map_err(store_err)?
            }
        };
        match result {
            Some(row) => {
                let meta = row_to_meta(row);
                // The row is already gone; an expired record is treated as "not issued".
                if meta.is_expired(now) {
                    Ok(None)
                } else {
                    Ok(Some(meta))
                }
            }
            None => Ok(None),
        }
    }

    fn delete(&self, salt: &str) -> Result<()> {
        use diesel::RunQueryDsl;
        match &self.backend {
            #[cfg(feature = "diesel-sqlite")]
            SyncBackend::Sqlite(pool) => {
                let mut conn = pool.get().map_err(store_err)?;
                diesel::delete(pc::pow_captchas.filter(pc::salt.eq(salt)))
                    .execute(&mut conn)
                    .map_err(store_err)?;
                Ok(())
            }
            #[cfg(feature = "diesel-pg")]
            SyncBackend::Pg(pool) => {
                let mut conn = pool.get().map_err(store_err)?;
                diesel::delete(pc::pow_captchas.filter(pc::salt.eq(salt)))
                    .execute(&mut conn)
                    .map_err(store_err)?;
                Ok(())
            }
        }
    }

    fn clean_expired(&self) -> Result<usize> {
        use diesel::RunQueryDsl;
        let now = now_secs() as i64;
        let count = match &self.backend {
            #[cfg(feature = "diesel-sqlite")]
            SyncBackend::Sqlite(pool) => {
                let mut conn = pool.get().map_err(store_err)?;
                diesel::delete(pc::pow_captchas.filter(pc::expires_at.lt(now)))
                    .execute(&mut conn)
                    .map_err(store_err)?
            }
            #[cfg(feature = "diesel-pg")]
            SyncBackend::Pg(pool) => {
                let mut conn = pool.get().map_err(store_err)?;
                diesel::delete(pc::pow_captchas.filter(pc::expires_at.lt(now)))
                    .execute(&mut conn)
                    .map_err(store_err)?
            }
        };
        Ok(count)
    }
}

/// An asynchronous Diesel store backed by a `bb8` pool.
///
/// Accepts a SQLite or PostgreSQL connection string. The async store must be
/// driven by a tokio runtime (the caller provides one).
#[cfg(feature = "store-diesel-async")]
#[derive(Debug, Clone)]
pub struct DieselAsyncStore {
    backend: AsyncBackend,
}

#[cfg(feature = "store-diesel-async")]
impl DieselAsyncStore {
    /// Creates an async Diesel-backed store from a connection string. The
    /// backend is selected from the URL scheme.
    pub async fn new(database_url: &str) -> Result<Self> {
        use diesel_async::pooled_connection::AsyncDieselConnectionManager;
        use diesel_async::pooled_connection::bb8::Pool;

        if is_postgres_url(database_url) {
            #[cfg(feature = "diesel-pg")]
            {
                let manager = AsyncDieselConnectionManager::<diesel_async::AsyncPgConnection>::new(
                    database_url,
                );
                let pool = Pool::builder()
                    .build(manager)
                    .await
                    .map_err(|e| Error::Store(format!("postgres async pool: {e}")))?;
                let store = Self {
                    backend: AsyncBackend::Pg(pool),
                };
                store.ensure_schema().await?;
                return Ok(store);
            }
            #[cfg(not(feature = "diesel-pg"))]
            {
                let _ = database_url;
                return Err(Error::InvalidConfig(
                    "postgres URL given but the `diesel-pg` feature is not enabled".into(),
                ));
            }
        }

        #[cfg(feature = "diesel-sqlite")]
        {
            use diesel_async::sync_connection_wrapper::SyncConnectionWrapper;
            let manager =
                AsyncDieselConnectionManager::<SyncConnectionWrapper<SqliteConnection>>::new(
                    database_url,
                );
            let pool = Pool::builder()
                .build(manager)
                .await
                .map_err(|e| Error::Store(format!("sqlite async pool: {e}")))?;
            let store = Self {
                backend: AsyncBackend::Sqlite(pool),
            };
            store.ensure_schema().await?;
            Ok(store)
        }
        #[cfg(not(feature = "diesel-sqlite"))]
        {
            let _ = database_url;
            Err(Error::InvalidConfig(
                "sqlite URL given but the `diesel-sqlite` feature is not enabled".into(),
            ))
        }
    }

    /// The connection string scheme in use (for diagnostics).
    pub fn is_postgres(&self) -> bool {
        matches!(self.backend, AsyncBackend::Pg(_))
    }

    /// Creates the `pow_captchas` table if it does not exist.
    pub async fn ensure_schema(&self) -> Result<()> {
        use diesel_async::RunQueryDsl;
        let sql = create_table_sql();
        match &self.backend {
            #[cfg(feature = "diesel-sqlite")]
            AsyncBackend::Sqlite(pool) => {
                let mut conn = pool.get().await.map_err(store_err)?;
                diesel::sql_query(sql)
                    .execute(&mut conn)
                    .await
                    .map_err(store_err)?;
                Ok(())
            }
            #[cfg(feature = "diesel-pg")]
            AsyncBackend::Pg(pool) => {
                let mut conn = pool.get().await.map_err(store_err)?;
                diesel::sql_query(sql)
                    .execute(&mut conn)
                    .await
                    .map_err(store_err)?;
                Ok(())
            }
        }
    }
}

#[cfg(feature = "store-diesel-async")]
#[async_trait::async_trait]
impl crate::store::AsyncStore for DieselAsyncStore {
    async fn insert(&self, _salt: &str, meta: &StoredCaptcha, _ttl: Duration) -> Result<()> {
        use diesel_async::RunQueryDsl;
        let row = meta_to_row(meta);
        match &self.backend {
            #[cfg(feature = "diesel-sqlite")]
            AsyncBackend::Sqlite(pool) => {
                let mut conn = pool.get().await.map_err(store_err)?;
                diesel::insert_into(pc::pow_captchas)
                    .values((
                        pc::salt.eq(&row.0),
                        pc::captcha_type.eq(&row.1),
                        pc::size.eq(row.2),
                        pc::cost.eq(row.3),
                        pc::issued_at.eq(row.4),
                        pc::expires_at.eq(row.5),
                    ))
                    .execute(&mut conn)
                    .await
                    .map_err(store_err)?;
                Ok(())
            }
            #[cfg(feature = "diesel-pg")]
            AsyncBackend::Pg(pool) => {
                let mut conn = pool.get().await.map_err(store_err)?;
                diesel::insert_into(pc::pow_captchas)
                    .values((
                        pc::salt.eq(&row.0),
                        pc::captcha_type.eq(&row.1),
                        pc::size.eq(row.2),
                        pc::cost.eq(row.3),
                        pc::issued_at.eq(row.4),
                        pc::expires_at.eq(row.5),
                    ))
                    .execute(&mut conn)
                    .await
                    .map_err(store_err)?;
                Ok(())
            }
        }
    }

    async fn consume(&self, salt: &str) -> Result<Option<StoredCaptcha>> {
        use diesel_async::RunQueryDsl;
        let now = now_secs();
        let result = match &self.backend {
            #[cfg(feature = "diesel-sqlite")]
            AsyncBackend::Sqlite(pool) => {
                let mut conn = pool.get().await.map_err(store_err)?;
                diesel::delete(pc::pow_captchas.filter(pc::salt.eq(salt)))
                    .returning((
                        pc::salt,
                        pc::captcha_type,
                        pc::size,
                        pc::cost,
                        pc::issued_at,
                        pc::expires_at,
                    ))
                    .get_result::<(String, String, i32, i32, i64, i64)>(&mut conn)
                    .await
                    .optional()
                    .map_err(store_err)?
            }
            #[cfg(feature = "diesel-pg")]
            AsyncBackend::Pg(pool) => {
                let mut conn = pool.get().await.map_err(store_err)?;
                diesel::delete(pc::pow_captchas.filter(pc::salt.eq(salt)))
                    .returning((
                        pc::salt,
                        pc::captcha_type,
                        pc::size,
                        pc::cost,
                        pc::issued_at,
                        pc::expires_at,
                    ))
                    .get_result::<(String, String, i32, i32, i64, i64)>(&mut conn)
                    .await
                    .optional()
                    .map_err(store_err)?
            }
        };
        match result {
            Some(row) => {
                let meta = row_to_meta(row);
                if meta.is_expired(now) {
                    Ok(None)
                } else {
                    Ok(Some(meta))
                }
            }
            None => Ok(None),
        }
    }

    async fn delete(&self, salt: &str) -> Result<()> {
        use diesel_async::RunQueryDsl;
        match &self.backend {
            #[cfg(feature = "diesel-sqlite")]
            AsyncBackend::Sqlite(pool) => {
                let mut conn = pool.get().await.map_err(store_err)?;
                diesel::delete(pc::pow_captchas.filter(pc::salt.eq(salt)))
                    .execute(&mut conn)
                    .await
                    .map_err(store_err)?;
                Ok(())
            }
            #[cfg(feature = "diesel-pg")]
            AsyncBackend::Pg(pool) => {
                let mut conn = pool.get().await.map_err(store_err)?;
                diesel::delete(pc::pow_captchas.filter(pc::salt.eq(salt)))
                    .execute(&mut conn)
                    .await
                    .map_err(store_err)?;
                Ok(())
            }
        }
    }

    async fn clean_expired(&self) -> Result<usize> {
        use diesel_async::RunQueryDsl;
        let now = now_secs() as i64;
        let count = match &self.backend {
            #[cfg(feature = "diesel-sqlite")]
            AsyncBackend::Sqlite(pool) => {
                let mut conn = pool.get().await.map_err(store_err)?;
                diesel::delete(pc::pow_captchas.filter(pc::expires_at.lt(now)))
                    .execute(&mut conn)
                    .await
                    .map_err(store_err)?
            }
            #[cfg(feature = "diesel-pg")]
            AsyncBackend::Pg(pool) => {
                let mut conn = pool.get().await.map_err(store_err)?;
                diesel::delete(pc::pow_captchas.filter(pc::expires_at.lt(now)))
                    .execute(&mut conn)
                    .await
                    .map_err(store_err)?
            }
        };
        Ok(count)
    }
}
