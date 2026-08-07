//! Shared store integration tests.
//!
//! These exercise the `Store`/`AsyncStore` trait contract against the real
//! backends. Redis and Skytable must be running locally (see `.tools/README.md`);
//! Diesel uses a SQLite file so it always runs.

#![cfg(any(
    feature = "store-redis",
    feature = "store-skytable",
    feature = "diesel-sqlite",
    feature = "diesel-pg"
))]

use std::sync::Arc;
use std::time::Duration;

use pow_captcha::{CaptchaType, Common, Error, PowCaptcha, Store, StoredCaptcha, solve};

fn test_meta(salt: &str) -> StoredCaptcha {
    let now = pow_captcha::store::now_secs();
    StoredCaptcha {
        salt: salt.to_string(),
        captcha_type: CaptchaType::Exact,
        size: 1,
        cost: 4,
        issued_at: now,
        expires_at: now + 600,
    }
}

fn expired_meta(salt: &str) -> StoredCaptcha {
    let now = pow_captcha::store::now_secs();
    StoredCaptcha {
        salt: salt.to_string(),
        captcha_type: CaptchaType::Exact,
        size: 1,
        cost: 4,
        issued_at: now - 1200,
        expires_at: now - 600,
    }
}

/// Runs the full sync `Store` contract against a backend.
fn run_sync_contract(store: &dyn Store) {
    let salt = "sync-contract-salt-00000000000000";
    let meta = test_meta(salt);
    store.insert(salt, &meta, Duration::from_secs(600)).unwrap();

    let got = store.consume(salt).unwrap();
    assert_eq!(got, Some(meta.clone()));

    assert_eq!(store.consume(salt).unwrap(), None);

    // unknown salt -> None
    assert_eq!(store.consume("never-issued").unwrap(), None);

    store.insert(salt, &meta, Duration::from_secs(600)).unwrap();
    store.delete(salt).unwrap();
    assert_eq!(store.consume(salt).unwrap(), None);
}

/// Verifies `clean_expired` removes only the expired record.
fn run_clean_expired(store: &dyn Store) {
    let live = "clean-live-0000000000000000000";
    let dead = "clean-dead-0000000000000000000";
    store
        .insert(live, &test_meta(live), Duration::from_secs(600))
        .unwrap();
    store
        .insert(dead, &expired_meta(dead), Duration::from_secs(600))
        .unwrap();

    let removed = store.clean_expired().unwrap();
    assert!(removed >= 1, "clean_expired removed {removed}");

    // the live record survives; the dead one is gone
    assert!(store.consume(live).unwrap().is_some());
    assert_eq!(store.consume(dead).unwrap(), None);
}

fn run_roundtrip(store: Arc<dyn Store>) {
    let common = Common::builder()
        .cost(4)
        .challenge_size(1)
        .ttl(Duration::from_secs(600))
        .build()
        .unwrap();
    let captcha = PowCaptcha::builder()
        .common(common)
        .store(store)
        .build_stored()
        .unwrap();

    let challenge = captcha.generate().unwrap();
    let solved = solve(&challenge, Some(10_000)).unwrap();
    captcha.verify(&solved).unwrap();

    // replay is a Replay error
    match captcha.verify(&solved) {
        Err(Error::Replay) => {}
        other => panic!("expected Replay, got {other:?}"),
    }
}

#[cfg(feature = "store-redis")]
#[test]
fn redis_sync_contract() {
    let store = pow_captcha::RedisStore::new("redis://127.0.0.1:6379").unwrap();
    run_sync_contract(&store);
    run_clean_expired(&store);
    run_roundtrip(Arc::new(store));
}

#[cfg(feature = "store-redis-async")]
#[test]
fn redis_async_contract() {
    use pow_captcha::AsyncStore;
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let store = pow_captcha::RedisAsyncStore::new("redis://127.0.0.1:6379").unwrap();

        let salt = "redis-async-salt-000000000000000";
        let meta = test_meta(salt);
        store
            .insert(salt, &meta, Duration::from_secs(600))
            .await
            .unwrap();
        assert_eq!(store.consume(salt).await.unwrap(), Some(meta));
        assert_eq!(store.consume(salt).await.unwrap(), None);

        let dead = "redis-async-dead-00000000000000";
        store
            .insert(dead, &expired_meta(dead), Duration::from_secs(600))
            .await
            .unwrap();
        let removed = store.clean_expired().await.unwrap();
        assert!(removed >= 1);

        // full roundtrip via async store
        let common = Common::builder()
            .cost(4)
            .challenge_size(1)
            .ttl(Duration::from_secs(600))
            .build()
            .unwrap();
        let captcha = PowCaptcha::builder()
            .common(common)
            .async_store(Arc::new(store))
            .build_stored()
            .unwrap();
        let challenge = captcha.generate_async().await.unwrap();
        let solved = solve(&challenge, Some(10_000)).unwrap();
        captcha.verify_async(&solved).await.unwrap();
        match captcha.verify_async(&solved).await {
            Err(Error::Replay) => {}
            other => panic!("expected Replay, got {other:?}"),
        }
    });
}

#[cfg(feature = "store-skytable")]
#[test]
fn skytable_sync_contract() {
    let store = pow_captcha::SkytableStore::new_with_names(
        "127.0.0.1",
        2003,
        "root",
        "dev-root-password-123",
        "pow_test",
        "captchas",
    )
    .unwrap();
    store.ensure_schema().unwrap();
    run_sync_contract(&store);
    run_clean_expired(&store);
    run_roundtrip(Arc::new(store));
}

#[cfg(feature = "store-skytable-async")]
#[test]
fn skytable_async_contract() {
    use pow_captcha::AsyncStore;
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let store = pow_captcha::SkytableAsyncStore::new_with_names(
            "127.0.0.1",
            2003,
            "root",
            "dev-root-password-123",
            "pow_test_async",
            "captchas",
        )
        .await
        .unwrap();
        store.ensure_schema().await.unwrap();

        let salt = "skytable-async-salt-000000000000";
        let meta = test_meta(salt);
        store
            .insert(salt, &meta, Duration::from_secs(600))
            .await
            .unwrap();
        assert_eq!(store.consume(salt).await.unwrap(), Some(meta));
        assert_eq!(store.consume(salt).await.unwrap(), None);

        let dead = "skytable-async-dead-000000000000";
        store
            .insert(dead, &expired_meta(dead), Duration::from_secs(600))
            .await
            .unwrap();
        let removed = store.clean_expired().await.unwrap();
        assert!(removed >= 1);
    });
}

#[cfg(feature = "diesel-sqlite")]
fn sqlite_url(label: &str) -> String {
    let dir = std::env::temp_dir();
    let path = dir.join(format!("pow-captcha-{label}-{}.sqlite", std::process::id()));
    let _ = std::fs::remove_file(&path);
    path.to_string_lossy().into_owned()
}

#[cfg(feature = "diesel-sqlite")]
#[test]
fn diesel_sqlite_sync_contract() {
    let url = sqlite_url("sync");
    let store = pow_captcha::DieselStore::new(&url).unwrap();
    run_sync_contract(&store);
    run_clean_expired(&store);
    run_roundtrip(Arc::new(store));
}

#[cfg(feature = "store-diesel-async")]
#[test]
fn diesel_sqlite_async_contract() {
    use pow_captcha::AsyncStore;
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let url = sqlite_url("async");
        let store = pow_captcha::DieselAsyncStore::new(&url).await.unwrap();

        let salt = "diesel-async-salt-00000000000000";
        let meta = test_meta(salt);
        store
            .insert(salt, &meta, Duration::from_secs(600))
            .await
            .unwrap();
        assert_eq!(store.consume(salt).await.unwrap(), Some(meta));
        assert_eq!(store.consume(salt).await.unwrap(), None);

        let dead = "diesel-async-dead-00000000000000";
        store
            .insert(dead, &expired_meta(dead), Duration::from_secs(600))
            .await
            .unwrap();
        let removed = store.clean_expired().await.unwrap();
        assert!(removed >= 1);
    });
}

/// PostgreSQL pool tests. Run only when a real server is reachable via the
/// `POSTGRES_URL` environment variable (e.g. `postgres://user:pass@host/db`).
/// The sync store uses an `r2d2` pool; the async store uses a `bb8` pool.
#[cfg(all(feature = "diesel-pg", feature = "store-diesel-async"))]
#[test]
fn postgres_pools_contract() {
    let Some(url) = std::env::var("POSTGRES_URL").ok() else {
        eprintln!("skipping postgres pool test: set POSTGRES_URL to enable");
        return;
    };

    // sync r2d2 pool
    {
        let store = pow_captcha::DieselStore::new(&url).unwrap();
        run_sync_contract(&store);
        run_clean_expired(&store);
        run_roundtrip(Arc::new(store));
    }

    // async bb8 pool
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        use pow_captcha::AsyncStore;
        let store = pow_captcha::DieselAsyncStore::new(&url).await.unwrap();

        let salt = "pg-async-salt-0000000000000000";
        let meta = test_meta(salt);
        store
            .insert(salt, &meta, Duration::from_secs(600))
            .await
            .unwrap();
        assert_eq!(store.consume(salt).await.unwrap(), Some(meta));
        assert_eq!(store.consume(salt).await.unwrap(), None);

        let dead = "pg-async-dead-00000000000000000";
        store
            .insert(dead, &expired_meta(dead), Duration::from_secs(600))
            .await
            .unwrap();
        assert!(store.clean_expired().await.unwrap() >= 1);
    });
}
