//! Stored mode backed by Redis (sync r2d2 pool). Requires a Redis server at
//! `127.0.0.1:6379` (see `.tools/README.md`).
//!
//! ```
//! cargo run --example store-redis --features store-redis
//! ```

use std::sync::Arc;
use std::time::Duration;

use pow_captcha::{Common, PowCaptcha, solve};

fn main() -> Result<(), pow_captcha::Error> {
    let common = Common::builder()
        .cost(4)
        .challenge_size(1)
        .ttl(Duration::from_secs(600))
        .build()?;

    let store = Arc::new(pow_captcha::RedisStore::new("redis://127.0.0.1:6379")?);
    let captcha = PowCaptcha::builder()
        .common(common)
        .store(store)
        .build_stored()?;

    let challenge = captcha.generate()?;
    let solved = solve(&challenge, Some(10_000))?;
    captcha.verify(&solved)?;
    println!("OK: stored roundtrip via Redis passed");
    Ok(())
}
