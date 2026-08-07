//! Stored mode backed by SQLite via Diesel (sync r2d2 pool). Self-contained, no
//! external service required. Demonstrates a `Prefix` challenge with `size 2`.
//!
//! ```
//! cargo run --example store-diesel-sqlite --features diesel-sqlite
//! ```

use std::sync::Arc;
use std::time::Duration;

use pow_captcha::{CaptchaType, Common, PowCaptcha, solve};

fn main() -> Result<(), pow_captcha::Error> {
    let common = Common::builder()
        .cost(4)
        .captcha_type(CaptchaType::Prefix)
        .challenge_size(2)
        .ttl(Duration::from_secs(600))
        .build()?;

    let db = format!(
        "sqlite://{}/pow-captcha.sqlite",
        std::env::temp_dir().display()
    );
    let store = Arc::new(pow_captcha::DieselStore::new(&db)?);
    let captcha = PowCaptcha::builder()
        .common(common)
        .store(store)
        .build_stored()?;

    let challenge = captcha.generate()?;
    let solved = solve(&challenge, Some(10_000))?;
    captcha.verify(&solved)?;
    println!("OK: stored roundtrip via SQLite (Diesel) passed");
    Ok(())
}
