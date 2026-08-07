//! Stored mode backed by Skytable (sync pool). Requires a Skytable server at
//! `127.0.0.1:2003` (see `.tools/README.md`).
//!
//! ```
//! cargo run --example store-skytable --features store-skytable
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

    let store = Arc::new(pow_captcha::SkytableStore::new(
        "127.0.0.1",
        2003,
        "root",
        "dev-root-password-123",
    )?);
    let captcha = PowCaptcha::builder()
        .common(common)
        .store(store)
        .build_stored()?;

    let challenge = captcha.generate()?;
    let solved = solve(&challenge, Some(10_000))?;
    captcha.verify(&solved)?;
    println!("OK: stored roundtrip via Skytable passed");
    Ok(())
}
