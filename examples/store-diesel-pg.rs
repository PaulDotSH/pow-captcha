//! Stored mode backed by PostgreSQL via Diesel (sync r2d2 pool).
//!
//! Set `POSTGRES_URL` (e.g. `postgres://user:pass@host/db`) to point at a real
//! server. Prints a hint and exits 0 when the variable is unset.
//!
//! ```
//! POSTGRES_URL=postgres://user:pass@host/db cargo run --example store-diesel-pg --features diesel-pg
//! ```

use std::sync::Arc;
use std::time::Duration;

use pow_captcha::{Common, PowCaptcha, solve};

fn main() -> Result<(), pow_captcha::Error> {
    let Some(db) = std::env::var("POSTGRES_URL").ok() else {
        println!("SKIP: set POSTGRES_URL to run the PostgreSQL example");
        return Ok(());
    };

    let common = Common::builder()
        .cost(4)
        .challenge_size(1)
        .ttl(Duration::from_secs(600))
        .build()?;

    let store = Arc::new(pow_captcha::DieselStore::new(&db)?);
    let captcha = PowCaptcha::builder()
        .common(common)
        .store(store)
        .build_stored()?;

    let challenge = captcha.generate()?;
    let solved = solve(&challenge, Some(10_000))?;
    captcha.verify(&solved)?;
    println!("OK: stored roundtrip via PostgreSQL (Diesel) passed");
    Ok(())
}
