//! Signed mode: stateless Ed25519 proof-of-work captcha, no store required.
//!
//! ```
//! cargo run --example sign --features sign
//! ```

use std::time::Duration;

use pow_captcha::{Common, PowCaptcha, Signer, solve};

fn main() -> Result<(), pow_captcha::Error> {
    let common = Common::builder()
        .cost(4)
        .challenge_size(1)
        .ttl(Duration::from_secs(600))
        .build()?;

    let signer = Signer::generate()?;
    let captcha = PowCaptcha::builder()
        .common(common)
        .signer(signer)
        .build_signed()?;

    let challenge = captcha.generate()?;
    let solved = solve(&challenge, Some(10_000))?;
    captcha.verify(&solved)?;
    println!("OK: signed-mode roundtrip passed");
    Ok(())
}
