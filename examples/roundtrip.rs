//! End-to-end demo: issue, solve, verify in both modes.
//!
//! Run with `cargo run --example roundtrip --features sign`.

use std::sync::Arc;
use std::time::Duration;

use pow_captcha::{Common, InMemoryStore, PowCaptcha, Signer, solve};

fn common() -> Common {
    Common::builder()
        .cost(4)
        .challenge_size(1)
        .ttl(Duration::from_secs(120))
        .build()
        .expect("valid common")
}

fn main() {
    let stored = PowCaptcha::builder()
        .common(common())
        .store(Arc::new(InMemoryStore::new()))
        .build_stored()
        .expect("build stored");
    let challenge = stored.generate().expect("generate");
    println!("challenge : {challenge:#?}");
    let solved = solve(&challenge, None).expect("solve");
    stored.verify(&solved).expect("verify (first, ok)");
    println!("verify    : ok (one-time; replay now rejected)");
    assert!(stored.verify(&solved).is_err(), "replay must be rejected");

    let signer = Signer::generate().expect("keygen");
    println!("public key: {}", signer.public_key_base64());
    let signed = PowCaptcha::builder()
        .common(common())
        .signer(signer)
        .build_signed()
        .expect("build signed");
    let challenge = signed.generate().expect("generate");
    println!("challenge : {challenge:#?}");
    let solved = solve(&challenge, None).expect("solve");
    signed.verify(&solved).expect("verify");
    println!("verify    : ok (stateless)");
}
