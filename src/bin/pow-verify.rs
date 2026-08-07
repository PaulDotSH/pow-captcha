//! `pow-verify`: reads a solution JSON from stdin and reports whether it is valid.
//!
//! Signed solutions require `--sign-public <base64 32-byte public key>`. Unsigned (Stored-mode)
//! solutions are checked for expiry and proof of work only - replay/issuance checks belong to a
//! store and are not available here.

use std::io::{self, Read};

use pow_captcha::SolvedCaptcha;

fn die(msg: &str) -> ! {
    eprintln!("error: {msg}");
    std::process::exit(1);
}

fn main() {
    let mut public_key: Option<String> = None;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--sign-public" => {
                let v = args
                    .next()
                    .unwrap_or_else(|| die("--sign-public requires a value"));
                public_key = Some(v);
            }
            "--help" | "-h" => {
                println!("usage: pow-verify [--sign-public B64]  (reads solution JSON from stdin)");
                return;
            }
            other => die(&format!("unknown argument: {other}")),
        }
    }

    let mut buf = String::new();
    io::stdin()
        .read_to_string(&mut buf)
        .unwrap_or_else(|e| die(&format!("failed to read stdin: {e}")));

    let solved: SolvedCaptcha =
        serde_json::from_str(&buf).unwrap_or_else(|e| die(&format!("invalid solution JSON: {e}")));

    let result = if solved.token_signature.is_empty() {
        verify_pure(&solved)
    } else {
        let pk = public_key.unwrap_or_else(|| die("signed solution requires --sign-public"));
        verify_signed(&solved, &pk)
    };

    match result {
        Ok(()) => println!("OK"),
        Err(e) => die(&format!("invalid: {e}")),
    }
}

fn verify_pure(solved: &SolvedCaptcha) -> pow_captcha::Result<()> {
    let now = pow_captcha::store::now_secs();
    if solved.is_expired(now) {
        return Err(pow_captcha::Error::Expired);
    }
    pow_captcha::verify::verify_pow(
        &solved.salt,
        solved.size,
        solved.cost,
        solved.captcha_type,
        solved,
    )
}

#[cfg(feature = "sign")]
fn verify_signed(solved: &SolvedCaptcha, public_key_b64: &str) -> pow_captcha::Result<()> {
    use pow_captcha::{Common, PowCaptcha};
    let verifier = PowCaptcha::<pow_captcha::Signed>::with_public_key_base64(
        Common::default(),
        public_key_b64,
    )?;
    verifier.verify(solved)
}

#[cfg(not(feature = "sign"))]
fn verify_signed(_solved: &SolvedCaptcha, _public_key_b64: &str) -> pow_captcha::Result<()> {
    die("this build has the `sign` feature disabled; signed solutions cannot be verified")
}
