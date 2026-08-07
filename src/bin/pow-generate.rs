//! `pow-generate`: prints a fresh challenge JSON to stdout.
//!
//! Without `--sign-secret` the challenge is issued Stored-style (unsigned; record it in your
//! own store). With `--sign-secret <base64 32-byte secret>` it is issued Signed-style.

use std::sync::Arc;
use std::time::Duration;

use pow_captcha::{Common, InMemoryStore, PowCaptcha};

fn die(msg: &str) -> ! {
    eprintln!("error: {msg}");
    std::process::exit(1);
}

fn main() {
    let mut cost: u32 = 5;
    let mut size: usize = 2;
    let mut ttl_secs: u64 = 120;
    let mut secret: Option<String> = None;
    let mut captcha_type: pow_captcha::CaptchaType = pow_captcha::CaptchaType::Exact;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--cost" | "-c" => {
                let v = args
                    .next()
                    .unwrap_or_else(|| die("--cost requires a value"));
                cost = v.parse().unwrap_or_else(|_| die("invalid --cost"));
            }
            "--size" | "-s" => {
                let v = args
                    .next()
                    .unwrap_or_else(|| die("--size requires a value"));
                size = v.parse().unwrap_or_else(|_| die("invalid --size"));
            }
            "--ttl" | "-t" => {
                let v = args.next().unwrap_or_else(|| die("--ttl requires a value"));
                ttl_secs = v.parse().unwrap_or_else(|_| die("invalid --ttl"));
            }
            "--type" | "--captcha-type" => {
                let v = args
                    .next()
                    .unwrap_or_else(|| die("--type requires a value"));
                captcha_type = match v.as_str() {
                    "exact" => pow_captcha::CaptchaType::Exact,
                    "prefix" => pow_captcha::CaptchaType::Prefix,
                    "suffix" => pow_captcha::CaptchaType::Suffix,
                    other => die(&format!("invalid --type (exact|prefix|suffix): {other}")),
                };
            }
            "--sign-secret" => {
                let v = args
                    .next()
                    .unwrap_or_else(|| die("--sign-secret requires a value"));
                secret = Some(v);
            }
            "--help" | "-h" => {
                println!(
                    "usage: pow-generate [--cost N] [--size N] [--ttl SECS] [--type exact|prefix|suffix] [--sign-secret B64]"
                );
                return;
            }
            other => die(&format!("unknown argument: {other}")),
        }
    }

    let common = Common::builder()
        .cost(cost)
        .challenge_size(size)
        .ttl(Duration::from_secs(ttl_secs))
        .captcha_type(captcha_type)
        .build()
        .unwrap_or_else(|e| die(&format!("invalid config: {e}")));

    let challenge = match &secret {
        Some(secret) => generate_signed(&common, secret),
        None => {
            // throwaway in-memory store; the caller is responsible for recording the challenge
            PowCaptcha::builder()
                .common(common)
                .store(Arc::new(InMemoryStore::new()))
                .build_stored()
                .unwrap_or_else(|e| die(&format!("build error: {e}")))
                .generate()
                .unwrap_or_else(|e| die(&format!("generate error: {e}")))
        }
    };
    println!("{}", serde_json::to_string(&challenge).unwrap());
}

#[cfg(feature = "sign")]
fn generate_signed(common: &Common, secret: &str) -> pow_captcha::CaptchaChallenge {
    let signer = pow_captcha::Signer::from_base64(secret)
        .unwrap_or_else(|e| die(&format!("invalid --sign-secret: {e}")));
    PowCaptcha::builder()
        .common(common.clone())
        .signer(signer)
        .build_signed()
        .unwrap_or_else(|e| die(&format!("build error: {e}")))
        .generate()
        .unwrap_or_else(|e| die(&format!("generate error: {e}")))
}

#[cfg(not(feature = "sign"))]
fn generate_signed(_common: &Common, _secret: &str) -> pow_captcha::CaptchaChallenge {
    die("this build has the `sign` feature disabled; --sign-secret is unavailable")
}
