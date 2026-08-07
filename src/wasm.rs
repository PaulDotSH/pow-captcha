//! wasm-bindgen exports (feature `wasm`).
//!
//! These are slow functions; run them in a Web Worker for any real workload.
//!
//! - [`generate_challenge`] / [`generate_challenge_signed`]: issue a challenge (signed mode
//!   requires the `sign` feature and a 32-byte secret key).
//! - [`solve_challenge`]: solve a challenge.
//! - [`verify_solution_pure`]: stateless verification (no store). A signature is verified when
//!   the solution carries one and a public key is provided.

use std::time::Duration;

use wasm_bindgen::prelude::*;

use crate::captcha::{CaptchaChallenge, SolvedCaptcha};
use crate::common::Common;
use crate::mode::build_challenge;
use crate::store::now_secs;
use crate::verify::verify_pow;

fn js_err<E: std::fmt::Display>(e: E) -> JsValue {
    JsValue::from_str(&e.to_string())
}

fn parse_captcha_type(s: &str) -> crate::Result<crate::CaptchaType> {
    match s {
        "exact" | "" => Ok(crate::CaptchaType::Exact),
        "prefix" => Ok(crate::CaptchaType::Prefix),
        "suffix" => Ok(crate::CaptchaType::Suffix),
        other => Err(crate::Error::InvalidConfig(format!(
            "unknown captcha_type: {other}"
        ))),
    }
}

/// Generates an unsigned challenge (JSON). Equivalent to Stored-mode issuance without
/// recording it in a store.
#[wasm_bindgen]
pub fn generate_challenge(size: u32, cost: u32, ttl_secs: u64) -> Result<String, JsValue> {
    generate_challenge_typed(size, cost, ttl_secs, "exact")
}

/// Generates an unsigned challenge of the given type (`"exact"`, `"prefix"` or `"suffix"`).
#[wasm_bindgen]
pub fn generate_challenge_typed(
    size: u32,
    cost: u32,
    ttl_secs: u64,
    captcha_type: &str,
) -> Result<String, JsValue> {
    let common = Common::builder()
        .cost(cost)
        .challenge_size(size as usize)
        .ttl(Duration::from_secs(ttl_secs))
        .captcha_type(parse_captcha_type(captcha_type).map_err(js_err)?)
        .build()
        .map_err(js_err)?;
    let challenge = build_challenge(&common).map_err(js_err)?;
    serde_json::to_string(&challenge).map_err(js_err)
}

/// Generates a signed challenge (JSON) using a base64-encoded 32-byte secret key.
#[cfg(feature = "sign")]
#[wasm_bindgen]
pub fn generate_challenge_signed(
    size: u32,
    cost: u32,
    ttl_secs: u64,
    secret_key_b64: &str,
) -> Result<String, JsValue> {
    generate_challenge_signed_typed(size, cost, ttl_secs, secret_key_b64, "exact")
}

/// Generates a signed challenge of the given type (`"exact"`, `"prefix"` or `"suffix"`).
#[cfg(feature = "sign")]
#[wasm_bindgen]
pub fn generate_challenge_signed_typed(
    size: u32,
    cost: u32,
    ttl_secs: u64,
    secret_key_b64: &str,
    captcha_type: &str,
) -> Result<String, JsValue> {
    use crate::canonical::canonical_bytes;
    use crate::sign::Signer;

    let common = Common::builder()
        .cost(cost)
        .challenge_size(size as usize)
        .ttl(Duration::from_secs(ttl_secs))
        .captcha_type(parse_captcha_type(captcha_type).map_err(js_err)?)
        .build()
        .map_err(js_err)?;
    let signer = Signer::from_base64(secret_key_b64).map_err(js_err)?;
    let mut challenge = build_challenge(&common).map_err(js_err)?;
    challenge.token_signature = signer.sign(&canonical_bytes(&challenge)).map_err(js_err)?;
    serde_json::to_string(&challenge).map_err(js_err)
}

/// Solves a challenge (JSON in, solution JSON out). `max_attempts` may be `null` for unlimited.
#[wasm_bindgen]
pub fn solve_challenge(challenge_json: &str, max_attempts: Option<u64>) -> Result<String, JsValue> {
    let challenge: CaptchaChallenge = serde_json::from_str(challenge_json).map_err(js_err)?;
    let solved = crate::solve(&challenge, max_attempts).map_err(js_err)?;
    serde_json::to_string(&solved).map_err(js_err)
}

/// Stateless verification of a solution (JSON). Returns false on any failure.
///
/// When the solution carries a `token_signature` (Signed mode), `public_key_b64` must be the
/// matching Ed25519 public key; otherwise the signature cannot be verified and verification
/// fails.
#[wasm_bindgen]
pub fn verify_solution_pure(solution_json: &str, public_key_b64: Option<String>) -> bool {
    let solved: SolvedCaptcha = match serde_json::from_str(solution_json) {
        Ok(s) => s,
        Err(_) => return false,
    };

    if !solved.token_signature.is_empty() {
        let pk = match public_key_b64 {
            Some(pk) => pk,
            None => return false,
        };
        #[cfg(feature = "sign")]
        {
            use crate::canonical::canonical_bytes;
            use crate::sign::Signer;
            use base64::Engine;
            use base64::engine::general_purpose::STANDARD as B64;
            let pk_bytes: [u8; 32] = match B64.decode(pk).ok().and_then(|v| v.try_into().ok()) {
                Some(b) => b,
                None => return false,
            };
            if Signer::verify_with_key(
                &pk_bytes,
                &canonical_bytes(&solved.as_challenge()),
                &solved.token_signature,
            )
            .is_err()
            {
                return false;
            }
        }
        #[cfg(not(feature = "sign"))]
        {
            let _ = pk;
            return false; // signed solutions require the `sign` feature to verify
        }
    }

    if solved.is_expired(now_secs()) {
        return false;
    }
    verify_pow(
        &solved.salt,
        solved.size,
        solved.cost,
        solved.captcha_type,
        &solved,
    )
    .is_ok()
}
