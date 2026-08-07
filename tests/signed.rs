#![cfg(feature = "sign")]

use std::time::Duration;

use pow_captcha::{CaptchaChallenge, Common, Error, PowCaptcha, Signer, canonical, solve};

fn test_common() -> Common {
    Common::builder()
        .cost(4)
        .challenge_size(1)
        .ttl(Duration::from_secs(120))
        .build()
        .unwrap()
}

fn signed_captcha() -> PowCaptcha<pow_captcha::Signed> {
    PowCaptcha::builder()
        .common(test_common())
        .signer(Signer::generate().unwrap())
        .build_signed()
        .unwrap()
}

#[test]
fn signed_roundtrip() {
    let captcha = signed_captcha();
    let challenge = captcha.generate().unwrap();
    assert!(!challenge.token_signature.is_empty());

    let solved = solve(&challenge, Some(10_000)).unwrap();
    captcha.verify(&solved).unwrap();
}

#[test]
fn signed_mode_is_stateless_and_replayable() {
    let captcha = signed_captcha();
    let challenge = captcha.generate().unwrap();
    let solved = solve(&challenge, Some(10_000)).unwrap();
    captcha.verify(&solved).unwrap();
    // Stateless: a signed solution verifies again (no replay prevention).
    captcha.verify(&solved).unwrap();
}

#[test]
fn signed_tampering_is_rejected() {
    let captcha = signed_captcha();
    let challenge = captcha.generate().unwrap();
    let solved = solve(&challenge, Some(10_000)).unwrap();

    for mutate in [
        |s: &mut pow_captcha::SolvedCaptcha| s.size += 1,
        |s: &mut pow_captcha::SolvedCaptcha| s.cost += 1,
        |s: &mut pow_captcha::SolvedCaptcha| s.expires_at += 1,
        |s: &mut pow_captcha::SolvedCaptcha| {
            let c = if s.salt.starts_with('.') { 'A' } else { '.' };
            s.salt.replace_range(0..1, &c.to_string());
        },
        |s: &mut pow_captcha::SolvedCaptcha| s.token_signature.clear(),
    ] {
        let mut s = solved.clone();
        mutate(&mut s);
        match captcha.verify(&s) {
            Err(Error::BadSignature) | Err(Error::MissingSignature) => {}
            other => panic!("expected signature failure, got {other:?}"),
        }
    }
}

#[test]
fn signed_expiry_is_rejected() {
    let captcha = signed_captcha();
    let challenge = captcha.generate().unwrap();

    // Build a validly-signed challenge that is already expired.
    let mut expired = challenge.clone();
    expired.expires_at = pow_captcha::store::now_secs().saturating_sub(10);
    expired.token_signature = captcha
        .signer()
        .sign(&canonical::canonical_bytes(&expired))
        .unwrap();

    let solved = solve(&expired, Some(10_000)).unwrap();
    match captcha.verify(&solved) {
        Err(Error::Expired) => {}
        other => panic!("expected Expired, got {other:?}"),
    }
}

#[test]
fn signed_signature_from_other_key_is_rejected() {
    let captcha = signed_captcha();
    let challenge = captcha.generate().unwrap();

    // Re-sign the same challenge with a different key.
    let other = Signer::generate().unwrap();
    let mut forged = challenge.clone();
    forged.token_signature = other.sign(&canonical::canonical_bytes(&forged)).unwrap();

    let solved = solve(&forged, Some(10_000)).unwrap();
    match captcha.verify(&solved) {
        Err(Error::BadSignature) => {}
        other => panic!("expected BadSignature, got {other:?}"),
    }
}

#[test]
fn signer_roundtrips_through_bytes() {
    let a = Signer::from_bytes([7u8; 32]);
    let pub_a = a.public_key();
    let sig = a.sign(b"hello world").unwrap();
    a.verify(b"hello world", &sig).unwrap();
    Signer::verify_with_key(&pub_a, b"hello world", &sig).unwrap();
    assert!(Signer::verify_with_key(&pub_a, b"tampered", &sig).is_err());
}

#[test]
fn signer_base64_roundtrip() {
    let a = Signer::from_bytes([9u8; 32]);
    let b = Signer::from_base64(&a.to_base64()).unwrap();
    assert_eq!(a.public_key(), b.public_key());
    // a 32-byte public key is also a valid seed, but yields a *different* key
    let c = Signer::from_base64(&a.public_key_base64()).unwrap();
    assert_ne!(a.public_key(), c.public_key());
}

#[test]
fn signer_bytes_are_exposed() {
    let s = Signer::from_bytes([1u8; 32]);
    let s2 = Signer::from_bytes(s.to_bytes());
    assert_eq!(s.public_key(), s2.public_key());
}

#[test]
fn builder_rejects_both_store_and_signer() {
    use std::sync::Arc;
    let store = Arc::new(pow_captcha::InMemoryStore::new());
    let err = PowCaptcha::builder()
        .common(test_common())
        .store(store)
        .signer(Signer::generate().unwrap())
        .build_stored()
        .unwrap_err();
    assert!(matches!(err, Error::InvalidConfig(_)));
}

#[test]
fn builder_requires_signer_for_signed_mode() {
    let err = PowCaptcha::builder()
        .common(test_common())
        .build_signed()
        .unwrap_err();
    assert!(matches!(err, Error::InvalidConfig(_)));
}

#[test]
fn fresh_challenge_has_no_hash() {
    let captcha = signed_captcha();
    let challenge: CaptchaChallenge = captcha.generate().unwrap();
    assert!(challenge.hash.is_empty());
}

#[test]
fn verify_with_public_key_only() {
    let signer = Signer::generate().unwrap();
    let issuer = PowCaptcha::builder()
        .common(test_common())
        .signer(signer.clone())
        .build_signed()
        .unwrap();

    let challenge = issuer.generate().unwrap();
    let solved = solve(&challenge, Some(10_000)).unwrap();

    // A second server that only has the public key can verify, but not generate.
    let verifier =
        PowCaptcha::<pow_captcha::Signed>::with_public_key(test_common(), signer.public_key())
            .unwrap();
    verifier.verify(&solved).unwrap();

    // tampering is still caught
    let mut tampered = solved.clone();
    tampered.cost += 1;
    assert!(verifier.verify(&tampered).is_err());

    // verify-only signer cannot sign
    assert!(!verifier.signer().can_sign());
    assert!(verifier.generate().is_err());
}
