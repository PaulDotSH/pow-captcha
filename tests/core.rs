//! Shared (Stored-mode and core) integration tests. No external services required.

use std::sync::Arc;
use std::time::Duration;

use pow_captcha::{
    CaptchaChallenge, Common, Error, InMemoryStore, PowCaptcha, SolvedCaptcha, Store, solve,
};

fn test_common() -> Common {
    Common::builder()
        .cost(4)
        .challenge_size(1)
        .ttl(Duration::from_secs(120))
        .build()
        .unwrap()
}

fn stored_captcha() -> PowCaptcha<pow_captcha::Stored> {
    PowCaptcha::builder()
        .common(test_common())
        .store(Arc::new(InMemoryStore::new()))
        .build_stored()
        .unwrap()
}

#[test]
fn stored_roundtrip() {
    let captcha = stored_captcha();
    let challenge = captcha.generate().unwrap();
    assert!(challenge.hash.is_empty());
    assert_eq!(challenge.captcha_type, pow_captcha::CaptchaType::Exact);
    assert_eq!(challenge.size, 1);
    assert_eq!(challenge.cost, 4);
    assert!(challenge.expires_at > 0);

    let solved = solve(&challenge, Some(10_000)).unwrap();
    assert_eq!(solved.salt, challenge.salt);
    assert!(!solved.hash.is_empty());

    captcha.verify(&solved).unwrap();
}

#[test]
fn stored_replay_is_rejected() {
    let captcha = stored_captcha();
    let challenge = captcha.generate().unwrap();
    let solved = solve(&challenge, Some(10_000)).unwrap();

    captcha.verify(&solved).unwrap();
    match captcha.verify(&solved) {
        Err(Error::Replay) => {}
        other => panic!("expected Replay, got {other:?}"),
    }
}

#[test]
fn stored_consumes_on_verify() {
    let captcha = stored_captcha();
    let challenge = captcha.generate().unwrap();
    let solved = solve(&challenge, Some(10_000)).unwrap();
    captcha.verify(&solved).unwrap();

    let store = captcha.store().unwrap();
    assert!(store.consume(&challenge.salt).unwrap().is_none());
}

#[test]
fn stored_wrong_answer_is_rejected() {
    let captcha = stored_captcha();
    let challenge = captcha.generate().unwrap();
    let mut solved = solve(&challenge, Some(10_000)).unwrap();
    solved.answer = solved.answer.saturating_add(1);

    // wrong answer => hash mismatch (or difficulty unsatisfied)
    assert!(captcha.verify(&solved).is_err());
}

#[test]
fn stored_solution_for_unknown_salt_is_rejected() {
    let captcha = stored_captcha();
    // craft a fresh challenge that was never inserted
    let fake = CaptchaChallenge {
        hash: String::new(),
        salt: "......................".to_string(), // all-dot salt (16 zero bytes)
        captcha_type: pow_captcha::CaptchaType::Exact,
        size: 1,
        cost: 4,
        expires_at: u64::MAX,
        token_signature: String::new(),
    };
    let solved = solve(&fake, Some(10_000)).unwrap();
    match captcha.verify(&solved) {
        Err(Error::Replay) => {}
        other => panic!("expected Replay, got {other:?}"),
    }
}

#[test]
fn clean_expired_removes_only_expired() {
    let store = InMemoryStore::new();
    let now = pow_captcha::store::now_secs();

    let live = pow_captcha::StoredCaptcha {
        salt: "live".into(),
        captcha_type: pow_captcha::CaptchaType::Exact,
        size: 1,
        cost: 4,
        issued_at: now - 10,
        expires_at: now + 100,
    };
    let expired = pow_captcha::StoredCaptcha {
        salt: "dead".into(),
        captcha_type: pow_captcha::CaptchaType::Exact,
        size: 1,
        cost: 4,
        issued_at: now - 200,
        expires_at: now - 100,
    };
    store
        .insert("live", &live, Duration::from_secs(100))
        .unwrap();
    store
        .insert("dead", &expired, Duration::from_secs(0))
        .unwrap();

    assert_eq!(store.len(), 1);
    assert_eq!(store.clean_expired().unwrap(), 1);
    assert!(store.consume("live").unwrap().is_some());
    assert!(store.consume("dead").unwrap().is_none());
}

#[test]
fn expired_record_is_consumed_as_none() {
    let store = InMemoryStore::new();
    let now = pow_captcha::store::now_secs();
    let expired = pow_captcha::StoredCaptcha {
        salt: "x".into(),
        captcha_type: pow_captcha::CaptchaType::Exact,
        size: 1,
        cost: 4,
        issued_at: now - 300,
        expires_at: now - 100,
    };
    store.insert("x", &expired, Duration::from_secs(0)).unwrap();
    assert!(store.consume("x").unwrap().is_none());

    // full verify path rejects it
    let captcha = stored_captcha();
    let solved = SolvedCaptcha {
        hash: "x".into(),
        salt: "x".into(),
        captcha_type: pow_captcha::CaptchaType::Exact,
        size: 1,
        cost: 4,
        expires_at: now - 100,
        token_signature: String::new(),
        answer: 0,
    };
    match captcha.verify(&solved) {
        Err(Error::Replay) => {}
        other => panic!("expected Replay, got {other:?}"),
    }
}

#[test]
fn solve_respects_attempt_limit() {
    let challenge = CaptchaChallenge {
        hash: String::new(),
        salt: "......................".to_string(),
        captcha_type: pow_captcha::CaptchaType::Exact,
        size: 3, // 18 bits => not solvable in 10 attempts
        cost: 4,
        expires_at: u64::MAX,
        token_signature: String::new(),
    };
    match solve(&challenge, Some(10)) {
        Err(Error::Unsolvable) => {}
        other => panic!("expected Unsolvable, got {other:?}"),
    }
}

#[test]
fn json_roundtrip() {
    let captcha = stored_captcha();
    let challenge = captcha.generate().unwrap();
    let json = serde_json::to_string(&challenge).unwrap();
    let back: CaptchaChallenge = serde_json::from_str(&json).unwrap();
    assert_eq!(back, challenge);

    let solved = solve(&challenge, Some(10_000)).unwrap();
    let json = serde_json::to_string(&solved).unwrap();
    let back: SolvedCaptcha = serde_json::from_str(&json).unwrap();
    assert_eq!(back, solved);
}

#[test]
fn builder_requires_a_store_for_stored_mode() {
    let err = PowCaptcha::builder()
        .common(test_common())
        .build_stored()
        .unwrap_err();
    assert!(matches!(err, Error::InvalidConfig(_)));
}

#[test]
fn invalid_common_is_rejected() {
    assert!(Common::builder().cost(1).build().is_err()); // below MIN_COST
    assert!(Common::builder().challenge_size(0).build().is_err());
    assert!(Common::builder().cost(32).build().is_err());
}

#[test]
fn builder_validation_passes_for_valid_values() {
    assert!(Common::builder().cost(4).challenge_size(31).build().is_ok());
    assert!(Common::builder().cost(31).challenge_size(1).build().is_ok());
}

#[test]
fn async_in_memory_roundtrip() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        use pow_captcha::InMemoryAsyncStore;
        let store = Arc::new(InMemoryAsyncStore::new());
        let captcha = PowCaptcha::builder()
            .common(test_common())
            .async_store(store)
            .build_stored()
            .unwrap();

        let challenge = captcha.generate_async().await.unwrap();
        let solved = solve(&challenge, Some(10_000)).unwrap();
        captcha.verify_async(&solved).await.unwrap();
        // replay
        match captcha.verify_async(&solved).await {
            Err(Error::Replay) => {}
            other => panic!("expected Replay, got {other:?}"),
        }
    });
}

#[test]
fn captcha_type_predicates_roundtrip() {
    use pow_captcha::CaptchaType;
    for ty in [CaptchaType::Exact, CaptchaType::Prefix, CaptchaType::Suffix] {
        let common = Common::builder()
            .cost(4)
            .challenge_size(1)
            .ttl(Duration::from_secs(120))
            .captcha_type(ty)
            .build()
            .unwrap();
        let captcha = PowCaptcha::builder()
            .common(common)
            .store(Arc::new(InMemoryStore::new()))
            .build_stored()
            .unwrap();

        let challenge = captcha.generate().unwrap();
        assert_eq!(challenge.captcha_type, ty);
        let solved = solve(&challenge, Some(10_000)).unwrap();
        assert_eq!(solved.captcha_type, ty);
        captcha.verify(&solved).unwrap();
    }
}

#[test]
fn captcha_type_serde_tags() {
    use pow_captcha::CaptchaType;
    for (ty, tag) in [
        (CaptchaType::Exact, "exact"),
        (CaptchaType::Prefix, "prefix"),
        (CaptchaType::Suffix, "suffix"),
    ] {
        assert_eq!(serde_json::to_string(&ty).unwrap(), format!("\"{tag}\""));
        assert_eq!(
            serde_json::from_str::<CaptchaType>(&format!("\"{tag}\"")).unwrap(),
            ty
        );
    }
    // unknown tag is rejected
    assert!(serde_json::from_str::<CaptchaType>("\"bogus\"").is_err());
}

#[test]
fn captcha_type_predicates_are_distinct() {
    use pow_captcha::CaptchaType;
    // A checksum with exactly one leading dot and a non-dot after it:
    //   - Exact size 1 accepts it
    //   - Prefix size 1 accepts it
    //   - Suffix size 1 must reject it (no trailing dots)
    // salt: 22 'a' chars; checksum: leading '.', then 30 non-dot chars.
    let salt = "a".repeat(22);
    let checksum = format!(".{}", "x".repeat(30));
    let hash = format!("$2b$04${salt}{checksum}");
    assert!(pow_captcha::difficulty::difficulty_ok(&hash, CaptchaType::Exact, 1).unwrap());
    assert!(pow_captcha::difficulty::difficulty_ok(&hash, CaptchaType::Prefix, 1).unwrap());
    assert!(!pow_captcha::difficulty::difficulty_ok(&hash, CaptchaType::Suffix, 1).unwrap());

    // A checksum with a trailing dot: Suffix accepts, Prefix/Exact reject.
    let checksum = format!("{}x.", "y".repeat(29));
    let hash = format!("$2b$04${salt}{checksum}");
    assert!(pow_captcha::difficulty::difficulty_ok(&hash, CaptchaType::Suffix, 1).unwrap());
    assert!(!pow_captcha::difficulty::difficulty_ok(&hash, CaptchaType::Prefix, 1).unwrap());
    assert!(!pow_captcha::difficulty::difficulty_ok(&hash, CaptchaType::Exact, 1).unwrap());
}
