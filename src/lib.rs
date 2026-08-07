//! A self-contained proof-of-work captcha library.
//!
//! The server issues a challenge (`salt`, `size`, `cost`, `captcha_type`, `expires_at`); the
//! client brute forces a nonce until `bcrypt("{salt}:{nonce}", cost)` has a checksum satisfying
//! the chosen [`CaptchaType`] predicate; the server verifies by recomputing.
//!
//! [`CaptchaType`] is `Exact` (exactly `size` leading `.` characters), `Prefix` (at least
//! `size` leading `.`), or `Suffix` (at least `size` trailing `.`).
//!
//! Two modes, enforced by typestate:
//!
//! - [`PowCaptcha<Stored>`]: the challenge is recorded in a [`Store`] (Redis / Skytable /
//!   Diesel, feature-gated, or the always-available [`InMemoryStore`]). The store is the
//!   authority for "issued by this server" and provides atomic one-time redemption.
//! - [`PowCaptcha<Signed>`] (feature `sign`): the challenge is signed with an Ed25519 key.
//!   Stateless verification - the signature covers every challenge parameter including
//!   `expires_at`; no storage is used. Replay within the TTL window is possible (stateless).
//!
//! ## Choosing `cost` and `size`
//!
//! bcrypt's `cost` is exponential: each `+1` doubles the rounds (`2^cost`), so the time per
//! hash doubles per step. `size` multiplies the expected attempts by 64 per extra leading `.`
//! character. Expected solve time ≈ `per_hash × 64^size`.
//!
//! | cost | time per hash (release) | expected solve @ size 1 |
//! |------|------------------------:|------------------------:|
//! | 4    | ~0.7 ms                 | ~0.05 s                 |
//! | 6    | ~2.6 ms                 | ~0.17 s                 |
//! | 8    | ~11 ms                  | ~0.7 s                  |
//! | 10   | ~43 ms                  | ~2.7 s                  |
//! | 11   | ~87 ms                  | ~5.6 s                  |
//! | 12   | ~171 ms                 | ~11 s                   |
//!
//! The "big jump" between cost 10 and 11 is exactly 2× per-hash work (2^10 vs 2^11 rounds) -
//! not a bug, bcrypt's design. Prefer **cost 4–6, size 1–2** for sub-second solves; raise
//! `size` (a 64× lever) rather than `cost` (a 2× lever) when you need more work.
//!
//! ```no_run
//! use pow_captcha::{Common, InMemoryStore, PowCaptcha, solve, Duration};
//!
//! # fn main() -> Result<(), pow_captcha::Error> {
//! let common = Common::builder()
//!     .cost(4)
//!     .challenge_size(1)
//!     .build()?;
//! let captcha = PowCaptcha::builder()
//!     .common(common)
//!     .store(std::sync::Arc::new(InMemoryStore::new()))
//!     .build_stored()?;
//!
//! let challenge = captcha.generate()?;
//! let solved = solve(&challenge, None)?;
//! captcha.verify(&solved)?;
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]

pub mod canonical;
pub mod captcha;
pub mod common;
pub mod difficulty;
pub mod error;
pub mod mode;
pub mod solve;
pub mod store;
pub mod verify;

#[cfg(feature = "sign")]
pub mod sign;

#[cfg(feature = "wasm")]
pub mod wasm;

pub use captcha::{CaptchaChallenge, CaptchaType, SolvedCaptcha};
pub use common::{Common, CommonBuilder};
pub use error::{Error, Result};
pub use mode::{PowCaptcha, Signed, Stored};
pub use solve::solve;
pub use store::{AsyncStore, InMemoryAsyncStore, InMemoryStore, Store, StoredCaptcha};

#[cfg(feature = "store-diesel-async")]
pub use store::diesel::DieselAsyncStore;
#[cfg(any(feature = "diesel-sqlite", feature = "diesel-pg"))]
pub use store::diesel::DieselStore;
#[cfg(feature = "store-redis-async")]
pub use store::redis::RedisAsyncStore;
#[cfg(feature = "store-redis")]
pub use store::redis::RedisStore;
#[cfg(feature = "store-skytable-async")]
pub use store::skytable::SkytableAsyncStore;
#[cfg(feature = "store-skytable")]
pub use store::skytable::SkytableStore;

#[cfg(feature = "sign")]
pub use sign::Signer;

/// Re-exported for convenience.
pub use std::time::Duration;
