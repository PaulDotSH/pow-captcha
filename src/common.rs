use std::time::Duration;

use crate::captcha::CaptchaType;
use crate::difficulty::{MAX_COST, MAX_LEADING_CHARS, MIN_COST};
use crate::error::{Error, Result};

/// Shared, tunable parameters for issuing challenges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Common {
    /// bcrypt cost used for every attempt (4..=31). Defaults to 5.
    pub cost: u32,
    /// Difficulty: number of leading `.` characters required in the checksum. Defaults to 2.
    pub challenge_size: usize,
    /// Lifetime of an issued challenge. Defaults to 120 seconds.
    pub ttl: Duration,
    /// The proof-of-work predicate. Defaults to [`CaptchaType::Exact`].
    pub captcha_type: CaptchaType,
    /// Optional attempt cap for the built-in solver. `None` means unlimited.
    pub max_attempts: Option<u64>,
}

impl Default for Common {
    fn default() -> Self {
        Self {
            cost: 5,
            challenge_size: 2,
            ttl: Duration::from_secs(120),
            captcha_type: CaptchaType::Exact,
            max_attempts: None,
        }
    }
}

impl Common {
    /// Starts a [`CommonBuilder`].
    pub fn builder() -> CommonBuilder {
        CommonBuilder::new()
    }

    /// Validates this configuration.
    pub fn validate(&self) -> Result<()> {
        if !(MIN_COST..=MAX_COST).contains(&self.cost) {
            return Err(Error::InvalidConfig(format!(
                "cost {} out of range {MIN_COST}..={MAX_COST}",
                self.cost
            )));
        }
        if self.challenge_size == 0 || self.challenge_size > MAX_LEADING_CHARS {
            return Err(Error::InvalidConfig(format!(
                "challenge_size {} out of range 1..={MAX_LEADING_CHARS}",
                self.challenge_size
            )));
        }
        Ok(())
    }
}

/// Builder for [`Common`].
#[derive(Debug, Default)]
pub struct CommonBuilder {
    cost: Option<u32>,
    challenge_size: Option<usize>,
    ttl: Option<Duration>,
    captcha_type: Option<CaptchaType>,
    max_attempts: Option<Option<u64>>,
}

impl CommonBuilder {
    /// Creates a builder with [`Common::default`] values.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the bcrypt cost (4..=31).
    pub fn cost(mut self, cost: u32) -> Self {
        self.cost = Some(cost);
        self
    }

    /// Sets the difficulty (1..=31 leading `.` characters).
    pub fn challenge_size(mut self, challenge_size: usize) -> Self {
        self.challenge_size = Some(challenge_size);
        self
    }

    /// Sets the challenge lifetime.
    pub fn ttl(mut self, ttl: Duration) -> Self {
        self.ttl = Some(ttl);
        self
    }

    /// Sets the proof-of-work predicate.
    pub fn captcha_type(mut self, captcha_type: CaptchaType) -> Self {
        self.captcha_type = Some(captcha_type);
        self
    }

    /// Sets the solver attempt cap. `None` disables the cap.
    pub fn max_attempts(mut self, max_attempts: Option<u64>) -> Self {
        self.max_attempts = Some(max_attempts);
        self
    }

    /// Builds the [`Common`], validating ranges.
    pub fn build(self) -> Result<Common> {
        let common = Common {
            cost: self.cost.unwrap_or_default(),
            challenge_size: self.challenge_size.unwrap_or_default(),
            ttl: self.ttl.unwrap_or_default(),
            captcha_type: self.captcha_type.unwrap_or_default(),
            max_attempts: self.max_attempts.unwrap_or_default(),
        };
        common.validate()?;
        Ok(common)
    }
}
