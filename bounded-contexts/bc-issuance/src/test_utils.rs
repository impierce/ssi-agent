//! Services of fixed values for tests (feature `test_utils`): a clock the test moves, IDs counted up from one and
//! randomness of a fixed seed. They take the place of the values the feature `test_utils` of `agent_issuance` fixes,
//! without changing what production does.

use crate::services::{Clock, IdSource, Randomness, Services};
use chrono::{DateTime, TimeDelta, Utc};
use rand::{RngCore as _, SeedableRng as _};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// A clock that stands still until the test moves it.
#[derive(Clone, Debug)]
pub struct ManualClock {
    time: Arc<Mutex<DateTime<Utc>>>,
}

/// Starts at the time of the machine, so that what a test writes is not older than the time `EventSourcingDB` gives
/// its events.
impl Default for ManualClock {
    fn default() -> Self {
        Self::at(Utc::now())
    }
}

impl ManualClock {
    #[must_use]
    pub fn at(time: DateTime<Utc>) -> Self {
        Self {
            time: Arc::new(Mutex::new(time)),
        }
    }

    /// # Panics
    ///
    /// If another thread panicked while it moved the clock.
    #[must_use]
    pub fn now(&self) -> DateTime<Utc> {
        *self.time.lock().unwrap()
    }

    /// Moves the clock on by `delta`.
    ///
    /// # Panics
    ///
    /// If another thread panicked while it moved the clock.
    pub fn advance(&self, delta: TimeDelta) {
        *self.time.lock().unwrap() += delta;
    }

    /// The clock for the services.
    #[must_use]
    pub fn clock(&self) -> Clock {
        let clock = self.clone();
        Arc::new(move || clock.now())
    }
}

/// UUIDs counted up from 1: `00000000-0000-0000-0000-000000000001`, ...
#[must_use]
pub fn counted_ids() -> IdSource {
    let next = Arc::new(AtomicU64::new(1));
    Arc::new(move || uuid::Uuid::from_u128(u128::from(next.fetch_add(1, Ordering::SeqCst))))
}

/// Randomness of a fixed seed: the same seed draws the same values in the same order.
#[derive(Debug)]
pub struct SeededRandomness {
    generator: Mutex<rand::rngs::StdRng>,
}

impl SeededRandomness {
    #[must_use]
    pub fn new(seed: u64) -> Self {
        Self {
            generator: Mutex::new(rand::rngs::StdRng::seed_from_u64(seed)),
        }
    }
}

impl Randomness for SeededRandomness {
    fn below(&self, bound: u64) -> u64 {
        use rand::Rng as _;
        self.generator.lock().unwrap().random_range(0..bound)
    }

    fn fill(&self, bytes: &mut [u8]) {
        self.generator.lock().unwrap().fill_bytes(bytes);
    }
}

/// Services of `clock`, counted IDs and randomness of the seed 0.
#[must_use]
pub fn fixed_services(clock: &ManualClock) -> Services {
    Services::new(clock.clock(), counted_ids(), Arc::new(SeededRandomness::new(0)))
}

/// A signer of Status List Tokens that signs nothing: its "token" is the JSON of the claims, which a test reads back.
/// It fails on request.
#[derive(Debug, Default)]
pub struct PlainSigner {
    fail: std::sync::atomic::AtomicBool,
}

impl PlainSigner {
    /// Makes every further signing fail, or succeed again.
    pub fn fail(&self, fail: bool) {
        self.fail.store(fail, Ordering::SeqCst);
    }
}

#[async_trait::async_trait]
impl crate::signing::StatusListSigner for PlainSigner {
    async fn sign(
        &self,
        token: &identity_kit::status_list::StatusListToken,
    ) -> Result<String, crate::signing::SigningFailed> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(crate::signing::SigningFailed);
        }
        serde_json::to_string(token).map_err(|_| crate::signing::SigningFailed)
    }
}
