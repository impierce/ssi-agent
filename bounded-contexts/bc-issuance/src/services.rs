//! What the deciders and the facade take from outside besides the database: the time, new IDs and random values. In
//! production they come from the machine ([`Services::system`]); tests give fixed ones (`test_utils`), instead of the
//! values the feature `test_utils` of `agent_issuance` fixes.

use chrono::{DateTime, Utc};
use std::fmt;
use std::sync::Arc;

/// The time now.
pub type Clock = Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>;

/// A new ID, a UUID.
pub type IdSource = Arc<dyn Fn() -> uuid::Uuid + Send + Sync>;

/// Random values: for the entries of a status list not in use, the index of a credential on its list and the value of
/// a nonce.
pub trait Randomness: Send + Sync {
    /// A number below `bound`, which is above 0.
    fn below(&self, bound: u64) -> u64;

    /// Fills `bytes` with random bytes.
    fn fill(&self, bytes: &mut [u8]);
}

/// The random values of the machine, from the thread-local generator of `rand`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemRandomness;

impl Randomness for SystemRandomness {
    fn below(&self, bound: u64) -> u64 {
        use rand::Rng as _;
        rand::rng().random_range(0..bound)
    }

    fn fill(&self, bytes: &mut [u8]) {
        use rand::RngCore as _;
        rand::rng().fill_bytes(bytes);
    }
}

/// The services of the context.
#[derive(Clone)]
pub struct Services {
    clock: Clock,
    ids: IdSource,
    randomness: Arc<dyn Randomness>,
    #[cfg(test)]
    pub(crate) hold: Option<Arc<crate::eventsourcingdb_tests::Hold>>,
}

impl fmt::Debug for Services {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Services").finish_non_exhaustive()
    }
}

impl Services {
    #[must_use]
    pub fn new(clock: Clock, ids: IdSource, randomness: Arc<dyn Randomness>) -> Self {
        Self {
            clock,
            ids,
            randomness,
            #[cfg(test)]
            hold: None,
        }
    }

    /// The clock, UUIDs v4 and the random values of the machine.
    #[must_use]
    pub fn system() -> Self {
        Self::new(
            Arc::new(Utc::now),
            Arc::new(uuid::Uuid::new_v4),
            Arc::new(SystemRandomness),
        )
    }

    /// The time now.
    #[must_use]
    pub fn now(&self) -> DateTime<Utc> {
        (self.clock)()
    }

    /// A new ID.
    #[must_use]
    pub fn new_id(&self) -> uuid::Uuid {
        (self.ids)()
    }

    /// `bytes` random bytes as hexadecimal characters, two per byte: the form of nonces, notification IDs and
    /// pre-authorized codes.
    #[must_use]
    pub fn random_hex(&self, bytes: usize) -> String {
        use std::fmt::Write as _;

        let mut random = vec![0_u8; bytes];
        self.randomness.fill(&mut random);
        random.iter().fold(String::with_capacity(2 * bytes), |mut hex, byte| {
            let _ = write!(hex, "{byte:02x}");
            hex
        })
    }

    /// The random values.
    #[must_use]
    pub fn randomness(&self) -> &dyn Randomness {
        self.randomness.as_ref()
    }

    /// Where a decider has read its state and not decided yet. The tests of this crate hold deciders here to let two
    /// of them read the same state; elsewhere it does nothing.
    #[allow(clippy::unused_async, reason = "awaits only in the tests of this crate")]
    pub(crate) async fn decision_point(&self) {
        #[cfg(test)]
        if let Some(hold) = &self.hold {
            hold.arrive().await;
        }
    }
}
