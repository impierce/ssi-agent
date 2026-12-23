//! Fakes of what the authorization context asks outside, for the tests of this crate and of the crates that run the
//! context (feature `test_utils`). Each records what it is asked, in order, and fails what a test tells it to.

#![allow(
    clippy::missing_panics_doc,
    clippy::must_use_candidate,
    clippy::return_self_not_must_use,
    reason = "test helpers, which panic on what a test does not expect"
)]

use crate::ports::{
    Offers, OpenId4VpPresentationService, PreAuthorizedOffer, PresentationRequestError, PublicOffer, TokenSigner,
};
use crate::values::{AccessTokenClaims, Clock};
use async_trait::async_trait;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::Notify;

/// The `state` for which [`FakeVerifier`] fails to create an `OpenID4VP` request, as the scenarios of the model name it.
pub const STATE_WITHOUT_VERIFIER: &str = "presentation-request-without-verifier";

/// How [`FakeVerifier`] fails to create the `OpenID4VP` requests a test tells it to fail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CreationFailure {
    /// The verifier is unavailable.
    Unavailable,
    /// The request is too large to be kept.
    TooLarge,
    /// Writing the request conflicts with another write.
    Conflict,
}

/// The `vp_token` of the only `OpenID4VP` response [`FakeVerifier`] verifies.
pub const VERIFIED_PRESENTATION: &str = "example-verified-presentation";

/// Where a test holds a call of a fake: the call signals that it has entered, and waits until the test releases it.
/// Either side may come first.
#[derive(Debug, Default)]
pub struct Gate {
    entered: Notify,
    released: Notify,
}

impl Gate {
    /// Waits until a call has entered the gate.
    pub async fn entered(&self) {
        self.entered.notified().await;
    }

    /// Lets the call through, also one that has not entered yet.
    pub fn release(&self) {
        self.released.notify_one();
    }

    async fn pass(&self) {
        self.entered.notify_one();
        self.released.notified().await;
    }
}

/// The `OpenID4VP` presentation service of the tests, in place of the verification context. It creates the request
/// `{"response_mode": "iae_post", "state": <state>}` for any state but [`STATE_WITHOUT_VERIFIER`], unless a test told
/// it to fail ([`FakeVerifier::fail_creations`]), and verifies a response only if its `vp_token` is
/// [`VERIFIED_PRESENTATION`]. It checks nothing else: no signature, nonce, or tie of the response to the request; the
/// authorization context checks the `state`. It records every call (`create`, `verify`), and holds a verification at
/// [`FakeVerifier::verification_gate`] if a test sets one.
#[derive(Debug, Default)]
pub struct FakeVerifier {
    calls: Mutex<Vec<String>>,
    created: Mutex<Vec<String>>,
    creation_failure: Mutex<Option<CreationFailure>>,
    pub verification_gate: Mutex<Option<Arc<Gate>>>,
}

impl FakeVerifier {
    /// The calls asked so far, in order.
    pub fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }

    /// The `state` of every request created so far, in order.
    pub fn created(&self) -> Vec<String> {
        self.created.lock().unwrap().clone()
    }

    /// Fails every creation with `failure` from now on, `None` for none.
    pub fn fail_creations(&self, failure: Option<CreationFailure>) {
        *self.creation_failure.lock().unwrap() = failure;
    }

    /// Holds every verification at `gate` from now on.
    pub fn hold_verifications(&self, gate: Arc<Gate>) {
        *self.verification_gate.lock().unwrap() = Some(gate);
    }
}

#[async_trait]
impl OpenId4VpPresentationService for FakeVerifier {
    async fn create_openid4vp_presentation_request(&self, state: String) -> Result<Value, PresentationRequestError> {
        self.calls.lock().unwrap().push("create".to_string());
        let failure = *self.creation_failure.lock().unwrap();
        match failure {
            Some(CreationFailure::TooLarge) => return Err(PresentationRequestError::TooLarge),
            Some(CreationFailure::Conflict) => return Err(PresentationRequestError::Conflict),
            Some(CreationFailure::Unavailable) => {
                return Err(PresentationRequestError::Other(anyhow::anyhow!(
                    "the verifier is unavailable"
                )))
            }
            None if state == STATE_WITHOUT_VERIFIER => {
                return Err(PresentationRequestError::Other(anyhow::anyhow!(
                    "the verifier is unavailable"
                )))
            }
            None => {}
        }
        self.created.lock().unwrap().push(state.clone());
        Ok(json!({ "response_mode": "iae_post", "state": state }))
    }

    async fn verify_openid4vp_response(&self, openid4vp_response: Value) -> anyhow::Result<()> {
        self.calls.lock().unwrap().push("verify".to_string());
        let gate = self.verification_gate.lock().unwrap().clone();
        if let Some(gate) = gate {
            gate.pass().await;
        }
        anyhow::ensure!(
            openid4vp_response["vp_token"] == VERIFIED_PRESENTATION,
            "the presentation is not verified"
        );
        Ok(())
    }
}

/// The offers of the issuance context in the tests: pre-authorized codes and public offers a test sets. It records
/// every call (`pre-authorized code`, `public offer <offer ID>`) and fails every one while [`FakeOffers::failing`] is
/// set.
#[derive(Debug, Default)]
pub struct FakeOffers {
    pub offers: Mutex<HashMap<String, PreAuthorizedOffer>>,
    pub public_offers: Mutex<HashMap<String, PublicOffer>>,
    pub failing: Mutex<bool>,
    calls: Mutex<Vec<String>>,
}

impl FakeOffers {
    /// With the offer `offer_id` of `pre_authorized_code`, which requires `tx_code`.
    pub fn with_offer(self, pre_authorized_code: &str, offer_id: &str, tx_code: Option<&str>) -> Self {
        self.offers.lock().unwrap().insert(
            pre_authorized_code.to_string(),
            PreAuthorizedOffer {
                offer_id: offer_id.to_string(),
                tx_code: tx_code.map(ToString::to_string),
            },
        );
        self
    }

    /// With the record of the public offer `offer_id`.
    pub fn with_public_offer(self, offer_id: &str, active: bool, deleted: bool) -> Self {
        self.public_offers
            .lock()
            .unwrap()
            .insert(offer_id.to_string(), PublicOffer { active, deleted });
        self
    }

    /// The calls asked so far, in order.
    pub fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
}

#[async_trait]
impl Offers for FakeOffers {
    async fn by_pre_authorized_code(&self, pre_authorized_code: &str) -> anyhow::Result<Option<PreAuthorizedOffer>> {
        self.calls.lock().unwrap().push("pre-authorized code".to_string());
        anyhow::ensure!(!*self.failing.lock().unwrap(), "the issuance context is unavailable");
        Ok(self.offers.lock().unwrap().get(pre_authorized_code).cloned())
    }

    async fn public_offer(&self, offer_id: &str) -> anyhow::Result<Option<PublicOffer>> {
        self.calls.lock().unwrap().push(format!("public offer {offer_id}"));
        anyhow::ensure!(!*self.failing.lock().unwrap(), "the issuance context is unavailable");
        Ok(self.public_offers.lock().unwrap().get(offer_id).copied())
    }
}

/// The issuer and audience of the tokens of [`FakeSigner`].
pub const ISSUER: &str = "https://unicore.test/";

/// A signer of access tokens that signs nothing: its token is `fake.<claims as JSON>.signature`, which
/// [`FakeSigner::claims_of`] reads back. It records the claims of every call, and fails every one while
/// [`FakeSigner::failing`] is set.
#[derive(Debug, Default)]
pub struct FakeSigner {
    pub failing: Mutex<bool>,
    signed: Mutex<Vec<AccessTokenClaims>>,
}

impl FakeSigner {
    /// The claims of every token signed so far, or asked to be signed while failing, in order.
    pub fn signed(&self) -> Vec<AccessTokenClaims> {
        self.signed.lock().unwrap().clone()
    }

    /// The claims of a token this signer made.
    pub fn claims_of(token: &str) -> AccessTokenClaims {
        let claims = token
            .strip_prefix("fake.")
            .and_then(|rest| rest.strip_suffix(".signature"))
            .expect("a token of the fake signer");
        serde_json::from_str(claims).unwrap()
    }
}

#[async_trait]
impl TokenSigner for FakeSigner {
    fn issuer(&self) -> String {
        ISSUER.to_string()
    }

    async fn sign(&self, claims: &AccessTokenClaims) -> anyhow::Result<String> {
        self.signed.lock().unwrap().push(claims.clone());
        anyhow::ensure!(!*self.failing.lock().unwrap(), "the signer is unavailable");
        Ok(format!("fake.{}.signature", serde_json::to_string(claims)?))
    }
}

/// A clock a test sets and moves. A test can also make the next reads of the clock wait for one another
/// ([`ManualClock::hold_next_reads`]): the deciders read it once they have read the state they decide on, so two
/// commands held so have both read their state before either writes.
#[derive(Debug, Clone)]
pub struct ManualClock {
    time: Arc<AtomicI64>,
    rendezvous: Arc<Mutex<Option<Rendezvous>>>,
}

#[derive(Debug)]
struct Rendezvous {
    barrier: Arc<std::sync::Barrier>,
    left: usize,
}

/// Starts at the time of the machine, so that what a test writes is not older than the time `EventSourcingDB` gives
/// its events.
impl Default for ManualClock {
    fn default() -> Self {
        Self::at(crate::values::system_clock()())
    }
}

impl ManualClock {
    /// A clock that starts at `seconds`, Unix time.
    pub fn at(seconds: i64) -> Self {
        Self {
            time: Arc::new(AtomicI64::new(seconds)),
            rendezvous: Arc::default(),
        }
    }

    /// The time now, Unix seconds.
    pub fn now(&self) -> i64 {
        self.time.load(Ordering::SeqCst)
    }

    /// Moves the clock on by `seconds`.
    pub fn advance(&self, seconds: i64) {
        self.time.fetch_add(seconds, Ordering::SeqCst);
    }

    /// Makes each of the next `count` reads of the clock wait until all of them have come. A read waits in
    /// [`tokio::task::block_in_place`], so the test runs on the multi-threaded runtime, and each reader in a task of
    /// its own.
    pub fn hold_next_reads(&self, count: usize) {
        *self.rendezvous.lock().unwrap() = Some(Rendezvous {
            barrier: Arc::new(std::sync::Barrier::new(count)),
            left: count,
        });
    }

    /// Whether every read held by [`ManualClock::hold_next_reads`] has come.
    pub fn held_reads_came(&self) -> bool {
        self.rendezvous.lock().unwrap().is_none()
    }

    /// The clock for the settings of the facade.
    pub fn clock(&self) -> Clock {
        let time = Arc::clone(&self.time);
        let rendezvous = Arc::clone(&self.rendezvous);
        Arc::new(move || {
            let barrier = {
                let mut held = rendezvous.lock().unwrap();
                let barrier = held.as_mut().map(|held| {
                    held.left -= 1;
                    (Arc::clone(&held.barrier), held.left == 0)
                });
                if let Some((_, true)) = barrier {
                    *held = None;
                }
                barrier.map(|(barrier, _)| barrier)
            };
            if let Some(barrier) = barrier {
                tokio::task::block_in_place(|| {
                    barrier.wait();
                });
            }
            time.load(Ordering::SeqCst)
        })
    }
}
