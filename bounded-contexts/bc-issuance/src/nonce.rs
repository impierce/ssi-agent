//! A `c_nonce` served at the nonce endpoint, which a key proof of a credential request carries. Subject
//! `/issuance/nonce/{segment}`, the segment derived from the nonce.
//!
//! A nonce is generated once and redeemed once, and only a nonce that was generated is redeemed. Every command
//! declares "state as read", so that of two redemptions at the same time one fails with a conflict.

// TODO: add proper errors within NonceError
use crate::error::NonceError::{self, AlreadyGenerated, AlreadyRedeemed, NotGenerated, TooLarge};
use crate::schemas::event;
use crate::services::Services;
use crate::subjects;
use architecturekit::{Command, Decider, Events, Precondition, State, Subject};
use eventsourcingdb::EventSize;
use serde::{Deserialize, Serialize};
use shared_kernel::authorization::CommandOperation;

/// A nonce was generated. `is_redeemed` is always `false`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NonceGenerated {
    pub c_nonce: String,
    pub is_redeemed: bool,
}
event!(NonceGenerated, "com.impierce.unicore.issuance.nonce.generated");

/// A nonce was redeemed by a credential request. `is_redeemed` is always `true`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NonceRedeemed {
    pub c_nonce: String,
    pub is_redeemed: bool,
}
event!(NonceRedeemed, "com.impierce.unicore.issuance.nonce.redeemed");

#[derive(Clone, Debug, PartialEq, Events)]
pub enum NonceEvent {
    Generated(NonceGenerated),
    Redeemed(NonceRedeemed),
}

/// A nonce as its events say: the nonce, once generated, and whether it is redeemed.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Nonce {
    pub c_nonce: Option<String>,
    pub is_redeemed: bool,
}

impl State for Nonce {
    type Event = NonceEvent;

    fn evolve(mut self, event: &NonceEvent) -> Self {
        match event {
            NonceEvent::Generated(generated) => self.c_nonce = Some(generated.c_nonce.clone()),
            NonceEvent::Redeemed(_) => self.is_redeemed = true,
        }
        self
    }
}

/// Records a fresh nonce.
#[derive(Clone, Debug)]
pub struct GenerateNonce {
    pub c_nonce: String,
}

/// Redeems a nonce for a credential request.
#[derive(Clone, Debug)]
pub struct RedeemNonce {
    pub c_nonce: String,
}

impl GenerateNonce {
    /// The operation name of the command, for authorization and the log, as published before.
    pub const OPERATION: &'static str = "issuance.nonces.generate";
}

impl RedeemNonce {
    /// The operation name of the command, for authorization and the log, as published before.
    pub const OPERATION: &'static str = "issuance.nonces.redeem";
}

impl CommandOperation for GenerateNonce {
    fn operation_name(&self) -> &'static str {
        Self::OPERATION
    }
}

impl CommandOperation for RedeemNonce {
    fn operation_name(&self) -> &'static str {
        Self::OPERATION
    }
}

impl Command for GenerateNonce {
    fn subject(&self) -> Subject {
        subjects::nonce(&self.c_nonce)
    }

    fn preconditions(&self) -> Vec<Precondition> {
        vec![Precondition::on_state_read()]
    }
}

impl Command for RedeemNonce {
    fn subject(&self) -> Subject {
        subjects::nonce(&self.c_nonce)
    }

    fn preconditions(&self) -> Vec<Precondition> {
        vec![Precondition::on_state_read()]
    }
}

/// The type of the deciders of a nonce.
pub type NonceDecider<C> = Decider<C, Nonce, NonceError>;

fn fitting(size: &EventSize, c_nonce: &str, events: Vec<NonceEvent>) -> Result<Vec<NonceEvent>, NonceError> {
    if size.all_fit(&subjects::nonce(c_nonce), &events) {
        Ok(events)
    } else {
        Err(TooLarge)
    }
}

/// Generates a nonce that was never generated.
#[must_use]
pub fn generate_nonce(size: EventSize, services: Services) -> NonceDecider<GenerateNonce> {
    Decider::new(move |command: GenerateNonce, nonce: Nonce| {
        let size = size.clone();
        let services = services.clone();
        async move {
            services.decision_point().await;
            if nonce.c_nonce.is_some() {
                return Err(AlreadyGenerated);
            }
            let events = vec![NonceEvent::Generated(NonceGenerated {
                c_nonce: command.c_nonce.clone(),
                is_redeemed: false,
            })];
            fitting(&size, &command.c_nonce, events)
        }
    })
}

/// Redeems a generated nonce once: refuses a nonce that was never generated, or whose recorded value is another, and
/// one already redeemed, in this order.
#[must_use]
pub fn redeem_nonce(size: EventSize, services: Services) -> NonceDecider<RedeemNonce> {
    Decider::new(move |command: RedeemNonce, nonce: Nonce| {
        let size = size.clone();
        let services = services.clone();
        async move {
            services.decision_point().await;
            if nonce.c_nonce.as_deref() != Some(command.c_nonce.as_str()) {
                return Err(NotGenerated);
            }
            if nonce.is_redeemed {
                return Err(AlreadyRedeemed);
            }
            let events = vec![NonceEvent::Redeemed(NonceRedeemed {
                c_nonce: command.c_nonce.clone(),
                is_redeemed: true,
            })];
            fitting(&size, &command.c_nonce, events)
        }
    })
}
