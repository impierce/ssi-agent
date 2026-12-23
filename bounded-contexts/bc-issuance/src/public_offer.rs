//! Marks a credential offer as a public offer, redeemable by any number of wallets, for a template, and whether it is
//! online. Subject `/issuance/public-offer/{segment}`, the segment derived from the ID of the offer, which the API
//! client chooses; the events carry the offer ID.
//!
//! A public offer is created once, or again after it was deleted; it is taken offline, online or deleted only while
//! it exists and is not deleted. Every command declares "state as read".

use crate::error::PublicOfferError::{self, AlreadyExists, NotFound, TooLarge};
use crate::schemas::event;
use crate::services::Services;
use crate::subjects;
use architecturekit::{Command, Decider, Events, Precondition, State, Subject};
use chrono::{DateTime, Utc};
use eventsourcingdb::EventSize;
use serde::{Deserialize, Serialize};
use shared_kernel::authorization::CommandOperation;

/// A credential offer was made a public offer, online.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PublicOfferCreated {
    pub offer_id: String,
    pub template_id: String,
    pub created_at: DateTime<Utc>,
}
event!(PublicOfferCreated, "com.impierce.unicore.issuance.public-offer.created");

/// A public offer was taken offline.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PublicOfferTakenOffline {
    pub offer_id: String,
}
event!(
    PublicOfferTakenOffline,
    "com.impierce.unicore.issuance.public-offer.taken-offline"
);

/// A public offer was taken online.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PublicOfferTakenOnline {
    pub offer_id: String,
}
event!(
    PublicOfferTakenOnline,
    "com.impierce.unicore.issuance.public-offer.taken-online"
);

/// A public offer was deleted.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PublicOfferDeleted {
    pub offer_id: String,
}
event!(PublicOfferDeleted, "com.impierce.unicore.issuance.public-offer.deleted");

#[derive(Clone, Debug, PartialEq, Events)]
pub enum PublicOfferEvent {
    Created(PublicOfferCreated),
    TakenOffline(PublicOfferTakenOffline),
    TakenOnline(PublicOfferTakenOnline),
    Deleted(PublicOfferDeleted),
}

impl PublicOfferEvent {
    /// The ID of the offer the event is about.
    #[must_use]
    pub fn offer_id(&self) -> &str {
        match self {
            Self::Created(PublicOfferCreated { offer_id, .. })
            | Self::TakenOffline(PublicOfferTakenOffline { offer_id })
            | Self::TakenOnline(PublicOfferTakenOnline { offer_id })
            | Self::Deleted(PublicOfferDeleted { offer_id }) => offer_id,
        }
    }
}

/// A public offer as its events say.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PublicOffer {
    /// The offer's ID, once created.
    pub offer_id: Option<String>,
    pub template_id: String,
    pub active: bool,
    pub deleted: bool,
    pub created_at: Option<DateTime<Utc>>,
}

impl PublicOffer {
    /// Whether the public offer of `offer_id` exists and is not deleted.
    #[must_use]
    pub fn is_live(&self, offer_id: &str) -> bool {
        self.offer_id.as_deref() == Some(offer_id) && !self.deleted
    }
}

impl State for PublicOffer {
    type Event = PublicOfferEvent;

    fn evolve(mut self, event: &PublicOfferEvent) -> Self {
        match event {
            PublicOfferEvent::Created(created) => {
                self = Self {
                    offer_id: Some(created.offer_id.clone()),
                    template_id: created.template_id.clone(),
                    active: true,
                    deleted: false,
                    created_at: Some(created.created_at),
                };
            }
            PublicOfferEvent::TakenOffline(_) => self.active = false,
            PublicOfferEvent::TakenOnline(_) => self.active = true,
            PublicOfferEvent::Deleted(_) => self.deleted = true,
        }
        self
    }
}

/// The ID of the public offer of `offer_id` in the questions to the checker, as the routes built it before.
#[must_use]
pub fn aggregate_id(offer_id: &str) -> String {
    format!("public_offer:{offer_id}")
}

/// Makes a credential offer a public offer for a template.
#[derive(Clone, Debug)]
pub struct CreatePublicOffer {
    pub offer_id: String,
    pub template_id: String,
}

/// What can be done to an existing public offer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    TakeOffline,
    TakeOnline,
    Delete,
}

/// Takes a public offer offline or online, or deletes it.
#[derive(Clone, Debug)]
pub struct ChangePublicOffer {
    pub offer_id: String,
    pub change: Change,
}

impl CreatePublicOffer {
    /// The operation name of the command, for authorization and the log, as published before.
    pub const OPERATION: &'static str = "issuance.public_offers.create";
}

impl Change {
    /// The operation name of the command, for authorization and the log, as published before.
    #[must_use]
    pub const fn operation(self) -> &'static str {
        match self {
            Self::TakeOffline => "issuance.public_offers.take_offline",
            Self::TakeOnline => "issuance.public_offers.take_online",
            Self::Delete => "issuance.public_offers.delete",
        }
    }
}

impl CommandOperation for CreatePublicOffer {
    fn operation_name(&self) -> &'static str {
        Self::OPERATION
    }
}

impl CommandOperation for ChangePublicOffer {
    fn operation_name(&self) -> &'static str {
        self.change.operation()
    }
}

impl Command for CreatePublicOffer {
    fn subject(&self) -> Subject {
        subjects::public_offer(&self.offer_id)
    }

    fn preconditions(&self) -> Vec<Precondition> {
        vec![Precondition::on_state_read()]
    }
}

impl Command for ChangePublicOffer {
    fn subject(&self) -> Subject {
        subjects::public_offer(&self.offer_id)
    }

    fn preconditions(&self) -> Vec<Precondition> {
        vec![Precondition::on_state_read()]
    }
}

/// The type of the deciders of a public offer.
pub type PublicOfferDecider<C> = Decider<C, PublicOffer, PublicOfferError>;

fn fitting(
    size: &EventSize,
    offer_id: &str,
    events: Vec<PublicOfferEvent>,
) -> Result<Vec<PublicOfferEvent>, PublicOfferError> {
    if size.all_fit(&subjects::public_offer(offer_id), &events) {
        Ok(events)
    } else {
        Err(TooLarge)
    }
}

/// Creates a public offer that was never created or was deleted, online, at the time of the command.
#[must_use]
pub fn create_public_offer(size: EventSize, services: Services) -> PublicOfferDecider<CreatePublicOffer> {
    Decider::new(move |command: CreatePublicOffer, public_offer: PublicOffer| {
        let size = size.clone();
        let services = services.clone();
        async move {
            services.decision_point().await;
            if public_offer.offer_id.is_some() && !public_offer.deleted {
                return Err(AlreadyExists);
            }
            let events = vec![PublicOfferEvent::Created(PublicOfferCreated {
                offer_id: command.offer_id.clone(),
                template_id: command.template_id,
                created_at: services.now(),
            })];
            fitting(&size, &command.offer_id, events)
        }
    })
}

/// Takes a public offer that exists and is not deleted offline or online, writing nothing if it is so already, or
/// deletes it.
#[must_use]
pub fn change_public_offer(size: EventSize, services: Services) -> PublicOfferDecider<ChangePublicOffer> {
    Decider::new(move |command: ChangePublicOffer, public_offer: PublicOffer| {
        let size = size.clone();
        let services = services.clone();
        async move {
            services.decision_point().await;
            if !public_offer.is_live(&command.offer_id) {
                return Err(NotFound);
            }
            let offer_id = command.offer_id.clone();
            let events = match command.change {
                Change::TakeOffline if public_offer.active => {
                    vec![PublicOfferEvent::TakenOffline(PublicOfferTakenOffline { offer_id })]
                }
                Change::TakeOnline if !public_offer.active => {
                    vec![PublicOfferEvent::TakenOnline(PublicOfferTakenOnline { offer_id })]
                }
                Change::TakeOffline | Change::TakeOnline => vec![],
                Change::Delete => vec![PublicOfferEvent::Deleted(PublicOfferDeleted { offer_id })],
            };
            fitting(&size, &command.offer_id, events)
        }
    })
}
