//! The record that a new credential and a new offer replace an issued credential. Subject
//! `/issuance/reissuance/{id}`, the UUID the facade generates. A reissuance is created once.

use crate::error::ReissuanceError::{self, AlreadyExists, TooLarge};
use crate::schemas::event;
use crate::services::Services;
use crate::subjects::{self, ReissuanceId};
use architecturekit::{Command, Decider, Events, Precondition, State, Subject};
use chrono::{DateTime, Utc};
use eventsourcingdb::EventSize;
use serde::{Deserialize, Serialize};
use shared_kernel::authorization::CommandOperation;

/// A reissuance was recorded, before its credential and offer are created.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ReissuanceCreated {
    pub reissuance_id: String,
    pub original_credential_id: String,
    pub new_credential_id: String,
    pub offer_id: String,
    /// The ID of the template of the new credential.
    pub credential_configuration_id: String,
    pub reason: Option<String>,
    pub trigger_type: Option<String>,
    pub triggered_by: Option<String>,
    pub created_at: DateTime<Utc>,
}
event!(ReissuanceCreated, "com.impierce.unicore.issuance.reissuance.created");

#[derive(Clone, Debug, PartialEq, Events)]
pub enum ReissuanceEvent {
    Created(ReissuanceCreated),
}

/// A reissuance as its events say: its record, once created.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Reissuance {
    pub record: Option<ReissuanceCreated>,
}

impl State for Reissuance {
    type Event = ReissuanceEvent;

    fn evolve(mut self, event: &ReissuanceEvent) -> Self {
        let ReissuanceEvent::Created(created) = event;
        self.record = Some(created.clone());
        self
    }
}

/// What a reissuance records, besides its ID and time.
#[derive(Clone, Debug, PartialEq)]
pub struct NewReissuance {
    pub original_credential_id: String,
    pub new_credential_id: String,
    pub offer_id: String,
    pub credential_configuration_id: String,
    pub reason: Option<String>,
    pub trigger_type: Option<String>,
    pub triggered_by: Option<String>,
}

/// Records that a new credential and offer replace an issued credential.
#[derive(Clone, Debug)]
pub struct CreateReissuance {
    pub reissuance_id: ReissuanceId,
    pub reissuance: NewReissuance,
}

impl CreateReissuance {
    /// The operation name of the command, for authorization and the log, as published before.
    pub const OPERATION: &'static str = "issuance.credential_reissuances.create";
}

impl CommandOperation for CreateReissuance {
    fn operation_name(&self) -> &'static str {
        Self::OPERATION
    }
}

impl Command for CreateReissuance {
    fn subject(&self) -> Subject {
        subjects::reissuance(&self.reissuance_id)
    }

    fn preconditions(&self) -> Vec<Precondition> {
        vec![Precondition::on_state_read()]
    }
}

/// The type of the deciders of a reissuance.
pub type ReissuanceDecider<C> = Decider<C, Reissuance, ReissuanceError>;

/// Records a reissuance that was never recorded, at the time of the command.
#[must_use]
pub fn create_reissuance(size: EventSize, services: Services) -> ReissuanceDecider<CreateReissuance> {
    Decider::new(move |command: CreateReissuance, reissuance: Reissuance| {
        let size = size.clone();
        let services = services.clone();
        async move {
            services.decision_point().await;
            if reissuance.record.is_some() {
                return Err(AlreadyExists);
            }
            let NewReissuance {
                original_credential_id,
                new_credential_id,
                offer_id,
                credential_configuration_id,
                reason,
                trigger_type,
                triggered_by,
            } = command.reissuance;
            let events = vec![ReissuanceEvent::Created(ReissuanceCreated {
                reissuance_id: command.reissuance_id.to_string(),
                original_credential_id,
                new_credential_id,
                offer_id,
                credential_configuration_id,
                reason,
                trigger_type,
                triggered_by,
                created_at: services.now(),
            })];
            if size.all_fit(&subjects::reissuance(&command.reissuance_id), &events) {
                Ok(events)
            } else {
                Err(TooLarge)
            }
        }
    })
}
