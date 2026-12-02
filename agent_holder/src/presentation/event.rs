use cqrs_es::DomainEvent;
use identity_kit::vc::Jwt;
use serde::{Deserialize, Serialize};
use strum::{Display, VariantNames};

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, Display, VariantNames)]
pub enum PresentationEvent {
    PresentationCreated {
        presentation_id: String,
        signed_presentation: Jwt,
    },
}

impl DomainEvent for PresentationEvent {
    fn event_type(&self) -> String {
        self.to_string()
    }

    fn event_version(&self) -> String {
        "1".to_string()
    }
}
