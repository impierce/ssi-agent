use cqrs_es::DomainEvent;
use identity_kit::status_list::StatusList;
use serde::{Deserialize, Serialize};
use strum::Display;

use identity_kit::status_list::StatusType;

#[derive(Clone, Debug, Deserialize, Display, PartialEq, Serialize, strum::VariantNames)]
pub enum StatusListEvent {
    StatusListCreated {
        id: String,
        status_list: StatusList,
        used_indices: Vec<usize>,
    },
    IndexAdded {
        id: String,
        status_list: StatusList,
        used_indices: Vec<usize>,
        index: usize,       // Metadata, not used in the event
        status: StatusType, // Metadata
    },
    IndexUpdated {
        id: String,
        status_list: StatusList,
        index: usize,       // Metadata
        status: StatusType, // Metadata
    },
}

impl DomainEvent for StatusListEvent {
    fn event_type(&self) -> String {
        self.to_string()
    }

    fn event_version(&self) -> String {
        "1".to_string()
    }
}
