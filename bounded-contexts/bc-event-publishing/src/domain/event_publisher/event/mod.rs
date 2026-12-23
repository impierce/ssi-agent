pub mod apply;

use crate::domain::event_publisher::config::{EventPublisherConfig, EventPublisherFilter};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use shared_kernel::{
    convert_case::{Case, Casing},
    cqrs_es::DomainEvent,
    strum,
};

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize, strum::Display, strum::VariantNames)]
#[serde(tag = "type", rename_all = "kebab-case")]
#[strum(crate = "shared_kernel::strum")]
pub enum EventPublisherEvent {
    EventPublisherCreated {
        /// Equal to the aggregate id.
        id: String,
        name: String,
        description: Option<String>,
        enabled: bool,
        filter: EventPublisherFilter,
        config: EventPublisherConfig,
        occurred_at: DateTime<Utc>,
    },
    EventPublisherUpdated {
        name: String,
        description: Option<String>,
        enabled: bool,
        filter: EventPublisherFilter,
        config: EventPublisherConfig,
        occurred_at: DateTime<Utc>,
    },
    EventPublisherActivated {
        filter: EventPublisherFilter,
        config: EventPublisherConfig,
        occurred_at: DateTime<Utc>,
    },
    EventPublisherDeactivated {
        occurred_at: DateTime<Utc>,
    },
    EventPublisherDeleted {
        occurred_at: DateTime<Utc>,
    },
}

impl DomainEvent for EventPublisherEvent {
    fn event_type(&self) -> String {
        self.to_string().to_case(Case::Kebab)
    }

    fn event_version(&self) -> String {
        "1".to_string()
    }
}
