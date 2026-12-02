pub mod handle;

use crate::domain::event_publisher::config::{EventPublisherConfig, EventPublisherFilter};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, shared_kernel::strum::VariantNames)]
#[serde(tag = "type", rename_all = "kebab-case")]
#[strum(crate = "shared_kernel::strum")]
pub enum EventPublisherCommand {
    CreateEventPublisher {
        id: String,
        name: String,
        description: Option<String>,
        enabled: bool,
        filter: EventPublisherFilter,
        config: EventPublisherConfig,
    },
    UpdateEventPublisher {
        name: Option<String>,
        description: Option<Option<String>>,
        filter: Option<EventPublisherFilter>,
        config: Option<EventPublisherConfig>,
    },
    ActivateEventPublisher,
    DeactivateEventPublisher,
    DeleteEventPublisher,
}
