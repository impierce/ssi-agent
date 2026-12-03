use crate::domain::event_publisher::{config::InvalidPublisherConfig, services::InvalidEventTypes};

/// Why a publisher was not created.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, shared_kernel::strum::VariantNames)]
#[strum(crate = "shared_kernel::strum")]
pub enum CreateEventPublisherError {
    #[error("Event publisher with ID `{0}` already exists")]
    AlreadyExists(String),
    #[error("Event publisher name must not be empty")]
    EmptyName,
    #[error(transparent)]
    InvalidEvents(#[from] InvalidEventTypes),
    #[error(transparent)]
    InvalidConfiguration(#[from] InvalidPublisherConfig),
}

/// Why a publisher was not updated.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, shared_kernel::strum::VariantNames)]
#[strum(crate = "shared_kernel::strum")]
pub enum UpdateEventPublisherError {
    #[error("Event publisher name must not be empty")]
    EmptyName,
    #[error(transparent)]
    InvalidEvents(#[from] InvalidEventTypes),
    #[error(transparent)]
    InvalidConfiguration(#[from] InvalidPublisherConfig),
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, shared_kernel::strum::VariantNames)]
#[strum(crate = "shared_kernel::strum")]
pub enum EventPublisherError {
    #[error("Event publisher does not exist")]
    EventPublisherNotFound,
    #[error(transparent)]
    CreateEventPublisherError(#[from] CreateEventPublisherError),
    #[error(transparent)]
    UpdateEventPublisherError(#[from] UpdateEventPublisherError),
    /// An event of the command would not fit into an event of `EventSourcingDB`.
    #[error("The event publisher does not fit into an event of 64 KiB")]
    TooLarge,
}

impl EventPublisherError {
    /// The configuration refused, if it is the reason.
    fn invalid_configuration(&self) -> Option<&InvalidPublisherConfig> {
        match self {
            Self::CreateEventPublisherError(CreateEventPublisherError::InvalidConfiguration(invalid))
            | Self::UpdateEventPublisherError(UpdateEventPublisherError::InvalidConfiguration(invalid)) => {
                Some(invalid)
            }
            _ => None,
        }
    }

    /// The URL or NATS subject of a refused configuration ([`InvalidPublisherConfig::detail`]); `None` for the other
    /// refusals. It is logged only as a sensitive value.
    #[must_use]
    pub fn detail(&self) -> Option<&str> {
        self.invalid_configuration().and_then(InvalidPublisherConfig::detail)
    }

    /// The message with the URL or NATS subject of a refused configuration, as the routes answer it.
    #[must_use]
    pub fn message_with_detail(&self) -> String {
        self.invalid_configuration()
            .map_or_else(|| self.to_string(), InvalidPublisherConfig::message_with_detail)
    }
}
