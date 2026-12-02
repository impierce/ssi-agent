use crate::domain::event_publisher::command::handle::{
    create_event_publisher::CreateEventPublisherError, update_event_publisher::UpdateEventPublisherError,
};

#[cfg_attr(test, derive(PartialEq, Eq))]
#[derive(Debug, Clone, thiserror::Error, shared_kernel::strum::VariantNames)]
#[strum(crate = "shared_kernel::strum")]
pub enum EventPublisherError {
    #[error("Event publisher does not exist")]
    EventPublisherNotFound,
    #[error(transparent)]
    CreateEventPublisherError(#[from] CreateEventPublisherError),
    #[error(transparent)]
    UpdateEventPublisherError(#[from] UpdateEventPublisherError),
    /// An event of the command would not fit into an event of `EventSourcingDB`. Only the implementation on
    /// `ArchitectureKit` refuses with it.
    #[error("The event publisher does not fit into an event of 64 KiB")]
    TooLarge,
}
