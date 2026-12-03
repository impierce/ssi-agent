//! Shared kernel for the SSI Agent.
//!
//! Provides what the bounded contexts and the application share:
//!
//! - [`authorization`] — Shared authorization primitives for the commands and queries of the contexts.
//! - [`event_bus`] — The CNCF [`CloudEvent`], the [`EventFilter`] of integration events, and the port [`EventBus`] the
//!   integration event stream implements.
//! - [`integration_event`] — The [`IntegrationEvent`] contract of each context, its documentation, and
//!   [`ContextIntegrationEvents`], which turns a stored domain event into its integration event.

// Allows `#[derive(IntegrationEvent)]` (which expands to `::shared_kernel::...` paths) to be used within this crate.
extern crate self as shared_kernel;

pub mod authorization;
pub mod event_bus;
pub mod integration_event;

// Re-export commonly used items for convenience.
pub use agent_macros::IntegrationEvent;
pub use async_trait::async_trait;
pub use chrono;
pub use convert_case;
pub use event_bus::{BusEventStream, CloudEvent, EventBus, EventBusError, EventFilter, Extension};
pub use integration_event::{
    render_integration_events_groups_markdown, render_integration_events_markdown,
    render_integration_events_summary_table, ContextIntegrationEvents, IntegrationEvent, IntegrationEventFieldDoc,
    IntegrationEventGroupDoc, IntegrationEventVariantDoc,
};
pub use slug::slugify;
pub use strum;
pub use uuid::Uuid;
