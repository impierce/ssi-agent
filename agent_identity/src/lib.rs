// Aggregates
pub mod connection;
pub mod document;
pub mod profile;
pub mod service;

pub mod dns;
pub mod integration_events;
pub mod queries;
pub mod services;
pub mod state;
#[cfg(feature = "test_utils")]
pub mod test_fakes;

#[cfg(test)]
mod conformance;

pub use integration_events::ConnectionIntegrationEvent;
pub use state::identity_state;
