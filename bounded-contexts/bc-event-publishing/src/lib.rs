//! The `event-publishing` bounded context: event publishers, which forward integration events to webhooks and NATS.
//!
//! Two implementations live here until the cut-over: the aggregate on `cqrs-es` (`domain`, `application`) and the
//! one on `ArchitectureKit` and `EventSourcingDB` ([`publisher`], [`facade`], [`read_model`]). The model's scenarios run
//! against both.

pub mod access;
pub mod application;
pub mod domain;
pub mod facade;
pub mod infrastructure;
pub mod publisher;
pub mod read_model;
mod schemas;
pub mod stream;
pub mod workers;

#[cfg(test)]
mod conformance;
#[cfg(test)]
mod eventsourcingdb_tests;
#[cfg(test)]
mod stream_tests;
