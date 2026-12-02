//! The `event-publishing` bounded context: event publishers, which forward integration events to webhooks and NATS.
//!
//! It runs on `ArchitectureKit` and `EventSourcingDB`: the publishers ([`publisher`], [`facade`], [`read_model`]), the
//! integration event stream, which replaced the event bus ([`stream`]), and the workers that deliver to the publishers
//! ([`workers`]). `domain` keeps the value types of a publisher's configuration and filter, and its refusals. What it
//! does differently from the implementation on `cqrs-es` it replaced is listed in
//! `model/event-publishing/BEHAVIOUR-CHANGES.md`.

pub mod access;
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
