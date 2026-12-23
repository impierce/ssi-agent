//! The `library` bounded context on `ArchitectureKit` and `EventSourcingDB`, next to `agent_library`, which it is to
//! replace. It owns its commands, events, state, decisions, errors and read models, and takes the value types of
//! `agent_library` (displays, data models, expirations, origins, the template as callers see it) and its checks of
//! Open Badges 3.0 schemas.
//!
//! # Decisions
//!
//! - **Consistency units**: one subject per catalog and per template. See [`subjects`].
//! - **Event types**: `com.impierce.unicore.library.<aggregate>.<event>`, with the names of the model in kebab case,
//!   as the holder context names its own. See [`event_types`].
//! - **Pure deciders**: a decision depends on the state and the command alone. No decider reads a clock; the time of a
//!   change is the time `EventSourcingDB` stored its event at, which the projections take from the envelope.
//! - **Existence**: creating requires a subject without events; changing or deleting requires a created and not
//!   deleted aggregate. Both are decided by the deciders, so that a refusal names the error the model names, and
//!   guarded with "state as read", so that a race fails with a conflict.
//! - **Templates of a catalog**: whether the templates exist is read from their events by the facade before the
//!   command is decided, carried in the command, and guarded by a precondition on the last event of each.
//! - **Event schemas**: the schemas the store registers are those of the model, kept in `schemas.json`.
//! - **Read models**: [`projections`] holds them, [`queries`] answers the queries of the model on them.
//! - **Facade**: [`facade::Library`] executes the use cases of the HTTP handlers and of the issuance context, with
//!   authorization as the handlers do it today.

pub mod access;
pub mod catalog;
pub mod error;
pub mod facade;
pub mod projections;
pub mod queries;
mod rules;
mod schemas;
pub mod template;

pub use eventsourcingdb::IdError;

/// The ID of a catalog or template (see [`eventsourcingdb::SubjectId`]): at most as long as keeps every subject of
/// the context within the 1,024 characters the database allows, less the longest prefix of a subject of the context,
/// `/library/template/`.
pub type Id = eventsourcingdb::SubjectId<{ eventsourcingdb::id::max_len_after("/library/template/") }>;

/// The event types of the library context. The prefix is repeated in each event; [`event_types::name_of`] recovers
/// the name of the model from a type.
pub mod event_types {
    /// The prefix of every event type of the library context.
    pub const PREFIX: &str = "com.impierce.unicore.library.";

    /// The aggregate and the event name of the model an event type stands for, e.g. `("template", "title-updated")`.
    #[must_use]
    pub fn name_of(event_type: &str) -> Option<(&str, &str)> {
        event_type.strip_prefix(PREFIX)?.split_once('.')
    }

    /// The event type of an event of the model.
    #[must_use]
    pub fn of(aggregate: &str, event: &str) -> String {
        format!("{PREFIX}{aggregate}.{event}")
    }
}

/// The subjects of the library context: `/library/<aggregate>/<ID>`, one per aggregate instance. Each projection reads
/// the tree of one aggregate.
pub mod subjects {
    use architecturekit::SubjectScheme;
    use std::sync::LazyLock;

    pub static CATALOGS: LazyLock<SubjectScheme> =
        LazyLock::new(|| SubjectScheme::new("/library/catalog/{catalog_id}"));
    pub static TEMPLATES: LazyLock<SubjectScheme> =
        LazyLock::new(|| SubjectScheme::new("/library/template/{template_id}"));
}

#[cfg(test)]
mod conformance;
#[cfg(test)]
mod differential;
#[cfg(all(test, feature = "docker-tests"))]
mod eventsourcingdb_tests;
