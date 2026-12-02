//! The `key-management` bounded context on `ArchitectureKit` and `EventSourcingDB`, the only implementation of the
//! context since the cut-over: the key providers an instance is connected to, and the keys it created in them or
//! adopted from them. The private keys never leave the providers. It owns its values ([`values`], [`settings`]) and
//! the port through which it talks to key providers ([`adapter`]), which the crates `kms-aws` and `kms-stackit`
//! implement. Its routes exist only with the `kms` feature flag.
//!
//! # Decisions
//!
//! - **Consistency units**: one subject for the list of key providers, `/key-management/key-providers`, so that "one
//!   provider per type" and "unique names" are decided against every provider in one write; one subject per key,
//!   `/key-management/key/<id>`. See [`subjects`].
//! - **Event types**: `com.impierce.unicore.key-management.<aggregate>.<event>`, with the names of the model in kebab
//!   case, as the holder and library contexts name their own. See [`event_types`].
//! - **Pure deciders**: a decision depends on the state and the command alone. The calls to a key provider (create,
//!   delete, look up, list, test, sign) and the question to the identity context whether a key is in use happen in the
//!   facade, around the command.
//! - **Identity of a key**: its ID is derived from where the key is, its provider type, the location its settings
//!   name and the provider's name for the key, so that one provider key has one subject, which is its consistency
//!   boundary: two records of one provider key decide on the same subject. See [`key::key_id`].
//! - **Existence**: decided by the deciders from the events of the subject, with "state as read", so that a refusal
//!   names the error the model names and a race fails with a conflict.
//! - **Event schemas**: the schemas the store registers are those of the model, kept in `schemas.json`.
//! - **Read models**: [`projections`] holds them in memory, [`queries`] answers the queries of the model on them.
//! - **Facade**: [`facade::KeyManagement`] executes the use cases of the HTTP routes and of the identity context.

pub mod access;
pub mod adapter;
pub mod error;
pub mod facade;
pub mod key;
pub mod key_providers;
pub mod projections;
pub mod queries;
pub mod responses;
mod schemas;
pub mod settings;
#[cfg(feature = "test_utils")]
pub mod test_utils;
pub mod usage;
pub mod values;

/// A real `EventSourcingDB` for tests, shared by every bounded context on it.
#[cfg(feature = "test_utils")]
pub use eventsourcingdb::test_database;

/// The ID of a key (see [`eventsourcingdb::SubjectId`]): at most as long as keeps every subject of the context within
/// the 1,024 characters the database allows, less the longest prefix of a subject of the context,
/// `/key-management/key/`. The IDs the context derives are UUIDs.
pub type Id = eventsourcingdb::SubjectId<{ eventsourcingdb::id::max_len_after("/key-management/key/") }>;

/// The event types of the key management context. The prefix is repeated in each event; [`event_types::name_of`]
/// recovers the name of the model from a type.
pub mod event_types {
    /// The prefix of every event type of the key management context.
    pub const PREFIX: &str = "com.impierce.unicore.key-management.";

    /// The aggregate and the event name of the model an event type stands for, e.g. `("key", "created")`.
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

/// The subjects of the key management context: the one list of key providers, and one subject per key. Each
/// projection reads the tree of one aggregate.
pub mod subjects {
    use architecturekit::{Subject, SubjectScheme};
    use std::sync::LazyLock;

    /// The subject of the one list of key providers.
    pub static KEY_PROVIDERS: LazyLock<Subject> = LazyLock::new(|| Subject::new("/key-management/key-providers"));
    pub static KEYS: LazyLock<SubjectScheme> = LazyLock::new(|| SubjectScheme::new("/key-management/key/{key_id}"));
}

#[cfg(test)]
mod conformance;
#[cfg(test)]
mod eventsourcingdb_tests;
