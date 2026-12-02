//! The `identity` bounded context on `ArchitectureKit` and `EventSourcingDB`, built next to `agent_identity`, which the
//! application still runs: the profile of the organisation, its DID documents, the services those documents publish,
//! and the connections to other organisations. The model in `model/identity` describes this crate; where
//! `agent_identity` behaves differently is listed in `model/identity/BEHAVIOUR-CHANGES.md`.
//!
//! # Decisions
//!
//! - **Consistency units**: one subject per aggregate instance: `/identity/profile` for the one profile,
//!   `/identity/connection/<id>`, `/identity/document/<id>` and `/identity/service/<id>`. See [`subjects`].
//! - **Event types**: `com.impierce.unicore.identity.<aggregate>.<event>`, with the names of the model in kebab case,
//!   as the other contexts on `EventSourcingDB` name their own. See [`event_types`].
//! - **Existence**: decided by the deciders from the events of the subject, with "state as read": a creation is
//!   refused on a subject that has one, and every other command on a subject that has none.
//! - **Event size**: every event is checked against the 64 KiB of an event before anything is written, and refused
//!   with the `TooLarge` refusal of its aggregate.
//! - **Event schemas**: the schemas the store registers are those of the model, kept in `schemas.json`.
//! - **Read models**: [`projections`] holds them in memory, [`queries`] answers the queries of the model on them.
//! - **Facade**: [`facade::Identity`] executes the use cases of the HTTP routes, of the start of the application and
//!   of the other contexts.

pub mod access;
pub mod configuration;
pub mod connection;
pub mod document;
pub mod error;
pub mod facade;
pub mod integration_events;
pub mod profile;
pub mod projections;
pub mod queries;
pub mod responses;
mod schemas;
pub mod service;
pub mod verification;

/// The resolution of `CNAME` records, which the verification of linked domains reports.
pub mod dns {
    pub use agent_identity::dns::*;
}

/// What reaches outside: fetching from credential issuers, resolving DIDs, validating presentations, signing.
pub mod services {
    pub use agent_identity::services::*;
}

/// Where the keys added to the `did:web` document come from.
pub mod key_source {
    pub use agent_identity::document::key_source::*;
}

/// The keys of the documents in the signing cache of the secret manager.
pub mod keys {
    pub use agent_identity::document::keys::{
        load_key, set_loaded_keys, signing_key, signing_keys_of, synchronize_subject_with, unavailability, SigningKey,
    };
}

/// The `did:web` of the public URL, and the origins of linked domains.
pub mod web {
    pub use agent_identity::document::web::*;
}

/// The values the events and read models of the context hold.
pub mod values {
    /// Of connections.
    pub mod connection {
        pub use agent_identity::connection::aggregate::*;
    }
    /// Of documents.
    pub mod document {
        pub use agent_identity::document::aggregate::*;
    }
    /// Of services.
    pub mod service {
        pub use agent_identity::service::aggregate::*;
    }
}

/// Fakes of the outside world for the tests of the identity context and of the crates that run it.
#[cfg(feature = "test_utils")]
pub mod test_fakes {
    pub use agent_identity::test_fakes::*;
}

/// The ID of the service of the linked domains, also its fragment in every published DID document.
pub const LINKED_DOMAINS_SERVICE_ID: &str = "linked-domains-service";

/// The ID of the service of the linked verifiable presentations.
pub const LINKED_VERIFIABLE_PRESENTATION_SERVICE_ID: &str = "linked-verifiable-presentation-service";

/// A real `EventSourcingDB` for tests, shared by every bounded context on it.
#[cfg(feature = "test_utils")]
pub use eventsourcingdb::test_database;
pub use eventsourcingdb::IdError;

/// The ID of a connection, document or service (see [`eventsourcingdb::SubjectId`]): at most as long as keeps every
/// subject of the context within the 1,024 characters the database allows, less the longest prefix of a subject of
/// the context, `/identity/connection/`.
pub type Id = eventsourcingdb::SubjectId<{ eventsourcingdb::id::max_len_after("/identity/connection/") }>;

/// The ID of the one profile, which `create-profile` carries and its subject does not.
pub const PROFILE_ID: &str = "PROFILE-001";

/// The event types of the identity context. The prefix is repeated in each event; [`event_types::name_of`] recovers
/// the name of the model from a type.
pub mod event_types {
    /// The prefix of every event type of the identity context.
    pub const PREFIX: &str = "com.impierce.unicore.identity.";

    /// The aggregate and the event name of the model an event type stands for, e.g. `("profile", "created")`.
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

/// The subjects of the identity context: the one profile, and one subject per connection, document and service. Each
/// projection reads the tree of one aggregate.
pub mod subjects {
    use architecturekit::{Subject, SubjectScheme};
    use std::sync::LazyLock;

    /// The subject of the one profile. Its ID, `PROFILE-001`, is fixed, so the subject names none.
    pub static PROFILE: LazyLock<Subject> = LazyLock::new(|| Subject::new("/identity/profile"));
    pub static CONNECTIONS: LazyLock<SubjectScheme> =
        LazyLock::new(|| SubjectScheme::new("/identity/connection/{connection_id}"));
    pub static DOCUMENTS: LazyLock<SubjectScheme> =
        LazyLock::new(|| SubjectScheme::new("/identity/document/{document_id}"));
    pub static SERVICES: LazyLock<SubjectScheme> =
        LazyLock::new(|| SubjectScheme::new("/identity/service/{service_id}"));
}

#[cfg(test)]
mod conformance;
#[cfg(test)]
mod eventsourcingdb_tests;
