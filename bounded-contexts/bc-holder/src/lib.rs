//! Spike: the `holder` bounded context on `ArchitectureKit` and `EventSourcingDB`, side by side with `agent_holder`,
//! whose `cqrs-es` aggregates it replaces. It reuses the protocol types, services, signed credential type and
//! verification helpers of `agent_holder`, and owns its commands, events, state, decisions, errors and read models.
//!
//! # Decisions
//!
//! - **Consistency units**: one subject per received offer, holder credential and presentation, the three aggregates
//!   of the model. See [`subjects`].
//! - **Event types**: `com.impierce.unicore.holder.<aggregate>.<event>`, with the names of the model in kebab case,
//!   e.g. `com.impierce.unicore.holder.received-offer.credential-offer-received`. The prefix is the one of the
//!   `CloudEvents` types of the integration events (`com.impierce.unicore.issuance.offer.email_sent`); the kebab case
//!   keeps the type derivable from the model and apart from the snake case integration events. No version suffix:
//!   the first incompatible change adds `.v2` and an upcaster. See [`event_types`].
//! - **Source**: the store writes every event with one source, which the application passes in; the spike uses the
//!   public URL of the `UniCore` instance (see [`facade::Holder::start`]). The event type already names the bounded
//!   context.
//! - **External calls**: a decider calls the credential issuer and the host of a status list itself, through the
//!   services of `agent_holder`, which the function that creates the decider takes, as it would take a clock. A
//!   decider that calls the credential issuer must not decide twice, see [`facade::Holder::start`].
//! - **Errors**: [`error`] owns the errors of the deciders, with the variant names the model's invariants name.
//! - **Event data**: [`data`] owns the types in the data of the events.
//! - **Preconditions**: each command says which one it declares and why; none of them expresses an invariant of
//!   the model, which the deciders check, so that a refusal names the error the model names.
//! - **Read models**: [`projections`] holds them, [`queries`] answers the queries of the model on them, and
//!   [`answers`] turns their items into the responses of the HTTP API.
//! - **HTTP API**: [`port`] implements the port of `agent_holder` that the holder routes call, on [`facade::Holder`].

pub mod answers;
pub mod data;
pub mod error;
pub mod facade;
pub mod holder_credential;
pub mod port;
pub mod presentation;
pub mod projections;
pub mod queries;
pub mod received_offer;

/// The size limit of an event in `EventSourcingDB`, shared by every bounded context on it.
pub use eventsourcingdb::size;
pub use eventsourcingdb::IdError;

/// The ID of a received offer, holder credential or presentation (see [`eventsourcingdb::SubjectId`]): at most as long
/// as keeps every subject of the context within the 1,024 characters the database allows, less the longest prefix of
/// a subject of the context, `/holder/holder-credential/`.
pub type Id = eventsourcingdb::SubjectId<{ eventsourcingdb::id::max_len_after("/holder/holder-credential/") }>;

/// The event types of the holder context. The `Event` derive takes the type as a string literal only, so the prefix
/// is repeated in each event; [`event_types::name_of`] recovers the name of the model from a type.
pub mod event_types {
    /// The prefix of every event type of the holder context.
    pub const PREFIX: &str = "com.impierce.unicore.holder.";

    /// The aggregate and the event name of the model an event type stands for, e.g. `("received-offer",
    /// "credential-offer-received")`.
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

/// The subjects of the holder context: `/holder/<aggregate>/<ID>`, one per aggregate instance. Each projection reads
/// the tree of one aggregate.
pub mod subjects {
    use architecturekit::SubjectScheme;
    use std::sync::LazyLock;

    pub static RECEIVED_OFFERS: LazyLock<SubjectScheme> =
        LazyLock::new(|| SubjectScheme::new("/holder/received-offer/{received_offer_id}"));
    pub static HOLDER_CREDENTIALS: LazyLock<SubjectScheme> =
        LazyLock::new(|| SubjectScheme::new("/holder/holder-credential/{holder_credential_id}"));
    pub static PRESENTATIONS: LazyLock<SubjectScheme> =
        LazyLock::new(|| SubjectScheme::new("/holder/presentation/{presentation_id}"));
}

#[cfg(test)]
mod conformance;
#[cfg(test)]
mod differential;
#[cfg(all(test, feature = "docker-tests"))]
mod eventsourcingdb_tests;
/// A real `EventSourcingDB` for tests, shared by every bounded context on it.
#[cfg(feature = "test_utils")]
pub use eventsourcingdb::test_database;
