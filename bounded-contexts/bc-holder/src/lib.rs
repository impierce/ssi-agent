//! Spike: the `holder` bounded context on `ArchitectureKit` and `EventSourcingDB`, side by side with `agent_holder`,
//! whose `cqrs-es` aggregates it replaces. It reuses the protocol types, services, error enums and verification
//! helpers of `agent_holder` and rewrites only what `cqrs-es` shaped: commands, events, state and the decisions.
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
//! - **External calls**: a decider calls the credential issuer itself, through [`Dependencies`], which the
//!   decider's closure captures. `ArchitectureKit` hands a decider only the command and the state. Deciders with
//!   external calls must not be retried on a conflict, see [`Dependencies`].
//! - **Errors**: the error enums of `agent_holder` are the errors of the deciders, wrapped in [`Refusal`] so that
//!   they can name their [`architecturekit::Category`].
//! - **Preconditions**: each command says which one it declares and why; none of them expresses an invariant of
//!   the model, which the deciders check, so that a refusal names the error the model names.

pub mod dependencies;
pub mod error;
pub mod facade;
pub mod holder_credential;
pub mod id;
pub mod presentation;
pub mod projections;
pub mod received_offer;
pub mod schema;

pub use dependencies::Dependencies;
pub use error::Refusal;
pub use id::Id;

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

/// The subjects of the holder context: `/holder/<aggregate>/<ID>`, one per aggregate instance, under `/holder` so
/// that a projection can read the whole context recursively.
pub mod subjects {
    use architecturekit::SubjectScheme;
    use std::sync::LazyLock;

    pub const ROOT: &str = "/holder";

    pub static RECEIVED_OFFERS: LazyLock<SubjectScheme> =
        LazyLock::new(|| SubjectScheme::new("/holder/received-offer/{received_offer_id}"));
    pub static HOLDER_CREDENTIALS: LazyLock<SubjectScheme> =
        LazyLock::new(|| SubjectScheme::new("/holder/holder-credential/{holder_credential_id}"));
    pub static PRESENTATIONS: LazyLock<SubjectScheme> =
        LazyLock::new(|| SubjectScheme::new("/holder/presentation/{presentation_id}"));
}

#[cfg(test)]
mod conformance;
#[cfg(all(test, feature = "docker-tests"))]
mod eventsourcingdb_tests;
