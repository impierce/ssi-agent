//! The `issuance` bounded context on `ArchitectureKit` and `EventSourcingDB`: the `OpenID4VCI` credential issuer of the
//! instance. This crate grows next to `agent_issuance`, which the application still runs, one aggregate after the
//! other (`model/MIGRATION.md`, step 2): the nonces, status lists, public offers, reissuances, the server config, the
//! credentials and the offers. What it does differently from `agent_issuance` is listed in `model/issuance/BEHAVIOUR-CHANGES.md`.
//!
//! # Decisions
//!
//! - **Consistency units**: one subject per aggregate instance, `/issuance/<aggregate>/<segment>`. IDs that a caller
//!   chooses or a wallet presents (a nonce, the ID of an offer or of the offer of a public offer) become a segment through
//!   [`subjects::segment`]; the UUIDs the context generates (status lists, reissuances, credentials) and the static ID of the server
//!   config are segments as they are. The events carry the real IDs.
//! - **Event types**: `com.impierce.unicore.issuance.<aggregate>.<event>`, with the names of the model in kebab case.
//!   See [`event_types`].
//! - **Deciders**: pure functions of the state and the command, with the services of [`services::Services`] (clock,
//!   ID source, randomness) and what the facade gathered before them; every event is checked against the size limit
//!   before it is written.
//! - **Existence**: decided by the deciders from the events of the subject, with "state as read".
//! - **Event schemas**: the schemas the store registers are those of the model, kept in `schemas.json`.
//! - **Read models**: [`projections`] holds those of the queries that list or look up by something other than the
//!   subject; the other queries are answered from the state of the subject ([`queries`]).
//! - **Facade**: [`facade::Issuance`] executes the use cases.

pub mod access;
pub mod access_token;
pub mod credential;
pub mod credential_configurations;
pub mod error;
pub mod facade;
pub mod flows;
pub mod integration_events;
pub mod nonce;
pub mod offer;
pub mod openapi;
pub mod projections;
pub mod public_offer;
pub mod queries;
pub mod reissuance;
mod schemas;
pub mod server_config;
pub mod services;
pub mod signing;
pub mod status_list;
pub mod template_reaction;
pub mod templates;
#[cfg(feature = "test_utils")]
pub mod test_utils;

/// A real `EventSourcingDB` for tests, shared by every bounded context on it.
#[cfg(feature = "test_utils")]
pub use eventsourcingdb::test_database;

#[cfg(test)]
mod conformance;
#[cfg(test)]
mod conformance_credential;
#[cfg(test)]
mod conformance_offer;
#[cfg(test)]
mod eventsourcingdb_tests;
#[cfg(test)]
mod flows_tests;
#[cfg(test)]
mod size_tests;
#[cfg(test)]
mod template_reaction_tests;

/// The event types of the issuance context. The prefix is repeated in each event; [`event_types::name_of`] recovers
/// the name of the model from a type.
pub mod event_types {
    /// The prefix of every event type of the issuance context.
    pub const PREFIX: &str = "com.impierce.unicore.issuance.";

    /// The aggregate and the event name of the model an event type stands for, e.g. `("nonce", "generated")`.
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

/// The subjects of the issuance context: one per aggregate instance, below one root per aggregate. Each projection
/// reads the tree of one aggregate.
pub mod subjects {
    use architecturekit::{Subject, SubjectScheme};
    use eventsourcingdb::id::max_len_after;
    use std::sync::LazyLock;

    /// The aggregates of the context, each with the root of its subjects.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum Aggregate {
        Nonce,
        StatusList,
        PublicOffer,
        Reissuance,
        ServerConfig,
        Credential,
        Offer,
    }

    impl Aggregate {
        /// The name of the aggregate in the model, which is also the segment of its root.
        #[must_use]
        pub const fn name(self) -> &'static str {
            match self {
                Self::Nonce => "nonce",
                Self::StatusList => "status-list",
                Self::PublicOffer => "public-offer",
                Self::Reissuance => "reissuance",
                Self::ServerConfig => "server-config",
                Self::Credential => "credential",
                Self::Offer => "offer",
            }
        }

        fn scheme(self) -> &'static SubjectScheme {
            match self {
                Self::Nonce => &NONCES,
                Self::StatusList => &STATUS_LISTS,
                Self::PublicOffer => &PUBLIC_OFFERS,
                Self::Reissuance => &REISSUANCES,
                Self::ServerConfig => &SERVER_CONFIGS,
                Self::Credential => &CREDENTIALS,
                Self::Offer => &OFFERS,
            }
        }

        /// The root below which the subjects of the aggregate are.
        #[must_use]
        pub fn root(self) -> Subject {
            self.scheme().root()
        }
    }

    pub static NONCES: LazyLock<SubjectScheme> = LazyLock::new(|| SubjectScheme::new("/issuance/nonce/{segment}"));
    pub static STATUS_LISTS: LazyLock<SubjectScheme> =
        LazyLock::new(|| SubjectScheme::new("/issuance/status-list/{id}"));
    pub static PUBLIC_OFFERS: LazyLock<SubjectScheme> =
        LazyLock::new(|| SubjectScheme::new("/issuance/public-offer/{segment}"));
    pub static REISSUANCES: LazyLock<SubjectScheme> = LazyLock::new(|| SubjectScheme::new("/issuance/reissuance/{id}"));
    pub static SERVER_CONFIGS: LazyLock<SubjectScheme> =
        LazyLock::new(|| SubjectScheme::new("/issuance/server-config/{id}"));

    pub static CREDENTIALS: LazyLock<SubjectScheme> = LazyLock::new(|| SubjectScheme::new("/issuance/credential/{id}"));
    pub static OFFERS: LazyLock<SubjectScheme> = LazyLock::new(|| SubjectScheme::new("/issuance/offer/{segment}"));

    /// The ID of a status list: a UUID the index allocation generates, a segment of a subject as it is.
    pub type StatusListId = eventsourcingdb::SubjectId<{ max_len_after("/issuance/status-list/") }>;
    /// The ID of a reissuance: a UUID the route generates, a segment of a subject as it is.
    pub type ReissuanceId = eventsourcingdb::SubjectId<{ max_len_after("/issuance/reissuance/") }>;

    /// The ID of a credential: a UUID the routes and the reissuance generate, a segment of a subject as it is.
    pub type CredentialId = eventsourcingdb::SubjectId<{ max_len_after("/issuance/credential/") }>;

    /// The namespace of the names [`segment`] hashes, which also versions how they are built.
    const SEGMENT_NAMESPACE: &str = "unicore/issuance/subject-segment/v1";

    /// The segment that names the instance `id` of `aggregate` in its subject, for IDs a caller chooses or a wallet
    /// presents: [`eventsourcingdb::hashed_segment`] of [`SEGMENT_NAMESPACE`], the name of the aggregate and the ID.
    /// Every string, the empty one included, has a segment, of 36 characters, and the same ID always the same one.
    #[must_use]
    pub fn segment(aggregate: Aggregate, id: &str) -> String {
        eventsourcingdb::hashed_segment(SEGMENT_NAMESPACE, aggregate.name(), id)
    }

    /// The subject of the nonce `c_nonce`.
    #[must_use]
    pub fn nonce(c_nonce: &str) -> Subject {
        NONCES.build(&[&segment(Aggregate::Nonce, c_nonce)])
    }

    /// The subject of the public offer of the offer `offer_id`.
    #[must_use]
    pub fn public_offer(offer_id: &str) -> Subject {
        PUBLIC_OFFERS.build(&[&segment(Aggregate::PublicOffer, offer_id)])
    }

    /// The subject of the status list `id`.
    #[must_use]
    pub fn status_list(id: &StatusListId) -> Subject {
        STATUS_LISTS.build(&[id.as_str()])
    }

    /// The subject of the reissuance `id`.
    #[must_use]
    pub fn reissuance(id: &ReissuanceId) -> Subject {
        REISSUANCES.build(&[id.as_str()])
    }

    /// The subject of the credential `id`.
    #[must_use]
    pub fn credential(id: &CredentialId) -> Subject {
        CREDENTIALS.build(&[id.as_str()])
    }

    /// The subject of the offer `offer_id`, which the API client chooses or the routes generate.
    #[must_use]
    pub fn offer(offer_id: &str) -> Subject {
        OFFERS.build(&[&segment(Aggregate::Offer, offer_id)])
    }

    /// The ID of the one server config of the instance.
    pub const SERVER_CONFIG_ID: &str = "SERVER-CONFIG-001";

    /// The subject of the server config.
    #[must_use]
    pub fn server_config() -> Subject {
        SERVER_CONFIGS.build(&[SERVER_CONFIG_ID])
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// The subjects of instances recorded once stay theirs: one fixed segment per aggregate and form of ID. A
        /// change of how segments are derived fails here, and needs a new [`SEGMENT_NAMESPACE`]. The values were
        /// computed independently of this crate, from the construction of RFC 9562 for name-based UUIDs of SHA-256.
        #[test]
        fn a_segment_is_fixed_per_aggregate_and_id() {
            let cases = [
                (
                    Aggregate::Nonce,
                    "example-nonce",
                    "4360ac8a-2309-80c4-83d7-77cd78b3cde9",
                ),
                (
                    Aggregate::Nonce,
                    "6f1ed002ab5595859014ebf0951522d9c6e5d3de9e9bb2b0a0f9dc0c1f3e3b39",
                    "dbde6ae0-4925-8d7e-8292-513d8c95b9aa",
                ),
                (Aggregate::Nonce, "", "3accd23b-7d93-8988-ac86-b5b7ad3d4c87"),
                (
                    Aggregate::PublicOffer,
                    "offer-1",
                    "094ab880-02e8-807e-87d4-46f4ac674292",
                ),
                (Aggregate::Offer, "offer-1", "d3842b06-fa23-854b-9911-28f86166b222"),
                (
                    Aggregate::Offer,
                    "a/b?c=d \u{e9}",
                    "ddd34a2f-403f-81cb-84aa-76647418a9d3",
                ),
                (
                    Aggregate::PublicOffer,
                    "a/b?c=d \u{e9}",
                    "86c38319-8a14-8d7e-8c34-8fa260669663",
                ),
            ];
            let actual: Vec<_> = cases
                .iter()
                .map(|(aggregate, id, _)| (aggregate.name(), *id, segment(*aggregate, id)))
                .collect();
            let expected: Vec<_> = cases
                .iter()
                .map(|(aggregate, id, segment)| (aggregate.name(), *id, (*segment).to_string()))
                .collect();
            assert_eq!(actual, expected);
        }

        /// Whatever a wallet or an API client sends as a nonce or offer ID has a subject: characters no segment
        /// allows, the empty string, and a value longer than a whole subject may be.
        #[test]
        fn every_string_has_a_subject() {
            let long = "a".repeat(2 * 1024 * 1024);
            for id in ["", "a/b", "public_offer:offer-1", "ä ö\n\u{0}", "../..", long.as_str()] {
                for subject in [nonce(id), public_offer(id), offer(id)] {
                    assert!(subject.as_str().len() <= 100, "{}", subject.as_str());
                    let segment = subject.as_str().rsplit('/').next().unwrap();
                    assert_eq!(segment.len(), 36);
                    assert!(segment.chars().all(|c| c.is_ascii_hexdigit() || c == '-'));
                    assert_eq!(uuid::Uuid::parse_str(segment).unwrap().get_version_num(), 8);
                }
            }
        }

        #[test]
        fn a_segment_tells_aggregates_and_ids_apart_and_generated_ids_stay_as_they_are() {
            assert_ne!(segment(Aggregate::Nonce, "x"), segment(Aggregate::PublicOffer, "x"));
            assert_ne!(segment(Aggregate::Nonce, "x"), segment(Aggregate::Nonce, "y"));
            assert_eq!(
                nonce("x").as_str(),
                format!("/issuance/nonce/{}", segment(Aggregate::Nonce, "x"))
            );
            let id = StatusListId::new("0b6f2d39-0b4a-4d6e-9d2f-6d3c1f0e2a11").unwrap();
            assert_eq!(
                status_list(&id).as_str(),
                "/issuance/status-list/0b6f2d39-0b4a-4d6e-9d2f-6d3c1f0e2a11"
            );
            assert_eq!(server_config().as_str(), "/issuance/server-config/SERVER-CONFIG-001");
        }
    }
}
