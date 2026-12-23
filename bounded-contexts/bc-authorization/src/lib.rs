//! The `authorization` bounded context on `ArchitectureKit` and `EventSourcingDB`: the OAuth 2.0 authorization server
//! of the instance's credential issuer. It registers clients, takes pushed and interactive authorization requests,
//! records the end-user's consent or a verified `OpenID4VP` presentation, issues authorization codes and redeems them,
//! and issues the access tokens with which wallets request credentials, also for the pre-authorized codes of the
//! issuance context.
//!
//! # Decisions
//!
//! - **Consistency units**: one subject per aggregate instance, `/authorization/<aggregate>/<segment>`, where the
//!   segment is derived from the ID of the instance ([`subjects::segment`]). The IDs themselves (a client ID, the
//!   `urn:uuid:` ID of a request, the code value, the `jti` of a token) stay what clients see, and are the data of the
//!   events.
//! - **Event types**: `com.impierce.unicore.authorization.<aggregate>.<event>`, with the names of the model in kebab
//!   case. See [`event_types`].
//! - **Deciders**: a decision depends on the state and the command, and on what the facade gathered before it: the
//!   time, the `OpenID4VP` request of the verification context, the offers of the issuance context, the signed token.
//!   Only the verification of an `OpenID4VP` response happens inside a decision (`submit-openid4vp-response`), since the
//!   order of its refusals depends on it.
//! - **Existence**: decided by the deciders from the events of the subject, with "state as read": each aggregate is
//!   created once, and no command acts on an instance never created.
//! - **Event schemas**: the schemas the store registers are those of the model, kept in `schemas.json`.
//! - **Read models**: [`projections`] holds them in memory, [`queries`] answers the queries of the model on them.
//! - **Facade**: [`facade::Authorization`] executes the use cases of the routes under `/auth` and the start of the
//!   application.

pub mod access;
pub mod client;
pub mod code;
pub mod error;
pub mod facade;
pub mod failures;
pub mod ports;
pub mod projections;
pub mod queries;
pub mod request;
mod schemas;
pub mod signing;
#[cfg(feature = "test_utils")]
pub mod test_utils;
pub mod token;
pub mod values;

/// A real `EventSourcingDB` for tests, shared by every bounded context on it.
#[cfg(feature = "test_utils")]
pub use eventsourcingdb::test_database;

/// The event types of the authorization context. The prefix is repeated in each event; [`event_types::name_of`]
/// recovers the name of the model from a type.
pub mod event_types {
    /// The prefix of every event type of the authorization context.
    pub const PREFIX: &str = "com.impierce.unicore.authorization.";

    /// The aggregate and the event name of the model an event type stands for, e.g. `("authorization-code",
    /// "created")`.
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

/// The subjects of the authorization context: one per aggregate instance, below one root per aggregate. Each
/// projection reads the tree of one aggregate.
///
/// A subject names an instance by a segment derived from its ID ([`segment`]), not by the ID: the IDs are chosen by
/// clients or are values a client presents (a request URI, an authorization code), may hold any character, and a
/// segment of a subject may hold only `A-Za-z0-9_-`.
pub mod subjects {
    use architecturekit::{Subject, SubjectScheme};
    use sha2::{Digest as _, Sha256};
    use std::sync::LazyLock;

    /// The aggregates of the context, each with the root of its subjects.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum Aggregate {
        Client,
        OAuth2AuthorizationRequest,
        AuthorizationCode,
        AccessToken,
    }

    impl Aggregate {
        /// The name of the aggregate in the model, which is also the segment of its root.
        #[must_use]
        pub const fn name(self) -> &'static str {
            match self {
                Self::Client => "client",
                Self::OAuth2AuthorizationRequest => "oauth2-authorization-request",
                Self::AuthorizationCode => "authorization-code",
                Self::AccessToken => "access-token",
            }
        }

        fn scheme(self) -> &'static SubjectScheme {
            match self {
                Self::Client => &CLIENTS,
                Self::OAuth2AuthorizationRequest => &REQUESTS,
                Self::AuthorizationCode => &CODES,
                Self::AccessToken => &TOKENS,
            }
        }

        /// The root below which the subjects of the aggregate are.
        #[must_use]
        pub fn root(self) -> Subject {
            self.scheme().root()
        }
    }

    pub static CLIENTS: LazyLock<SubjectScheme> =
        LazyLock::new(|| SubjectScheme::new("/authorization/client/{segment}"));
    pub static REQUESTS: LazyLock<SubjectScheme> =
        LazyLock::new(|| SubjectScheme::new("/authorization/oauth2-authorization-request/{segment}"));
    pub static CODES: LazyLock<SubjectScheme> =
        LazyLock::new(|| SubjectScheme::new("/authorization/authorization-code/{segment}"));
    pub static TOKENS: LazyLock<SubjectScheme> =
        LazyLock::new(|| SubjectScheme::new("/authorization/access-token/{segment}"));

    /// The namespace of the names [`segment`] hashes, which also versions how they are built.
    const SEGMENT_NAMESPACE: &str = "unicore/authorization/subject-segment/v1";

    /// The segment that names the instance `id` of `aggregate` in its subject: a name-based UUID (version 8, from
    /// SHA-256, as RFC 9562 describes it) of [`SEGMENT_NAMESPACE`], the name of the aggregate and the ID, each hashed
    /// after its length in bytes (eight bytes, big-endian). Every string, the empty one included, has a segment, of 36
    /// characters, and the same ID always the same one.
    #[must_use]
    pub fn segment(aggregate: Aggregate, id: &str) -> String {
        let mut hasher = Sha256::new();
        for part in [SEGMENT_NAMESPACE, aggregate.name(), id] {
            hasher.update((part.len() as u64).to_be_bytes());
            hasher.update(part.as_bytes());
        }
        let digest = hasher.finalize();
        let mut bytes = [0_u8; 16];
        bytes.copy_from_slice(&digest[..16]);
        uuid::Builder::from_custom_bytes(bytes).into_uuid().to_string()
    }

    /// The subject of the instance `id` of `aggregate`.
    #[must_use]
    pub fn of(aggregate: Aggregate, id: &str) -> Subject {
        aggregate.scheme().build(&[&segment(aggregate, id)])
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// The subjects of instances recorded once stay theirs: one fixed segment per aggregate and form of ID. A
        /// change of how segments are derived fails here, and needs a new [`SEGMENT_NAMESPACE`].
        #[test]
        fn a_segment_is_fixed_per_aggregate_and_id() {
            let cases = [
                (Aggregate::Client, "unime", "c2bd6798-4a09-8ace-b2a7-c30251968ee4"),
                (
                    Aggregate::OAuth2AuthorizationRequest,
                    "urn:uuid:3f2c1d6e-8a4b-4c3d-9e2f-1a2b3c4d5e6f",
                    "4e23d81e-551d-85a6-ad84-7449246e60e1",
                ),
                (
                    Aggregate::AuthorizationCode,
                    "example-authorization-code",
                    "1aad2b81-f0fd-86f0-8f69-56e985f4520d",
                ),
                (
                    Aggregate::AccessToken,
                    "example-access-token-id",
                    "a9d3fa5a-1677-83b7-9c10-b62d3356581f",
                ),
                (Aggregate::AuthorizationCode, "", "cc93d894-48e2-8aff-b677-8d231db65753"),
                (
                    Aggregate::AuthorizationCode,
                    "a/b?c=d \u{e9}",
                    "90e64baf-1433-8be2-8605-2a601318e202",
                ),
                (
                    Aggregate::OAuth2AuthorizationRequest,
                    "urn:uuid:3f2c1d6e-8a4b-4c3d-9e2f-1a2b3c4d5e6f\n",
                    "71974d08-ac66-8fcc-a416-2bc64cb42837",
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

        /// Whatever a caller sends where an ID is expected has a subject: characters no segment allows, the empty
        /// string, and a value longer than a whole subject may be.
        #[test]
        fn every_string_has_a_subject() {
            let long = "a".repeat(2 * 1024 * 1024);
            for id in ["", "a/b", "urn:uuid:x", "ä ö\n\u{0}", "../..", long.as_str()] {
                for aggregate in [
                    Aggregate::Client,
                    Aggregate::OAuth2AuthorizationRequest,
                    Aggregate::AuthorizationCode,
                    Aggregate::AccessToken,
                ] {
                    let subject = of(aggregate, id);
                    assert!(subject.as_str().len() <= 100, "{}", subject.as_str());
                    let segment = subject.as_str().rsplit('/').next().unwrap();
                    assert_eq!(segment.len(), 36);
                    assert!(segment.chars().all(|c| c.is_ascii_hexdigit() || c == '-'));
                    assert_eq!(uuid::Uuid::parse_str(segment).unwrap().get_version_num(), 8);
                }
            }
        }

        #[test]
        fn a_segment_tells_aggregates_ids_and_parts_apart() {
            assert_ne!(
                segment(Aggregate::AuthorizationCode, "x"),
                segment(Aggregate::AccessToken, "x")
            );
            assert_ne!(
                segment(Aggregate::AuthorizationCode, "x"),
                segment(Aggregate::AuthorizationCode, "y")
            );
            assert_eq!(
                segment(Aggregate::AuthorizationCode, "x"),
                segment(Aggregate::AuthorizationCode, "x")
            );
            assert_eq!(
                of(Aggregate::Client, "unime").as_str(),
                format!("/authorization/client/{}", segment(Aggregate::Client, "unime"))
            );
        }
    }
}

#[cfg(test)]
mod conformance;
#[cfg(test)]
mod eventsourcingdb_tests;
