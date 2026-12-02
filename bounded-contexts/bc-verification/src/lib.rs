//! The `verification` bounded context on `ArchitectureKit` and `EventSourcingDB`: the relying party of the instance. It
//! creates `SIOPv2` and `OpenID4VP` authorization requests, signs their request objects, and verifies the authorization
//! responses of wallets, an ID token or a VP token. The authorization context uses it for the `OpenID4VP` presentation
//! of an interactive authorization.
//!
//! Built next to `agent_verification`, which the application keeps running until the cut-over. Where `agent_verification`
//! behaves differently is listed in `model/verification/BEHAVIOUR-CHANGES.md`.
//!
//! # Decisions
//!
//! - **Consistency unit**: one subject per request, `/verification/authorization-request/<segment>`, where the segment
//!   is derived from the request's ID, its `state` ([`subjects::segment`]). The `state` itself stays what wallets and
//!   clients see, in the data of the events.
//! - **Event types**: `com.impierce.unicore.verification.authorization-request.<event>`, with the names of the model in
//!   kebab case. See [`event_types`].
//! - **Deciders**: creating a request decides on the request the facade built before, with the instance's DID and the
//!   configuration. Signing the request object and verifying a response happen inside their decisions, through the
//!   port [`ports::RelyingParty`], since they act on the request the decision reads, and the order of the refusals
//!   depends on them.
//! - **Existence**: a request object is signed, and a response verified, only for a created request, of the kind of the
//!   response. A creation under a `state` that has a request starts that request over.
//! - **Event schemas**: the schemas the store registers are those of the model, kept in `schemas.json`.
//! - **Read model**: [`projections`] holds it in memory, [`queries`] answers the queries of the model on it.
//! - **Facade**: [`facade::Verification`] executes the use cases of the routes and of the authorization context.

pub mod access;
pub mod error;
pub mod facade;
/// The protocol types of the requests and responses, of `agent_verification` until the cut-over.
pub use agent_verification::generic_oid4vc;
pub mod integration_events;
pub mod ports;
pub mod projections;
pub mod queries;
pub mod relying_party;
pub mod request;
mod schemas;
#[cfg(feature = "test_utils")]
pub mod test_utils;

/// A real `EventSourcingDB` for tests, shared by every bounded context on it.
#[cfg(feature = "test_utils")]
pub use eventsourcingdb::test_database;

#[cfg(test)]
mod conformance;
#[cfg(test)]
mod eventsourcingdb_tests;
#[cfg(test)]
mod size_tests;

/// The event types of the verification context. The prefix is repeated in each event; [`event_types::name_of`]
/// recovers the name of the model from a type.
pub mod event_types {
    /// The prefix of every event type of the verification context.
    pub const PREFIX: &str = "com.impierce.unicore.verification.";

    /// The aggregate and the event name of the model an event type stands for, e.g. `("authorization-request",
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

/// The subjects of the verification context: one per authorization request, below one root.
///
/// A subject names a request by a segment derived from its ID ([`segment`]), not by the ID: the ID is the request's
/// `state`, which an API client may choose, which the authorization context takes from the issuer state of an offer,
/// and which may be empty, while a segment of a subject may hold only `A-Za-z0-9_-`.
pub mod subjects {
    use architecturekit::{Subject, SubjectScheme};
    use std::sync::LazyLock;

    /// The name of the aggregate in the model, which is also the segment of its root.
    pub const AUTHORIZATION_REQUEST: &str = "authorization-request";

    pub static AUTHORIZATION_REQUESTS: LazyLock<SubjectScheme> =
        LazyLock::new(|| SubjectScheme::new("/verification/authorization-request/{segment}"));

    /// The namespace of the names [`segment`] hashes, which also versions how they are built.
    const SEGMENT_NAMESPACE: &str = "unicore/verification/subject-segment/v1";

    /// The root below which the subjects of the requests are.
    #[must_use]
    pub fn root() -> Subject {
        AUTHORIZATION_REQUESTS.root()
    }

    /// The segment that names the request `id` in its subject: [`eventsourcingdb::hashed_segment`] of
    /// [`SEGMENT_NAMESPACE`], the name of the aggregate and the ID. Every string, the empty one included, has a
    /// segment, of 36 characters, and the same ID always the same one.
    #[must_use]
    pub fn segment(id: &str) -> String {
        eventsourcingdb::hashed_segment(SEGMENT_NAMESPACE, AUTHORIZATION_REQUEST, id)
    }

    /// The subject of the request `id`.
    #[must_use]
    pub fn of(id: &str) -> Subject {
        AUTHORIZATION_REQUESTS.build(&[&segment(id)])
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// The subjects of requests recorded once stay theirs: one fixed segment per form of ID. A change of how
        /// segments are derived fails here, and needs a new [`SEGMENT_NAMESPACE`].
        #[test]
        fn a_segment_is_fixed_per_id() {
            let cases = [
                (
                    "8f14e45fceea167a5a36dedd4bea2543c4a7f1e0b2d3c4e5f60718293a4b5c6d",
                    "8fa16ef0-68a9-867c-8a32-071fd108dbe6",
                ),
                ("state-1", "ddbbdb4e-b3f2-8abd-9aa8-9d496d66c064"),
                ("", "0caaae57-abc7-8033-8379-eb244c4d3866"),
                ("offer-1", "e902adb1-5cc4-8c37-9b92-4fba12fd7860"),
                ("a/b?c=d \u{e9}", "1017266a-8469-8f31-98ce-0a269221cb43"),
                ("state-1\n", "1c891b0e-880f-8f93-8070-c6b83ac79c81"),
            ];
            let actual: Vec<_> = cases.iter().map(|(id, _)| (*id, segment(id))).collect();
            let expected: Vec<_> = cases.iter().map(|(id, golden)| (*id, (*golden).to_string())).collect();
            assert_eq!(actual, expected);
        }

        /// Whatever a caller sends as `state` has a subject: characters no segment allows, the empty string, and a
        /// value longer than a whole subject may be.
        #[test]
        fn every_state_has_a_subject() {
            let long = "a".repeat(2 * 1024 * 1024);
            for id in ["", "a/b", "urn:uuid:x", "ä ö\n\u{0}", "../..", long.as_str()] {
                let subject = of(id);
                assert!(subject.as_str().len() <= 100, "{}", subject.as_str());
                let segment = subject.as_str().rsplit('/').next().unwrap();
                assert_eq!(segment.len(), 36);
                assert!(segment.chars().all(|c| c.is_ascii_hexdigit() || c == '-'));
                assert_eq!(segment.as_bytes()[14], b'8', "a UUID of version 8");
            }
        }

        #[test]
        fn a_segment_tells_ids_apart_and_differs_from_the_authorization_context() {
            assert_ne!(segment("x"), segment("y"));
            assert_eq!(segment("x"), segment("x"));
            assert_ne!(
                segment("x"),
                eventsourcingdb::hashed_segment("unicore/authorization/subject-segment/v1", AUTHORIZATION_REQUEST, "x")
            );
            assert_eq!(
                of("state-1").as_str(),
                format!("/verification/authorization-request/{}", segment("state-1"))
            );
        }
    }
}
