use agent_store::event_verification::RawStoredEvent;
pub use agent_store::event_verification::{EventVerificationError, EventVerificationReport, EventVerifier};
use std::sync::LazyLock;

/// Statically initialized list of event verifiers for all core aggregates.
///
/// Used during application startup by persistent event stores (e.g. PostgreSQL, MongoDB)
/// to verify that all historical persisted events can still be deserialized into current domain
/// event definitions before the application transitions to the ready state.
static CORE_EVENT_VERIFIERS: LazyLock<[EventVerifier; 24]> = LazyLock::new(|| {
    [
        EventVerifier::new("access_token", retired),
        EventVerifier::new("authorization_code", retired),
        EventVerifier::new("client", retired),
        EventVerifier::new("oauth2_authorization_request", retired),
        EventVerifier::new("connection", retired),
        EventVerifier::new("document", retired),
        EventVerifier::new("profile", retired),
        EventVerifier::new("service", retired),
        EventVerifier::new("template", retired),
        EventVerifier::new("catalog", retired),
        EventVerifier::new("server_config", retired),
        EventVerifier::new("credential", retired),
        EventVerifier::new("reissuance", retired),
        EventVerifier::new("offer", retired),
        EventVerifier::new("public_offer", retired),
        EventVerifier::new("nonce", retired),
        EventVerifier::new("status_list", retired),
        EventVerifier::new("holder_credential", retired),
        EventVerifier::new("presentation", retired),
        EventVerifier::new("received_offer", retired),
        EventVerifier::new("authorization_request", retired),
        EventVerifier::new("event_publisher", retired),
        EventVerifier::new("key_providers", retired),
        EventVerifier::new("key", retired),
    ]
});

/// Accepts an event of an aggregate type no context reads any more: the events of the `cqrs-es` implementations of the
/// holder context (`holder_credential`, `presentation`, `received_offer`), of the library context (`template`,
/// `catalog`), of the key management context (`key_providers`, `key`), of the identity context (`connection`,
/// `document`, `profile`, `service`), of the authorization context (`access_token`, `authorization_code`, `client`,
/// `oauth2_authorization_request`), of the verification context (`authorization_request`), of the issuance context
/// (`server_config`, `credential`, `reissuance`, `offer`, `public_offer`, `nonce`, `status_list`) and of the event
/// publishing context (`event_publisher`), which stay in an event
/// store written before the context moved to EventSourcingDB. They are neither read nor carried over, so they cannot be
/// incompatible, and an event store that holds them still becomes ready.
fn retired(_: &RawStoredEvent) -> Result<(), String> {
    Ok(())
}

/// Returns a slice of all registered core aggregate event verifiers.
pub fn core_event_verifiers() -> &'static [EventVerifier] {
    &CORE_EVENT_VERIFIERS[..]
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_store::event_verification::verify_events_with;

    /// The events of `agent_issuance`, left in an event store, are accepted unread, whatever their payload.
    #[test]
    fn retired_issuance_events_are_accepted_unread() {
        let report = verify_events_with(
            [
                ("server_config", "ServerMetadataInitialized"),
                ("credential", "UnsignedCredentialCreated"),
                ("reissuance", "ReissuanceCreated"),
                ("offer", "CredentialOfferCreated"),
                ("public_offer", "PublicOfferCreated"),
                ("nonce", "NonceGenerated"),
                ("status_list", "StatusListCreated"),
            ]
            .map(|(aggregate_type, event_type)| RawStoredEvent {
                aggregate_type: aggregate_type.to_string(),
                aggregate_id: "example-id".to_string(),
                sequence: 1,
                event_type: event_type.to_string(),
                event_version: "1".to_string(),
                payload: serde_json::json!({ event_type: { "unknown": true } }),
            }),
            core_event_verifiers(),
        );

        assert_eq!(report.checked, 7);
        assert!(report.is_compatible(), "{:?}", report.incompatible);
    }

    /// The events of the event publishers of `bc-event-publishing` on `cqrs-es`, left in an event store, are accepted
    /// unread, whatever their payload.
    #[test]
    fn retired_event_publisher_events_are_accepted_unread() {
        let report = verify_events_with(
            [RawStoredEvent {
                aggregate_type: "event_publisher".to_string(),
                aggregate_id: "example-id".to_string(),
                sequence: 1,
                event_type: "event-publisher-created".to_string(),
                event_version: "1".to_string(),
                payload: serde_json::json!({ "type": "event-publisher-created", "unknown": true }),
            }],
            core_event_verifiers(),
        );

        assert_eq!(report.checked, 1);
        assert!(report.is_compatible(), "{:?}", report.incompatible);
    }

    #[test]
    fn retired_key_events_are_accepted_unread() {
        let report = verify_events_with(
            [RawStoredEvent {
                aggregate_type: "key".to_string(),
                aggregate_id: "key-id".to_string(),
                sequence: 1,
                event_type: "KeyCreated".to_string(),
                event_version: "1".to_string(),
                payload: serde_json::json!({
                    "KeyCreated": {
                        "reference": {
                            "provider_type": "aws_kms_ambient",
                            "provider_key_id": "arn:aws:kms:eu-central-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab",
                            "label": "issuer",
                            "algorithm": "ES256",
                            "public_key": {
                                "kty": "EC",
                                "crv": "P-256",
                                "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
                                "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"
                            }
                        }
                    }
                }),
            }],
            core_event_verifiers(),
        );

        assert!(report.is_compatible(), "{:?}", report.incompatible);
    }

    /// The events of `agent_authorization` are retired: accepted unread, also in a form no current type reads.
    #[test]
    fn retired_authorization_events_are_accepted_unread() {
        let events = [
            ("access_token", "AccessTokenIssued"),
            ("authorization_code", "AuthorizationCodeCreated"),
            ("client", "ClientRegistered"),
            ("oauth2_authorization_request", "OAuth2AuthorizationRequestCreated"),
        ]
        .map(|(aggregate_type, event_type)| RawStoredEvent {
            aggregate_type: aggregate_type.to_string(),
            aggregate_id: "example-id".to_string(),
            sequence: 1,
            event_type: event_type.to_string(),
            event_version: "1".to_string(),
            payload: serde_json::json!({ event_type: { "unknown": true } }),
        });

        let report = verify_events_with(events, core_event_verifiers());

        assert!(report.is_compatible(), "{:?}", report.incompatible);
    }

    /// The verification context's events of its `cqrs-es` implementation, left in an event store, are accepted unread,
    /// whatever their payload.
    #[test]
    fn retired_verification_events_are_accepted_unread() {
        let events = [
            "AuthorizationRequestCreated",
            "FormUrlEncodedAuthorizationRequestCreated",
            "AuthorizationRequestObjectSigned",
            "SIOPv2AuthorizationResponseVerified",
            "OID4VPAuthorizationResponseVerified",
        ]
        .map(|event_type| RawStoredEvent {
            aggregate_type: "authorization_request".to_string(),
            aggregate_id: "example-state".to_string(),
            sequence: 1,
            event_type: event_type.to_string(),
            event_version: "1".to_string(),
            payload: serde_json::json!({ event_type: { "unknown": true } }),
        });

        let report = verify_events_with(events, core_event_verifiers());

        assert_eq!(report.checked, 5);
        assert!(report.is_compatible(), "{:?}", report.incompatible);
    }

    /// The first verifier of an aggregate type is the one used, so a verifier typed like another, a retired one
    /// included, would be shadowed without notice.
    #[test]
    fn no_aggregate_type_has_two_verifiers() {
        let mut seen = std::collections::BTreeSet::new();
        for verifier in core_event_verifiers() {
            assert!(
                seen.insert(verifier.aggregate_type()),
                "`{}` has two verifiers",
                verifier.aggregate_type()
            );
        }
        assert!(seen.is_superset(&["holder_credential", "presentation", "received_offer"].into()));
    }

    /// The holder's events of its `cqrs-es` implementation, left in an event store, are accepted unread, whatever
    /// their payload.
    #[test]
    fn retired_holder_events_are_accepted_unread() {
        let report = verify_events_with(
            ["holder_credential", "presentation", "received_offer"].map(|aggregate_type| RawStoredEvent {
                aggregate_type: aggregate_type.to_string(),
                aggregate_id: "id".to_string(),
                sequence: 1,
                event_type: "Retired".to_string(),
                event_version: "1".to_string(),
                payload: serde_json::json!({ "no longer": "read" }),
            }),
            core_event_verifiers(),
        );

        assert_eq!(report.checked, 3);
        assert!(report.is_compatible(), "{:?}", report.incompatible);
    }

    /// The identity's events of its `cqrs-es` implementation, left in an event store, are accepted unread, whatever
    /// their payload.
    #[test]
    fn retired_identity_events_are_accepted_unread() {
        let report = verify_events_with(
            ["connection", "document", "profile", "service"].map(|aggregate_type| RawStoredEvent {
                aggregate_type: aggregate_type.to_string(),
                aggregate_id: "id".to_string(),
                sequence: 1,
                event_type: "Retired".to_string(),
                event_version: "1".to_string(),
                payload: serde_json::json!({ "no longer": "read" }),
            }),
            core_event_verifiers(),
        );

        assert_eq!(report.checked, 4);
        assert!(report.is_compatible(), "{:?}", report.incompatible);
    }

    /// The library's events of its `cqrs-es` implementation, left in an event store, are accepted unread, whatever
    /// their payload.
    #[test]
    fn retired_library_events_are_accepted_unread() {
        let report = verify_events_with(
            ["template", "catalog"].map(|aggregate_type| RawStoredEvent {
                aggregate_type: aggregate_type.to_string(),
                aggregate_id: "id".to_string(),
                sequence: 1,
                event_type: "Retired".to_string(),
                event_version: "1".to_string(),
                payload: serde_json::json!({ "no longer": "read" }),
            }),
            core_event_verifiers(),
        );

        assert_eq!(report.checked, 2);
        assert!(report.is_compatible(), "{:?}", report.incompatible);
    }
}
