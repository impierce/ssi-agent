use agent_issuance::{
    credential::aggregate::Credential as IssuanceCredential, offer::aggregate::Offer as IssuanceOffer,
    reissuance::aggregate::Reissuance,
};
use bc_identity::integration_events::{ConnectionIntegrationEvent, AGGREGATE_TYPE as CONNECTION};
use bc_library::integration_events::{TemplateIntegrationEvent, AGGREGATE_TYPE as TEMPLATE};
use bc_verification::integration_events::{VerificationIntegrationEvent, AGGREGATE_TYPE as AUTHORIZATION_REQUEST};
pub use shared_kernel::{EventProjector, IntegrationEventGroupDoc};
use std::sync::LazyLock;

/// Statically initialized list of integration event projectors for all core aggregates
/// that emit public integration events.
///
/// Used by persistent event sources (e.g. MongoDB Change Streams and catch-up queries)
/// to deserialize stored domain events into `cqrs_es::EventEnvelope<A>` and project them
/// into public `CloudEvent`s.
static CORE_EVENT_PROJECTORS: LazyLock<[EventProjector; 6]> = LazyLock::new(|| {
    [
        EventProjector::for_aggregate::<IssuanceOffer>(),
        EventProjector::for_aggregate::<IssuanceCredential>(),
        EventProjector::for_aggregate::<Reissuance>(),
        // The identity, library and verification contexts run on EventSourcingDB: their integration events reach the bus
        // through the bridges of `identity`, `library` and `verification`, not from an event store of `cqrs-es`.
        EventProjector::documented::<VerificationIntegrationEvent>(AUTHORIZATION_REQUEST),
        EventProjector::documented::<ConnectionIntegrationEvent>(CONNECTION),
        EventProjector::documented::<TemplateIntegrationEvent>(TEMPLATE),
    ]
});

/// Returns a slice of all registered core aggregate integration event projectors.
#[must_use]
pub fn core_event_projectors() -> &'static [EventProjector] {
    &CORE_EVENT_PROJECTORS[..]
}

/// Returns documentation metadata for all core integration event groups, derived directly from
/// [`core_event_projectors`].
#[must_use]
pub fn core_integration_event_docs() -> Vec<IntegrationEventGroupDoc> {
    shared_kernel::collect_projector_docs(core_event_projectors())
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_issuance::{credential::event::CredentialEvent, offer::event::OfferEvent};
    use shared_kernel::{cqrs_es::EventEnvelope, ProjectIntegrationEvent};
    use std::collections::HashMap;

    #[test]
    fn projects_offer_event_with_caller_metadata() {
        let event = OfferEvent::CredentialRequestVerified {
            offer_id: "offer-123".to_string(),
            subject_id: Some("did:example:holder".to_string()),
        };
        let mut metadata = HashMap::new();
        metadata.insert("timestamp".to_string(), "2026-01-15T10:30:00Z".to_string());
        metadata.insert("callerid".to_string(), "user-1".to_string());
        metadata.insert("callertype".to_string(), "user".to_string());

        let envelope = EventEnvelope {
            aggregate_id: "offer-123".to_string(),
            sequence: 1,
            payload: event,
            metadata,
        };

        let projected = IssuanceOffer::project_integration_event(&envelope).expect("expected projected event");
        assert_eq!(projected.id, "offer:offer-123:1");
        assert!(projected.time.is_some());
        assert_eq!(
            projected.event_type,
            "com.impierce.unicore.issuance.credential.request_verified"
        );
        assert_eq!(projected.source, "/services/issuance");
        assert_eq!(projected.subject.as_deref(), Some("offer-123"));
        assert_eq!(projected.extension.callerid.as_deref(), Some("user-1"));
        assert_eq!(projected.extension.callertype.as_deref(), Some("user"));
    }

    #[test]
    fn projects_credential_issued() {
        let envelope = EventEnvelope {
            aggregate_id: "cred-abc".to_string(),
            sequence: 1,
            payload: CredentialEvent::SignedCredentialCreated {
                credential_id: "cred-abc".to_string(),
                template_id: None,
                signed_credential: serde_json::json!({}),
                notification_id: None,
            },
            metadata: HashMap::default(),
        };

        let projected = IssuanceCredential::project_integration_event(&envelope).expect("expected projected event");
        assert_eq!(projected.id, "credential:cred-abc:1");
        assert_eq!(projected.event_type, "com.impierce.unicore.issuance.credential.issued");
        assert_eq!(projected.source, "/services/issuance");
        assert_eq!(projected.subject.as_deref(), Some("cred-abc"));
    }

    /// The verification integration events are documented and known, and none is projected from an event store of
    /// `cqrs-es`, which holds no request events read since the verification context moved to EventSourcingDB.
    #[test]
    fn verification_events_are_documented_and_not_projected_from_the_event_store() {
        let projector = core_event_projectors()
            .iter()
            .find(|projector| projector.aggregate_type() == "authorization_request")
            .expect("the verification projector is registered");

        assert_eq!(projector.source(), "/services/verification");
        assert!(projector
            .docs()
            .variants
            .iter()
            .any(|variant| variant.event_type == "com.impierce.unicore.verification.presentation.verified"));
        assert_eq!(
            projector.project(
                "req-123",
                2,
                serde_json::json!({
                    "SIOPv2AuthorizationResponseVerified": {
                        "id_token": "jwt",
                        "state": "state-1",
                        "validated": true
                    }
                }),
                HashMap::default()
            ),
            None
        );
    }

    /// The connection integration events are documented and known, and none is projected from an event store of
    /// `cqrs-es`, which holds no connection events read since the identity context moved to EventSourcingDB.
    #[test]
    fn connection_events_are_documented_and_not_projected_from_the_event_store() {
        let projector = core_event_projectors()
            .iter()
            .find(|projector| projector.aggregate_type() == "connection")
            .expect("the connection projector is registered");

        assert_eq!(projector.source(), "/services/connection");
        assert!(projector
            .docs()
            .variants
            .iter()
            .any(|variant| variant.event_type == "com.impierce.unicore.connection.invitation.created"));
        assert_eq!(
            projector.project(
                "conn-1",
                1,
                serde_json::json!({
                    "ConnectionAdded": {
                        "connection_id": "conn-1",
                        "display": null,
                        "url": "https://example.com/invitation",
                        "dids": [],
                        "first_interacted_at": null,
                        "last_interacted_at": null,
                        "validations": []
                    }
                }),
                HashMap::default()
            ),
            None
        );
    }

    /// The template integration events are documented and known, and none is projected from an event store of
    /// `cqrs-es`, which holds no template events since the library context moved to EventSourcingDB.
    #[test]
    fn template_events_are_documented_and_not_projected_from_the_event_store() {
        let projector = core_event_projectors()
            .iter()
            .find(|projector| projector.aggregate_type() == "template")
            .expect("the template projector is registered");

        assert_eq!(projector.source(), "/services/template");
        assert!(projector
            .docs()
            .variants
            .iter()
            .any(|variant| variant.event_type == "com.impierce.unicore.template.created"));
        assert_eq!(
            projector.project(
                "tmpl-1",
                1,
                serde_json::json!({ "TemplateCreated": { "template_id": "tmpl-1" } }),
                HashMap::default()
            ),
            None
        );
    }

    fn generated_core_integration_events_markdown() -> String {
        shared_kernel::render_integration_events_markdown(
            "Integration Events Reference",
            &core_integration_event_docs(),
        )
    }

    #[test]
    #[ignore = "writes tracked documentation files; run explicitly when updating integration events"]
    fn generate_integration_events_docs() {
        let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let docs_path = manifest_dir.join("../docs/integration-events.md");
        let latest_docs = generated_core_integration_events_markdown();
        if std::fs::read_to_string(&docs_path).ok().as_deref() != Some(latest_docs.as_str()) {
            std::fs::write(&docs_path, &latest_docs).unwrap();
        }
    }

    #[test]
    fn integration_events_docs_are_up_to_date() {
        let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let docs_path = manifest_dir.join("../docs/integration-events.md");
        let current_docs = std::fs::read_to_string(&docs_path).unwrap();
        assert_eq!(
            current_docs,
            generated_core_integration_events_markdown(),
            "docs/integration-events.md is out of date. Run `cargo test generate_integration_events_docs -- --ignored`."
        );
    }
}
