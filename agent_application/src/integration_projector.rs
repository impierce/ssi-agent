use bc_identity::integration_events::{ConnectionIntegrationEvent, AGGREGATE_TYPE as CONNECTION};
use bc_issuance::integration_events::{IssuanceIntegrationEvent, CREDENTIAL, OFFER, REISSUANCE};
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
        // The issuance, identity, library and verification contexts run on EventSourcingDB: their integration events reach
        // the bus through the bridges of `issuance`, `identity`, `library` and `verification`, not from an event store of
        // `cqrs-es`.
        EventProjector::documented::<IssuanceIntegrationEvent>(OFFER),
        EventProjector::documented::<IssuanceIntegrationEvent>(CREDENTIAL),
        EventProjector::documented::<IssuanceIntegrationEvent>(REISSUANCE),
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
    use std::collections::HashMap;

    /// The issuance integration events are documented and known, and none is projected from an event store of
    /// `cqrs-es`, which holds no events of offers, credentials and reissuances since the issuance context moved to
    /// EventSourcingDB.
    #[test]
    fn issuance_events_are_documented_and_not_projected_from_the_event_store() {
        for aggregate_type in ["offer", "credential", "reissuance"] {
            let projector = core_event_projectors()
                .iter()
                .find(|projector| projector.aggregate_type() == aggregate_type)
                .expect("the issuance projectors are registered");

            assert_eq!(projector.source(), "/services/issuance");
            assert!(projector
                .docs()
                .variants
                .iter()
                .any(|variant| variant.event_type == "com.impierce.unicore.issuance.credential.issued"));
            assert_eq!(
                projector.project(
                    "offer-123",
                    1,
                    serde_json::json!({
                        "CredentialRequestVerified": { "offer_id": "offer-123", "subject_id": "did:example:holder" }
                    }),
                    HashMap::default()
                ),
                None
            );
        }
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
