//! The integration events of the core contexts: each context's pure function from a stored domain event to its
//! integration event, and the list of its types, for the integration event stream, the filters of the event
//! publishers, and `docs/integration-events.md`.
//!
//! The holder, key management, authorization and event publishing contexts publish no integration events.

pub use shared_kernel::{ContextIntegrationEvents, IntegrationEventGroupDoc};

/// The contexts whose domain events have integration events, in the order `docs/integration-events.md` lists them.
const CORE_INTEGRATION_EVENTS: [ContextIntegrationEvents; 4] = [
    bc_issuance::integration_events::INTEGRATION_EVENTS,
    bc_verification::integration_events::INTEGRATION_EVENTS,
    bc_identity::integration_events::INTEGRATION_EVENTS,
    bc_library::integration_events::INTEGRATION_EVENTS,
];

/// The integration events of the core contexts.
#[must_use]
pub fn core_integration_events() -> &'static [ContextIntegrationEvents] {
    &CORE_INTEGRATION_EVENTS
}

/// The documentation of the integration events of the core contexts, one group per context.
#[must_use]
pub fn core_integration_event_docs() -> Vec<IntegrationEventGroupDoc> {
    integration_event_docs(&[])
}

/// The documentation of the integration events of the core contexts and of `further` contexts, one group per context,
/// in the order the integration event stream takes them from [`crate::state_with_integration_events`]: for the
/// documentation of an application that adds contexts.
#[must_use]
pub fn integration_event_docs(further: &[ContextIntegrationEvents]) -> Vec<IntegrationEventGroupDoc> {
    core_integration_events()
        .iter()
        .chain(further)
        .map(|context| context.docs)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each context is listed with its `source` and its types, which the filters of the publishers may name.
    #[test]
    fn the_contexts_with_integration_events_are_listed_with_their_types() {
        let listed: Vec<(&str, &str)> = core_integration_events()
            .iter()
            .map(|context| (context.docs.source, context.event_types().next().unwrap()))
            .collect();
        assert_eq!(
            listed,
            [
                ("/services/issuance", "com.impierce.unicore.issuance.credential.offered"),
                (
                    "/services/verification",
                    "com.impierce.unicore.verification.presentation.requested"
                ),
                (
                    "/services/connection",
                    "com.impierce.unicore.connection.invitation.created"
                ),
                ("/services/template", "com.impierce.unicore.template.created"),
            ]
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
