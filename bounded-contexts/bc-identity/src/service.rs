//! The services the documents publish: `linked-domains-service`, the Domain Linkage Credentials of the linked origins,
//! and `linked-verifiable-presentation-service`, the presentations published from the holder. Subject
//! `/identity/service/<id>`. Every command declares "state as read". A service has no creation: its first event
//! begins it, and a deleted service is revived by its next event (ADR 0007).
//!
//! Linking domains and renewing their credentials sign a Domain Linkage Credential for every linked origin and
//! verification method through the secret manager, inside the decision, as `agent_identity` does: which origins are
//! signed for depends on the state. Publishing presentations validates them against the documents the command carries,
//! which reaches nothing outside. The facade fills in what the commands carry (the verification methods, the signed
//! presentations of the holder and the documents that can publish), as `agent_identity::service::lifecycle` does.

use crate::error::ServiceError::{
    self, EmptyLinkedDidsError, EmptyOriginsError, EmptyPresentationIds, NotFound, TooLarge,
};
use crate::schemas::event;
use crate::subjects::SERVICES;
use crate::Id;
use agent_identity::service::aggregate::{
    issue_linked_domains, linked_domains_service, linked_verifiable_presentation_url, normalized,
    LinkedVerifiablePresentation, Service, ServiceResource,
};
use agent_identity::services::{validate_linked_verifiable_presentation, IdentityServices};
use agent_identity::state::LINKED_VERIFIABLE_PRESENTATION_SERVICE_ID;
use architecturekit::{Command, Decider, Events, Precondition, State, Subject};
use eventsourcingdb::EventSize;
use identity_kit::did::{DidDocument, Service as DocumentService, VerificationMethod};
use identity_kit::vc::Jwt;
use serde::{Deserialize, Serialize};
use shared_kernel::authorization::CommandOperation;
use std::collections::HashMap;
use std::sync::Arc;
use url::Url;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LinkedDomainsAdded {
    pub service_id: String,
    pub service: DocumentService,
    pub resource: ServiceResource,
    pub is_deleted: bool,
    pub origins: Vec<Url>,
}
event!(
    LinkedDomainsAdded,
    "com.impierce.unicore.identity.service.linked-domains-added"
);

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LinkedDomainsCredentialsRenewed {
    pub service_id: String,
    pub service: DocumentService,
    pub resource: ServiceResource,
    pub is_deleted: bool,
    pub origins: Vec<Url>,
}
event!(
    LinkedDomainsCredentialsRenewed,
    "com.impierce.unicore.identity.service.linked-domains-credentials-renewed"
);

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LinkedDomainsRemoved {
    pub service_id: String,
    pub service: Option<DocumentService>,
    pub resource: Option<ServiceResource>,
    pub is_deleted: bool,
    pub origins: Vec<Url>,
}
event!(
    LinkedDomainsRemoved,
    "com.impierce.unicore.identity.service.linked-domains-removed"
);

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LinkedVerifiablePresentationsAdded {
    pub service_id: String,
    pub presentations: Vec<LinkedVerifiablePresentation>,
}
event!(
    LinkedVerifiablePresentationsAdded,
    "com.impierce.unicore.identity.service.linked-verifiable-presentations-added"
);

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LinkedVerifiablePresentationsRemoved {
    pub service_id: String,
    pub presentation_ids: Vec<String>,
}
event!(
    LinkedVerifiablePresentationsRemoved,
    "com.impierce.unicore.identity.service.linked-verifiable-presentations-removed"
);

#[derive(Clone, Debug, Events)]
pub enum ServiceEvent {
    LinkedDomainsAdded(LinkedDomainsAdded),
    LinkedDomainsCredentialsRenewed(LinkedDomainsCredentialsRenewed),
    LinkedDomainsRemoved(LinkedDomainsRemoved),
    LinkedVerifiablePresentationsAdded(LinkedVerifiablePresentationsAdded),
    LinkedVerifiablePresentationsRemoved(LinkedVerifiablePresentationsRemoved),
}

/// A service as its events say, in the form `agent_identity` keeps it, which its read models show.
#[derive(Clone, Debug, Default)]
pub struct ServiceState(pub Service);

impl ServiceState {
    /// Changes the service by `event`, as its state and as the read model do.
    pub fn apply(&mut self, event: &ServiceEvent) {
        let state = &mut self.0;
        match event.clone() {
            ServiceEvent::LinkedDomainsAdded(LinkedDomainsAdded {
                service_id,
                service,
                resource,
                is_deleted,
                origins,
            })
            | ServiceEvent::LinkedDomainsCredentialsRenewed(LinkedDomainsCredentialsRenewed {
                service_id,
                service,
                resource,
                is_deleted,
                origins,
            }) => {
                state.service_id = service_id;
                state.service = Some(service);
                state.resource = Some(resource);
                state.is_deleted = is_deleted;
                state.origins = origins;
            }
            ServiceEvent::LinkedDomainsRemoved(removed) => {
                state.service_id = removed.service_id;
                state.service = removed.service;
                state.resource = removed.resource;
                state.is_deleted = removed.is_deleted;
                state.origins = removed.origins;
            }
            ServiceEvent::LinkedVerifiablePresentationsAdded(added) => {
                state.apply_linked_verifiable_presentations_added(added.service_id, added.presentations);
            }
            ServiceEvent::LinkedVerifiablePresentationsRemoved(removed) => {
                state.apply_linked_verifiable_presentations_removed(removed.service_id, &removed.presentation_ids);
            }
        }
    }
}

impl State for ServiceState {
    type Event = ServiceEvent;

    fn evolve(mut self, event: &ServiceEvent) -> Self {
        self.apply(event);
        self
    }
}

/// The type of the deciders of a service.
pub type ServiceDecider<C> = Decider<C, ServiceState, ServiceError>;

/// The subject of the service `service_id`.
#[must_use]
pub fn subject(service_id: &str) -> Subject {
    SERVICES.build(&[service_id])
}

/// Implements the traits of a command of a service: its operation name, as `agent_identity` authorized and logged it,
/// its subject, and "state as read".
macro_rules! service_command {
    ($command:ident, $operation:literal) => {
        service_command!(@impl $command, $operation, |command: &$command| subject(command.service_id.as_str()));
    };
    ($command:ident, $operation:literal, fixed) => {
        service_command!(@impl $command, $operation, |_: &$command| subject(LINKED_VERIFIABLE_PRESENTATION_SERVICE_ID));
    };
    (@impl $command:ident, $operation:literal, $subject:expr) => {
        impl $command {
            /// The operation name of the command, for authorization and the log, as published before.
            pub const OPERATION: &'static str = $operation;
        }

        impl CommandOperation for $command {
            fn operation_name(&self) -> &'static str {
                Self::OPERATION
            }
        }

        impl Command for $command {
            fn subject(&self) -> Subject {
                let subject_of: fn(&Self) -> Subject = $subject;
                subject_of(self)
            }

            fn preconditions(&self) -> Vec<Precondition> {
                vec![Precondition::on_state_read()]
            }
        }
    };
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddLinkedDomains {
    pub service_id: Id,
    pub verification_methods: Vec<VerificationMethod>,
    pub origins: Vec<Url>,
}
service_command!(AddLinkedDomains, "identity.services.linked_domains.add");

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenewLinkedDomainsCredentials {
    pub service_id: Id,
    pub verification_methods: Vec<VerificationMethod>,
    pub only_if_expiring: bool,
}
service_command!(RenewLinkedDomainsCredentials, "identity.services.linked_domains.renew");

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoveLinkedDomains {
    pub service_id: Id,
    pub origins: Vec<Url>,
}
service_command!(RemoveLinkedDomains, "identity.services.linked_domains.remove");

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddLinkedVerifiablePresentations {
    pub presentation_ids: Vec<String>,
    pub signed_presentations: HashMap<String, Jwt>,
    pub linkable_documents: Vec<DidDocument>,
}
service_command!(
    AddLinkedVerifiablePresentations,
    "identity.services.linked_verifiable_presentations.add",
    fixed
);

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoveLinkedVerifiablePresentations {
    pub presentation_ids: Vec<String>,
}
service_command!(
    RemoveLinkedVerifiablePresentations,
    "identity.services.linked_verifiable_presentations.remove",
    fixed
);

/// The events, or [`ServiceError::TooLarge`] if one would not fit into the database.
fn fitting(size: &EventSize, service_id: &str, events: Vec<ServiceEvent>) -> Result<Vec<ServiceEvent>, ServiceError> {
    if size.all_fit(&subject(service_id), &events) {
        Ok(events)
    } else {
        Err(TooLarge)
    }
}

/// Links further origins, signing a Domain Linkage Credential for every linked origin and verification method of the
/// command with the secret manager of `services`, at its linkage clock; origins linked already change nothing.
#[must_use]
pub fn add_linked_domains(size: EventSize, services: Arc<IdentityServices>) -> ServiceDecider<AddLinkedDomains> {
    Decider::new(move |command: AddLinkedDomains, state: ServiceState| {
        let size = size.clone();
        let services = Arc::clone(&services);
        async move {
            let state = state.0;
            if command.origins.is_empty() {
                return Err(EmptyOriginsError);
            }
            let origins = normalized([state.origins.clone(), command.origins].concat())?;
            if state.is_active() && origins == state.origins {
                return Ok(vec![]);
            }
            let (service, resource) = issue_linked_domains(
                &services,
                command.service_id.as_str(),
                command.verification_methods,
                &origins,
                (services.linkage_clock)(),
            )
            .await?;
            let added = LinkedDomainsAdded {
                service_id: command.service_id.to_string(),
                service,
                resource,
                is_deleted: false,
                origins,
            };
            fitting(
                &size,
                command.service_id.as_str(),
                vec![ServiceEvent::LinkedDomainsAdded(added)],
            )
        }
    })
}

/// Signs the credentials of the linked origins again, of an active service, and with `only_if_expiring` only if one
/// expires within the renewal window or cannot be read.
#[must_use]
pub fn renew_linked_domains_credentials(
    size: EventSize,
    services: Arc<IdentityServices>,
) -> ServiceDecider<RenewLinkedDomainsCredentials> {
    Decider::new(move |command: RenewLinkedDomainsCredentials, state: ServiceState| {
        let size = size.clone();
        let services = Arc::clone(&services);
        async move {
            let state = state.0;
            if !state.is_active() {
                return Err(NotFound);
            }
            if command.only_if_expiring && !state.needs_renewal((services.linkage_clock)()) {
                return Ok(vec![]);
            }
            let origins = state.origins.clone();
            let (service, resource) = issue_linked_domains(
                &services,
                command.service_id.as_str(),
                command.verification_methods,
                &origins,
                (services.linkage_clock)(),
            )
            .await?;
            let renewed = LinkedDomainsCredentialsRenewed {
                service_id: command.service_id.to_string(),
                service,
                resource,
                is_deleted: false,
                origins,
            };
            fitting(
                &size,
                command.service_id.as_str(),
                vec![ServiceEvent::LinkedDomainsCredentialsRenewed(renewed)],
            )
        }
    })
}

/// Unlinks origins, keeping the credentials of the rest as they were issued; unlinking the last deletes the service.
#[must_use]
pub fn remove_linked_domains(size: EventSize) -> ServiceDecider<RemoveLinkedDomains> {
    Decider::new(move |command: RemoveLinkedDomains, state: ServiceState| {
        let size = size.clone();
        async move {
            let state = state.0;
            if command.origins.is_empty() {
                return Err(EmptyOriginsError);
            }
            if !state.is_active() {
                return Ok(vec![]);
            }
            let removed = normalized(command.origins)?;
            let remaining: Vec<Url> = state
                .origins
                .iter()
                .filter(|origin| !removed.contains(origin))
                .cloned()
                .collect();
            if remaining == state.origins {
                return Ok(vec![]);
            }
            let (service, resource) = if remaining.is_empty() {
                (None, None)
            } else {
                let Some(ServiceResource::LinkedDomains(configuration)) = &state.resource else {
                    return Err(NotFound);
                };
                let mut configuration = configuration.clone();
                for origin in &removed {
                    configuration
                        .remove_origin(origin)
                        .map_err(|err| ServiceError::InvalidUrlError(err.to_string()))?;
                }
                if configuration.linked_dids.is_empty() {
                    return Err(EmptyLinkedDidsError);
                }
                (
                    Some(linked_domains_service(command.service_id.as_str(), &remaining)?),
                    Some(ServiceResource::LinkedDomains(configuration)),
                )
            };
            let removed = LinkedDomainsRemoved {
                service_id: command.service_id.to_string(),
                service,
                resource,
                is_deleted: remaining.is_empty(),
                origins: remaining,
            };
            fitting(
                &size,
                command.service_id.as_str(),
                vec![ServiceEvent::LinkedDomainsRemoved(removed)],
            )
        }
    })
}

/// Publishes presentations of the holder: each new one is validated against the documents that can publish, and the
/// first invalid one refuses all; those published already are skipped. Their URLs are below `public_url`.
#[must_use]
pub fn add_linked_verifiable_presentations(
    size: EventSize,
    public_url: Url,
) -> ServiceDecider<AddLinkedVerifiablePresentations> {
    Decider::new(move |command: AddLinkedVerifiablePresentations, state: ServiceState| {
        let size = size.clone();
        let public_url = public_url.clone();
        async move {
            let state = state.0;
            if command.presentation_ids.is_empty() {
                return Err(EmptyPresentationIds);
            }
            let mut added: Vec<LinkedVerifiablePresentation> = vec![];
            for presentation_id in command.presentation_ids {
                if state.is_published(&presentation_id)
                    || added
                        .iter()
                        .any(|presentation| presentation.presentation_id == presentation_id)
                {
                    continue;
                }
                let holder = validate_linked_verifiable_presentation(
                    &presentation_id,
                    command.signed_presentations.get(&presentation_id),
                    &command.linkable_documents,
                )
                .await?;
                added.push(LinkedVerifiablePresentation {
                    url: linked_verifiable_presentation_url(&public_url, &presentation_id)?,
                    presentation_id,
                    holder,
                });
            }
            if added.is_empty() {
                return Ok(vec![]);
            }
            let added = LinkedVerifiablePresentationsAdded {
                service_id: LINKED_VERIFIABLE_PRESENTATION_SERVICE_ID.into(),
                presentations: added,
            };
            fitting(
                &size,
                LINKED_VERIFIABLE_PRESENTATION_SERVICE_ID,
                vec![ServiceEvent::LinkedVerifiablePresentationsAdded(added)],
            )
        }
    })
}

/// Withdraws published presentations; those not published are skipped.
#[must_use]
pub fn remove_linked_verifiable_presentations(size: EventSize) -> ServiceDecider<RemoveLinkedVerifiablePresentations> {
    Decider::new(
        move |command: RemoveLinkedVerifiablePresentations, state: ServiceState| {
            let size = size.clone();
            async move {
                if command.presentation_ids.is_empty() {
                    return Err(EmptyPresentationIds);
                }
                let removed: Vec<String> = state
                    .0
                    .presentations
                    .iter()
                    .map(|presentation| &presentation.presentation_id)
                    .filter(|presentation_id| command.presentation_ids.contains(presentation_id))
                    .cloned()
                    .collect();
                if removed.is_empty() {
                    return Ok(vec![]);
                }
                let removed = LinkedVerifiablePresentationsRemoved {
                    service_id: LINKED_VERIFIABLE_PRESENTATION_SERVICE_ID.into(),
                    presentation_ids: removed,
                };
                fitting(
                    &size,
                    LINKED_VERIFIABLE_PRESENTATION_SERVICE_ID,
                    vec![ServiceEvent::LinkedVerifiablePresentationsRemoved(removed)],
                )
            }
        },
    )
}
