//! A DID document of the organisation, of one DID method: subject `/identity/document/<id>`. Every command declares
//! "state as read". A document is created once; its status is updated only once it has a DID document.
//!
//! Creating a document and updating its keys read the configured issuer keys from the secret manager, which the
//! deciders of those two commands do themselves, as the context before does: which keys are read depends on the state
//! (the fixed algorithm, the enabled algorithms) and the refusals interleave with the reads. They no longer write the
//! signing cache of the secret manager; the facade synchronizes it after the events are written. The other commands
//! decide on the state and the command alone.

use crate::error::DocumentError::{
    self, AlreadyCreated, DidWebOnlyError, InvalidDidError, MissingDidMethodError, MissingDocumentError,
    MissingFixedAlgorithmError, MissingKeyError, NoKeyAlgorithmError, NotAnAddedKeyError, SelectedSigningKeyError,
    TooLarge, UnknownVerificationMethodError, UnsupportedSigningAlgorithmError, VerificationMethodInsertionError,
};
use crate::schemas::event;
use crate::services::IdentityServices;
use crate::subjects::DOCUMENTS;
use crate::values::document::{get_context, key_algorithm, verification_method, Document, Status};
use crate::Id;
use agent_shared::config::{config, get_all_enabled_signing_algorithms_supported, SupportedDidMethod};
use architecturekit::{Command, Decider, Events, Precondition, State, Subject};
use eventsourcingdb::EventSize;
use identity_kit::did::{Did, DidDocument, DidUrl, MethodType, Service as DocumentService, VerificationRelationship};
use identity_kit::jose::{Jwk, JwsAlgorithm};
use identity_kit::keys::KeyId;
use identity_kit::methods::{jwk::DidJwk, key::DidKey};
use jsonwebtoken::Algorithm;
use serde::{Deserialize, Serialize};
use shared_kernel::authorization::CommandOperation;
use std::sync::Arc;
use url::Url;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DocumentCreated {
    pub document_id: String,
    pub did_method: SupportedDidMethod,
    pub status: Status,
    pub document: DidDocument,
    pub with_fixed_algorithm: Option<Algorithm>,
}
event!(DocumentCreated, "com.impierce.unicore.identity.document.created");

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DidWebOverwritten {
    pub document_id: String,
    pub previous_did: Did,
    pub document: DidDocument,
}
event!(
    DidWebOverwritten,
    "com.impierce.unicore.identity.document.did-web-overwritten"
);

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PublicKeyUpdated {
    pub document_id: String,
    pub document: DidDocument,
}
event!(
    PublicKeyUpdated,
    "com.impierce.unicore.identity.document.public-key-updated"
);

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StatusUpdated {
    pub document_id: String,
    pub status: Status,
}
event!(StatusUpdated, "com.impierce.unicore.identity.document.status-updated");

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ServiceAdded {
    pub document_id: String,
    pub document: DidDocument,
}
event!(ServiceAdded, "com.impierce.unicore.identity.document.service-added");

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ServiceRemoved {
    pub document_id: String,
    pub document: DidDocument,
}
event!(ServiceRemoved, "com.impierce.unicore.identity.document.service-removed");

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PublicKeyAdded {
    pub document_id: String,
    pub verification_method_id: DidUrl,
    pub key_id: String,
    pub document: DidDocument,
}
event!(
    PublicKeyAdded,
    "com.impierce.unicore.identity.document.public-key-added"
);

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PublicKeyRemoved {
    pub document_id: String,
    pub verification_method_id: DidUrl,
    pub document: DidDocument,
}
event!(
    PublicKeyRemoved,
    "com.impierce.unicore.identity.document.public-key-removed"
);

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SigningKeySelected {
    pub document_id: String,
    pub algorithm: JwsAlgorithm,
    pub verification_method_id: DidUrl,
}
event!(
    SigningKeySelected,
    "com.impierce.unicore.identity.document.signing-key-selected"
);

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SigningKeyDeselected {
    pub document_id: String,
    pub algorithm: JwsAlgorithm,
}
event!(
    SigningKeyDeselected,
    "com.impierce.unicore.identity.document.signing-key-deselected"
);

#[derive(Clone, Debug, PartialEq, Events)]
pub enum DocumentEvent {
    Created(DocumentCreated),
    DidWebOverwritten(DidWebOverwritten),
    PublicKeyUpdated(PublicKeyUpdated),
    StatusUpdated(StatusUpdated),
    ServiceAdded(ServiceAdded),
    ServiceRemoved(ServiceRemoved),
    PublicKeyAdded(PublicKeyAdded),
    PublicKeyRemoved(PublicKeyRemoved),
    SigningKeySelected(SigningKeySelected),
    SigningKeyDeselected(SigningKeyDeselected),
}

/// A document as its events say, in the form the context before keeps it, which its read models and the signing
/// cache of the secret manager read.
#[derive(Clone, Debug, Default)]
pub struct DocumentState {
    /// Whether the document was created.
    pub created: bool,
    pub document: Document,
}

impl DocumentState {
    /// Changes the document by `event`, as its state and as the read model do.
    pub fn apply(&mut self, event: &DocumentEvent) {
        let state = &mut self.document;
        match event.clone() {
            DocumentEvent::Created(created) => {
                self.created = true;
                state.document_id = created.document_id;
                state.did_method = Some(created.did_method);
                state.status = created.status;
                state.document = Some(created.document);
                state.with_fixed_algorithm = created.with_fixed_algorithm;
            }
            DocumentEvent::PublicKeyUpdated(PublicKeyUpdated { document_id, document })
            | DocumentEvent::ServiceAdded(ServiceAdded { document_id, document })
            | DocumentEvent::ServiceRemoved(ServiceRemoved { document_id, document }) => {
                state.document_id = document_id;
                state.document = Some(document);
            }
            DocumentEvent::DidWebOverwritten(DidWebOverwritten {
                document_id,
                previous_did,
                document,
            }) => {
                let moved = |method: &DidUrl| {
                    if *method.did() == previous_did {
                        method.with_did(document.id.clone())
                    } else {
                        method.clone()
                    }
                };
                state.added_verification_methods = state.added_verification_methods.iter().map(moved).collect();
                state.added_keys = state
                    .added_keys
                    .iter()
                    .map(|(method, key_id)| (moved(method), key_id.clone()))
                    .collect();
                state.signing_methods = state
                    .signing_methods
                    .iter()
                    .map(|(algorithm, method)| (*algorithm, moved(method)))
                    .collect();
                state.document_id = document_id;
                state.document = Some(document);
            }
            DocumentEvent::StatusUpdated(updated) => {
                state.document_id = updated.document_id;
                state.status = updated.status;
            }
            DocumentEvent::PublicKeyAdded(added) => {
                state.document_id = added.document_id;
                state.document = Some(added.document);
                state
                    .added_verification_methods
                    .push(added.verification_method_id.clone());
                state.added_keys.insert(added.verification_method_id, added.key_id);
            }
            DocumentEvent::PublicKeyRemoved(removed) => {
                state.document_id = removed.document_id;
                state.document = Some(removed.document);
                state
                    .added_verification_methods
                    .retain(|method| *method != removed.verification_method_id);
                state.added_keys.shift_remove(&removed.verification_method_id);
            }
            DocumentEvent::SigningKeySelected(selected) => {
                state.document_id = selected.document_id;
                state
                    .signing_methods
                    .insert(selected.algorithm, selected.verification_method_id);
            }
            DocumentEvent::SigningKeyDeselected(deselected) => {
                state.document_id = deselected.document_id;
                state.signing_methods.shift_remove(&deselected.algorithm);
            }
        }
    }
}

impl State for DocumentState {
    type Event = DocumentEvent;

    fn evolve(mut self, event: &DocumentEvent) -> Self {
        self.apply(event);
        self
    }
}

/// The type of the deciders of a document.
pub type DocumentDecider<C> = Decider<C, DocumentState, DocumentError>;

/// The subject of the document `document_id`.
#[must_use]
pub fn subject(document_id: &Id) -> Subject {
    DOCUMENTS.build(&[document_id])
}

/// Implements the traits of a command of a document: its operation name, as the context before authorized and logged
/// it, its subject, and "state as read".
macro_rules! document_command {
    ($command:ident, $operation:literal) => {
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
                subject(&self.document_id)
            }

            fn preconditions(&self) -> Vec<Precondition> {
                vec![Precondition::on_state_read()]
            }
        }
    };
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateDocument {
    pub document_id: Id,
    pub did_method: SupportedDidMethod,
    pub with_fixed_algorithm: Option<Algorithm>,
}
document_command!(CreateDocument, "identity.documents.create");

#[derive(Clone, Debug)]
pub struct OverwritePreviousDidWeb {
    pub document_id: Id,
    pub previous_did: Did,
    pub public_url: Url,
}
document_command!(OverwritePreviousDidWeb, "identity.documents.previous_did_web.overwrite");

#[derive(Clone, Debug)]
pub struct UpdateDocumentStatus {
    pub document_id: Id,
    pub status: Status,
}
document_command!(UpdateDocumentStatus, "identity.documents.status.update");

#[derive(Clone, Debug)]
pub struct UpdatePublicKeys {
    pub document_id: Id,
    pub public_key_jwks: Vec<Jwk>,
}
document_command!(UpdatePublicKeys, "identity.documents.public_keys.update");

#[derive(Clone, Debug)]
pub struct AddService {
    pub document_id: Id,
    pub service_id: String,
    pub service: Box<DocumentService>,
}
document_command!(AddService, "identity.documents.services.add");

#[derive(Clone, Debug)]
pub struct RemoveService {
    pub document_id: Id,
    pub service_id: String,
}
document_command!(RemoveService, "identity.documents.services.remove");

#[derive(Clone, Debug)]
pub struct AddPublicKey {
    pub document_id: Id,
    pub public_key: Box<Jwk>,
    pub key_id: String,
}
document_command!(AddPublicKey, "identity.documents.public_keys.add");

#[derive(Clone, Debug)]
pub struct RemovePublicKey {
    pub document_id: Id,
    pub verification_method_id: DidUrl,
}
document_command!(RemovePublicKey, "identity.documents.public_keys.remove");

#[derive(Clone, Debug)]
pub struct SelectSigningKey {
    pub document_id: Id,
    pub verification_method_id: DidUrl,
}
document_command!(SelectSigningKey, "identity.documents.signing_keys.select");

#[derive(Clone, Debug)]
pub struct DeselectSigningKey {
    pub document_id: Id,
    pub algorithm: JwsAlgorithm,
}
document_command!(DeselectSigningKey, "identity.documents.signing_keys.deselect");

/// The events, or [`DocumentError::TooLarge`] if one would not fit into the database.
fn fitting(size: &EventSize, id: &Id, events: Vec<DocumentEvent>) -> Result<Vec<DocumentEvent>, DocumentError> {
    if size.all_fit(&subject(id), &events) {
        Ok(events)
    } else {
        Err(TooLarge)
    }
}

/// The configured issuer key ID of `algorithm`.
fn issuer_key_id(algorithm: Algorithm) -> Result<KeyId, DocumentError> {
    match algorithm {
        Algorithm::EdDSA => Ok(config().secret_manager.issuer_eddsa_key_id.clone()),
        Algorithm::ES256 => Ok(config().secret_manager.issuer_es256_key_id.clone()),
        algorithm => Err(UnsupportedSigningAlgorithmError(algorithm)),
    }
}

/// The configured issuer key of `algorithm`, read from the secret manager of `services`, with the DID that
/// `did_method`, `did:key` or `did:jwk`, derives from it.
async fn configured_key_did(
    services: &IdentityServices,
    did_method: SupportedDidMethod,
    algorithm: Algorithm,
) -> Result<(Jwk, Did), DocumentError> {
    let key_id = issuer_key_id(algorithm)?;
    let public_key_jwk = services
        .subject
        .get_public_key(key_id.clone())
        .await
        .map_err(|err| MissingKeyError(err.to_string()))?;
    let did = match did_method {
        SupportedDidMethod::Jwk => DidJwk::did(&public_key_jwk).ok(),
        SupportedDidMethod::Key => DidKey::did(&public_key_jwk).ok(),
        SupportedDidMethod::Web => None,
    }
    .ok_or_else(|| DocumentError::GenerateDidError(key_id.to_string()))?;
    Ok((public_key_jwk, did))
}

/// Creates a document once: a `did:web` document of the public URL of `services`, or a `did:key` or `did:jwk`
/// document of the configured issuer key of its fixed algorithm, read from the secret manager.
#[must_use]
pub fn create_document(size: EventSize, services: Arc<IdentityServices>) -> DocumentDecider<CreateDocument> {
    Decider::new(move |command: CreateDocument, state: DocumentState| {
        let size = size.clone();
        let services = Arc::clone(&services);
        async move {
            if state.created {
                return Err(AlreadyCreated);
            }
            let CreateDocument {
                document_id,
                did_method,
                with_fixed_algorithm,
            } = command;
            let document = match did_method {
                SupportedDidMethod::Web => {
                    let controller = crate::web::did_web(&services.public_url)?;
                    DidDocument::builder(controller)
                        .context(get_context(&MethodType::JSON_WEB_KEY_2020))
                        .build()
                        .map_err(|error| DocumentError::ProduceDocumentError(error.to_string()))?
                }
                SupportedDidMethod::Jwk | SupportedDidMethod::Key => {
                    let algorithm = with_fixed_algorithm.ok_or(MissingFixedAlgorithmError(did_method))?;
                    let (_, controller) = configured_key_did(&services, did_method, algorithm).await?;
                    DidDocument::new(controller)
                }
            };
            let created = DocumentCreated {
                document_id: document_id.to_string(),
                did_method,
                status: Status::SignAndValidate,
                document,
                with_fixed_algorithm,
            };
            fitting(&size, &document_id, vec![DocumentEvent::Created(created)])
        }
    })
}

/// The events of updating the keys of `state` to the configured issuer keys of its algorithms, read from the secret
/// manager of `services`: the verification methods of configured keys are replaced, those of added keys stay; one
/// event per algorithm, each with the whole document. A `did:key` or `did:jwk` document of a fixed algorithm, whose
/// DID is derived from its key, follows `fixed_key_document_updated` instead.
///
/// # Errors
///
/// As `update-public-keys` refuses.
pub async fn public_keys_updated(
    state: &DocumentState,
    services: &IdentityServices,
) -> Result<Vec<DocumentEvent>, DocumentError> {
    let state = &state.document;
    let mut document = state.document.clone().ok_or(MissingDocumentError)?;
    let did = document.id.clone();
    let did_method = state.did_method.ok_or(MissingDidMethodError)?;
    if let (false, Some(algorithm)) = (did_method.supports_update(), state.with_fixed_algorithm) {
        return fixed_key_document_updated(state, document, did_method, algorithm, services).await;
    }
    let method_ids = document
        .methods(None)
        .map(|method| method.id.clone())
        .filter(|method_id| !state.added_keys.contains_key(method_id))
        .collect::<Vec<_>>();
    for method_id in method_ids {
        document.remove_verification_method(&method_id);
    }
    let mut events = vec![];
    for algorithm in state
        .with_fixed_algorithm
        .map_or_else(get_all_enabled_signing_algorithms_supported, |algorithm| {
            vec![algorithm]
        })
    {
        let public_key_jwk = services
            .subject
            .get_public_key(issuer_key_id(algorithm)?)
            .await
            .map_err(|err| MissingKeyError(err.to_string()))?;
        let method = verification_method(&did, did_method, &public_key_jwk)?;
        document
            .insert_verification_method(method, VerificationRelationship::ALL.iter().copied())
            .map_err(|err| VerificationMethodInsertionError(err.to_string()))?;
        events.push(DocumentEvent::PublicKeyUpdated(PublicKeyUpdated {
            document_id: state.document_id.clone(),
            document: document.clone(),
        }));
    }
    Ok(events)
}

/// The events of updating a `did:key` or `did:jwk` `document` of the fixed `algorithm` to the configured issuer key
/// of that algorithm, read once from the secret manager of `services`:
///
/// - the DID of the key is the document's, and the document has the key's verification method: nothing;
/// - the DID of the key is the document's: the verification method of the key is put in, one `public-key-updated`;
/// - the DID of the key differs, since the configured key changed: the document is replaced by the DID document of
///   the new DID with the key's verification method, and every signing key selected under the earlier DID is
///   deselected first, since its method is gone; `signing-key-deselected` per selection, then one `public-key-updated`.
///   Such a document has no added keys and no services to carry over: keys are added to `did:web` only, and services
///   are synchronized into documents that can be updated only.
async fn fixed_key_document_updated(
    state: &Document,
    document: DidDocument,
    did_method: SupportedDidMethod,
    algorithm: Algorithm,
    services: &IdentityServices,
) -> Result<Vec<DocumentEvent>, DocumentError> {
    let (public_key_jwk, did) = configured_key_did(services, did_method, algorithm).await?;
    let method = verification_method(&did, did_method, &public_key_jwk)?;
    let mut events = vec![];
    let mut updated = if did == document.id {
        let mut updated = document.clone();
        let configured: Vec<DidUrl> = updated
            .methods(None)
            .map(|method| method.id.clone())
            .filter(|method_id| !state.added_keys.contains_key(method_id))
            .collect();
        for method_id in configured {
            updated.remove_verification_method(&method_id);
        }
        updated
    } else {
        for (selected_algorithm, selected) in &state.signing_methods {
            if *selected.did() == document.id {
                events.push(DocumentEvent::SigningKeyDeselected(SigningKeyDeselected {
                    document_id: state.document_id.clone(),
                    algorithm: *selected_algorithm,
                }));
            }
        }
        DidDocument::new(did)
    };
    updated
        .insert_verification_method(method, VerificationRelationship::ALL.iter().copied())
        .map_err(|err| VerificationMethodInsertionError(err.to_string()))?;
    if updated == document {
        return Ok(vec![]);
    }
    events.push(DocumentEvent::PublicKeyUpdated(PublicKeyUpdated {
        document_id: state.document_id.clone(),
        document: updated,
    }));
    Ok(events)
}

/// Updates the keys of a document to the configured issuer keys (see [`public_keys_updated`]). The keys of the
/// command are not read, as in the context before.
#[must_use]
pub fn update_public_keys(size: EventSize, services: Arc<IdentityServices>) -> DocumentDecider<UpdatePublicKeys> {
    Decider::new(move |command: UpdatePublicKeys, state: DocumentState| {
        let size = size.clone();
        let services = Arc::clone(&services);
        async move {
            let events = public_keys_updated(&state, &services).await?;
            fitting(&size, &command.document_id, events)
        }
    })
}

/// Replaces the DID of a `did:web` document whose DID is the previous one of the command with the `did:web` of the
/// command's public URL.
#[must_use]
pub fn overwrite_previous_did_web(size: EventSize) -> DocumentDecider<OverwritePreviousDidWeb> {
    Decider::new(move |command: OverwritePreviousDidWeb, state: DocumentState| {
        let size = size.clone();
        async move {
            let state = state.document;
            if state.did_method != Some(SupportedDidMethod::Web) {
                return Err(InvalidDidError(
                    "Only did:web supports overwriting the deployment identity".into(),
                ));
            }
            let mut document = state.document.clone().ok_or(MissingDocumentError)?;
            let previous = document.id.clone();
            if previous != command.previous_did {
                return Err(InvalidDidError(format!(
                    "Overwrite authorization for {} does not match the current DID {previous}",
                    command.previous_did
                )));
            }
            let replacement = crate::web::did_web(&command.public_url)?;
            document.map_dids(|did| if did == previous { replacement.clone() } else { did });
            let overwritten = DidWebOverwritten {
                document_id: state.document_id.clone(),
                previous_did: previous,
                document,
            };
            fitting(
                &size,
                &command.document_id,
                vec![DocumentEvent::DidWebOverwritten(overwritten)],
            )
        }
    })
}

/// Sets the status of a document that has a DID document, also to the status it has.
#[must_use]
pub fn update_document_status() -> DocumentDecider<UpdateDocumentStatus> {
    Decider::new(|command: UpdateDocumentStatus, state: DocumentState| async move {
        if state.document.document.is_none() {
            return Err(MissingDocumentError);
        }
        Ok(vec![DocumentEvent::StatusUpdated(StatusUpdated {
            document_id: state.document.document_id,
            status: command.status,
        })])
    })
}

/// Adds a service under the document's DID, replacing one under the same ID.
#[must_use]
pub fn add_service(size: EventSize) -> DocumentDecider<AddService> {
    Decider::new(move |command: AddService, state: DocumentState| {
        let size = size.clone();
        async move {
            let state = state.document;
            let mut document = state.document.clone().ok_or(MissingDocumentError)?;
            let mut service = *command.service;
            service.id = document
                .id
                .join(&format!("#{}", command.service_id))
                .map_err(|_| InvalidDidError(command.service_id.clone()))?;
            document.remove_service(&service.id);
            document
                .insert_service(service)
                .map_err(|err| DocumentError::AddServiceError(err.to_string()))?;
            let added = ServiceAdded {
                document_id: state.document_id,
                document,
            };
            fitting(&size, &command.document_id, vec![DocumentEvent::ServiceAdded(added)])
        }
    })
}

/// Removes a service of the document; one it does not have changes nothing.
#[must_use]
pub fn remove_service(size: EventSize) -> DocumentDecider<RemoveService> {
    Decider::new(move |command: RemoveService, state: DocumentState| {
        let size = size.clone();
        async move {
            let state = state.document;
            let mut document = state.document.clone().ok_or(MissingDocumentError)?;
            let id = document
                .id
                .join(&format!("#{}", command.service_id))
                .map_err(|err| InvalidDidError(err.to_string()))?;
            if document.remove_service(&id).is_none() {
                return Ok(vec![]);
            }
            let removed = ServiceRemoved {
                document_id: state.document_id,
                document,
            };
            fitting(
                &size,
                &command.document_id,
                vec![DocumentEvent::ServiceRemoved(removed)],
            )
        }
    })
}

/// Adds a key of the Key Management System to a `did:web` document, as a verification method named by the key's
/// thumbprint; a key added already changes nothing.
#[must_use]
pub fn add_public_key(size: EventSize) -> DocumentDecider<AddPublicKey> {
    Decider::new(move |command: AddPublicKey, state: DocumentState| {
        let size = size.clone();
        async move {
            let state = state.document;
            if state.did_method != Some(SupportedDidMethod::Web) {
                return Err(DidWebOnlyError);
            }
            let method = state.added_verification_method(*command.public_key)?;
            if state.added_keys.contains_key(&method.id) {
                return Ok(vec![]);
            }
            let verification_method_id = method.id.clone();
            let mut document = state.document.clone().ok_or(MissingDocumentError)?;
            document
                .insert_verification_method(method, VerificationRelationship::ALL.iter().copied())
                .map_err(|err| VerificationMethodInsertionError(err.to_string()))?;
            let added = PublicKeyAdded {
                document_id: state.document_id,
                verification_method_id,
                key_id: command.key_id,
                document,
            };
            fitting(&size, &command.document_id, vec![DocumentEvent::PublicKeyAdded(added)])
        }
    })
}

/// Removes the verification method of an added key that is not selected to sign.
#[must_use]
pub fn remove_public_key(size: EventSize) -> DocumentDecider<RemovePublicKey> {
    Decider::new(move |command: RemovePublicKey, state: DocumentState| {
        let size = size.clone();
        async move {
            let state = state.document;
            let method = command.verification_method_id;
            if !state.added_keys.contains_key(&method) {
                return Err(NotAnAddedKeyError(method.to_string()));
            }
            if state.signing_methods.values().any(|selected| *selected == method) {
                return Err(SelectedSigningKeyError(method.to_string()));
            }
            let mut document = state.document.clone().ok_or(MissingDocumentError)?;
            document.remove_verification_method(&method);
            let removed = PublicKeyRemoved {
                document_id: state.document_id,
                verification_method_id: method,
                document,
            };
            fitting(
                &size,
                &command.document_id,
                vec![DocumentEvent::PublicKeyRemoved(removed)],
            )
        }
    })
}

/// Selects a verification method of the document to sign with, for the algorithm of its key; the selected one again
/// changes nothing.
#[must_use]
pub fn select_signing_key() -> DocumentDecider<SelectSigningKey> {
    Decider::new(|command: SelectSigningKey, state: DocumentState| async move {
        let state = state.document;
        let document = state.document.as_ref().ok_or(MissingDocumentError)?;
        let method_id = command.verification_method_id;
        let Some(method) = document.verification_method(&method_id) else {
            return Err(UnknownVerificationMethodError(method_id.to_string()));
        };
        let Some(algorithm) = key_algorithm(method) else {
            return Err(NoKeyAlgorithmError(method_id.to_string()));
        };
        if state.signing_methods.get(&algorithm) == Some(&method_id) {
            return Ok(vec![]);
        }
        Ok(vec![DocumentEvent::SigningKeySelected(SigningKeySelected {
            document_id: state.document_id.clone(),
            algorithm,
            verification_method_id: method_id,
        })])
    })
}

/// Deselects the signing key of an algorithm; without one, nothing changes.
#[must_use]
pub fn deselect_signing_key() -> DocumentDecider<DeselectSigningKey> {
    Decider::new(|command: DeselectSigningKey, state: DocumentState| async move {
        let state = state.document;
        if !state.signing_methods.contains_key(&command.algorithm) {
            return Ok(vec![]);
        }
        Ok(vec![DocumentEvent::SigningKeyDeselected(SigningKeyDeselected {
            document_id: state.document_id,
            algorithm: command.algorithm,
        })])
    })
}
