//! The keys of the documents in the signing cache of the shared secret manager ([`Subject`]): which verification
//! method signs for each algorithm, the keys of verification methods added from a [`KeySource`], such as the Key
//! Management System, and why a key cannot sign. The facade keeps the cache in step with the documents through
//! [`crate::configuration::SubjectSigningCache`].

use crate::key_source::{KeySource, KeySourceError};
use crate::values::document::{key_algorithm, Document, Status};
use agent_secret_manager::subject::{MethodKey, StorageKey, Subject};
use agent_shared::config::SupportedDidMethod;
use identity_kit::did::{DidUrl, VerificationMethod};
use identity_kit::jose::{JwsAlgorithm, Signer as _};
use indexmap::IndexMap;
use itertools::Itertools;
use std::collections::{HashMap, HashSet};
use tracing::warn;

/// What a retried key signs, to tell a key that is there but can't sign, such as one disabled in its provider.
const PROBE: &[u8] = b"UniCore signing key probe";

/// Why an added verification method whose key isn't loaded can't sign.
const NOT_LOADED: &str = "its key isn't loaded yet";

/// The key an algorithm of the `did:web` document signs with, as this instance last saw it. Keys aren't checked in
/// their provider until they sign, so a key deleted or disabled there still shows as signing, without a `problem`,
/// until the next signature with it fails.
#[derive(Debug, Clone, PartialEq)]
pub struct SigningKey {
    /// The algorithm the key signs for.
    pub algorithm: JwsAlgorithm,
    /// The verification method that signs now.
    pub verification_method_id: DidUrl,
    /// The verification method selected to sign. When it differs from `verification_method_id`, it can't sign, and
    /// the configured issuer key signs instead.
    pub selected_verification_method_id: Option<DidUrl>,
    /// Why the selected method, or else the signing method, can't sign: its key wasn't loaded, failed the last time
    /// it signed, or is gone. `None` says only that no signature with it has failed yet.
    pub problem: Option<String>,
}

/// The key each algorithm of the enabled `did:web` document among `documents` signs with, as `subject` holds it, in the
/// order of the document's verification methods. Empty without such a document.
pub async fn signing_keys_of(documents: &IndexMap<String, Document>, subject: &Subject) -> Vec<SigningKey> {
    let Some((document, did_document)) = documents
        .values()
        .filter(|document| is_did_web(document))
        .find_map(|document| Some((document, document.document.as_ref()?)))
    else {
        return Vec::new();
    };

    let algorithms: Vec<JwsAlgorithm> = did_document.methods(None).filter_map(key_algorithm).unique().collect();
    let mut keys = Vec::new();
    for algorithm in algorithms {
        let Some(signing) = subject
            .get_verification_method_id(StorageKey::new(SupportedDidMethod::Web, algorithm))
            .await
        else {
            continue;
        };
        let selected = document.signing_methods.get(&algorithm).cloned();
        let problem = match &selected {
            Some(selected) if *selected != signing => obstacle(document, subject, selected)
                .await
                .map(|reason| format!("`{selected}` can't sign: {reason}")),
            _ => match subject.method_key(&signing).await {
                Some(MethodKey::Unavailable(reason) | MethodKey::Gone(reason)) => Some(reason),
                Some(MethodKey::Available(_)) | None => None,
            },
        };
        keys.push(SigningKey {
            algorithm,
            verification_method_id: signing,
            selected_verification_method_id: selected,
            problem,
        });
    }
    keys
}

/// The key `keys` names `key_id`, as the subject keeps it.
pub async fn load_key(keys: &dyn KeySource, key_id: &str) -> MethodKey {
    match keys.key(key_id).await {
        Ok(signer) => MethodKey::Available(Box::new(signer)),
        Err(error @ KeySourceError::Unavailable { .. }) => MethodKey::Unavailable(error.to_string()),
        Err(error @ (KeySourceError::NotFound(_) | KeySourceError::Unusable { .. })) => {
            MethodKey::Gone(error.to_string())
        }
    }
}

/// The key `keys` names `key_id`, available only once it signs: a key that is there but can't sign, such as one
/// disabled in its provider, stays unavailable.
pub async fn signing_key(keys: &dyn KeySource, key_id: &str) -> MethodKey {
    let key = load_key(keys, key_id).await;
    let MethodKey::Available(signer) = &key else {
        return key;
    };
    match signer.sign(PROBE).await {
        Ok(_) => key,
        Err(error) => MethodKey::Unavailable(format!("it failed to sign: {error}")),
    }
}

/// Gives the subject the `loaded` keys, except where it holds an available key already, such as one added meanwhile.
pub async fn set_loaded_keys(subject: &Subject, loaded: Vec<(DidUrl, MethodKey)>) {
    for (method, key) in loaded {
        if matches!(subject.method_key(&method).await, Some(MethodKey::Available(_))) {
            continue;
        }
        match &key {
            MethodKey::Available(_) => {}
            MethodKey::Unavailable(reason) => {
                warn!(%method, reason, "A key of the `did:web` document isn't available; it is retried");
            }
            MethodKey::Gone(reason) => {
                warn!(%method, reason, "A key of the `did:web` document is gone; nothing signs for it");
            }
        }
        subject.set_method_key(method, key).await;
    }
}

/// Makes `subject` agree with `documents`: it forgets the keys of verification methods that left them, withholds the
/// key of every added method it holds no key for, and points the signing cache of every DID method at the method that
/// signs for each algorithm in its enabled documents (see [`signing_methods`]).
pub async fn synchronize_subject_with(documents: &IndexMap<String, Document>, subject: &Subject) {
    let added: HashSet<&DidUrl> = documents
        .values()
        .flat_map(|document| &document.added_verification_methods)
        .collect();
    subject.retain_method_keys(|method| added.contains(method)).await;
    for method in added {
        if subject.method_key(method).await.is_none() {
            subject
                .set_method_key(method.clone(), MethodKey::Unavailable(NOT_LOADED.to_string()))
                .await;
        }
    }

    // `did:key` and `did:jwk` have a document per algorithm, so a DID method's signing cache is set from all of its
    // documents at once.
    let mut methods_by_did_method: HashMap<SupportedDidMethod, Vec<(JwsAlgorithm, DidUrl)>> = HashMap::new();
    for document in documents
        .values()
        .filter(|document| document.status != Status::Disabled)
    {
        let Some(did_method) = document.did_method else {
            continue;
        };
        methods_by_did_method
            .entry(did_method)
            .or_default()
            .extend(signing_methods(document, subject).await);
    }
    for (did_method, methods) in methods_by_did_method {
        subject.set_signing_methods(did_method, methods).await;
    }
}

/// The verification method each algorithm of `document` signs with. An algorithm with a configured issuer key signs
/// with its selected method while that can sign (see [`obstacle`]), else with the configured one. An algorithm without
/// one, such as ML-DSA, signs with its selected method whatever the state of its key: nothing else can sign for it,
/// so a key that can't sign fails the signature rather than leaving the algorithm without a method.
async fn signing_methods(document: &Document, subject: &Subject) -> Vec<(JwsAlgorithm, DidUrl)> {
    let Some(did_document) = &document.document else {
        return Vec::new();
    };

    let configured_methods: Vec<&VerificationMethod> = did_document
        .methods(None)
        .filter(|method| !document.added_keys.contains_key(&method.id))
        .collect();
    let mut methods = Vec::new();
    for configured in configured_methods {
        let Some(algorithm) = key_algorithm(configured) else {
            continue;
        };
        let mut signing = &configured.id;
        if let Some(selected) = document.signing_methods.get(&algorithm) {
            if obstacle(document, subject, selected).await.is_none() {
                signing = selected;
            }
        }
        methods.push((algorithm, signing.clone()));
    }
    let configured: HashSet<JwsAlgorithm> = methods.iter().map(|(algorithm, _)| *algorithm).collect();
    methods.extend(
        document
            .signing_methods
            .iter()
            .filter(|(algorithm, _)| !configured.contains(*algorithm))
            .map(|(algorithm, selected)| (*algorithm, selected.clone())),
    );
    methods
}

/// Why `method` can't sign for `document`, or `None` when it can: it must be in the document, and the key of an added
/// method must be available.
async fn obstacle(document: &Document, subject: &Subject, method: &DidUrl) -> Option<String> {
    let in_document = document
        .document
        .as_ref()
        .is_some_and(|did_document| did_document.verification_method(method).is_some());
    if !in_document {
        return Some("it isn't in the document".to_string());
    }
    if !document.added_keys.contains_key(method) {
        return None;
    }
    unavailability(subject, method).await
}

/// Why the key of the added verification method `method` can't sign, or `None` when it can.
pub async fn unavailability(subject: &Subject, method: &DidUrl) -> Option<String> {
    match subject.method_key(method).await {
        Some(MethodKey::Available(_)) => None,
        Some(MethodKey::Unavailable(reason) | MethodKey::Gone(reason)) => Some(reason),
        None => Some(NOT_LOADED.to_string()),
    }
}

fn is_did_web(document: &Document) -> bool {
    document.did_method == Some(SupportedDidMethod::Web)
        && document.status != Status::Disabled
        && document.document.is_some()
}

#[cfg(test)]
#[path = "keys_tests.rs"]
mod tests;
