//! The keys of the `did:web` document: publishing keys, such as those of the Key Management System, in it as
//! verification methods, and keeping the [`Subject`]'s keys and signing cache in step with the documents.

use crate::document::{
    aggregate::{key_algorithm, Document, Status},
    command::DocumentCommand,
    error::DocumentError,
    key_source::{KeySource, KeySourceError},
};
use crate::state::IdentityState;
use agent_secret_manager::subject::{MethodKey, Subject};
use agent_shared::config::SupportedDidMethod;
use agent_shared::handlers::{command_handler, public_query_handler, CommandHandlerError};
use cqrs_es::persist::PersistenceError;
use cqrs_es::AggregateError;
use identity_kit::did::DidUrl;
use identity_kit::jose::{JwsAlgorithm, Signer as _};
use identity_kit::keys::{KeySigner, KeyStore};
use indexmap::IndexMap;
use shared_kernel::authorization::Caller;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tracing::warn;

/// How long [`spawn_key_retry`] waits before it retries the unavailable keys a second time. Every further wait is
/// twice as long, up to [`MAX_RETRY_DELAY`].
const FIRST_RETRY_DELAY: Duration = Duration::from_secs(1);

/// The longest [`spawn_key_retry`] waits between two retries.
const MAX_RETRY_DELAY: Duration = Duration::from_secs(300);

/// What a retried key signs, to tell a key that is there but can't sign, such as one disabled in its provider.
const PROBE: &[u8] = b"UniCore signing key probe";

/// Why an added verification method whose key isn't loaded can't sign.
const NOT_LOADED: &str = "its key isn't loaded yet";

/// Why a key could not be published in the `did:web` document.
#[derive(Debug, Error)]
pub enum PublishKeyError {
    #[error(transparent)]
    Persistence(#[from] PersistenceError),
    /// The key can't become a verification method of the document.
    #[error(transparent)]
    Document(#[from] DocumentError),
    #[error(transparent)]
    Command(#[from] CommandHandlerError<DocumentError>),
}

/// Why a key could not be withdrawn from the `did:web` document.
#[derive(Debug, Error)]
pub enum WithdrawKeyError {
    #[error(transparent)]
    Persistence(#[from] PersistenceError),
    #[error("There is no enabled `did:web` document")]
    NoDidWebDocument,
    #[error(transparent)]
    Command(#[from] CommandHandlerError<DocumentError>),
}

/// Adds the key `key_id`, which signs with `signer`, to the `did:web` document, as a verification method named by the
/// thumbprint of its public key, and returns that method, or `None` without an enabled `did:web` document. The key
/// can sign for the method right away. Done on this instance's own behalf, for whoever recorded the key: a recorded
/// key is published. Publishing a key again changes nothing.
///
/// # Errors
///
/// Fails when the documents can't be loaded or the key can't become a verification method of the document.
pub async fn publish_key(
    state: &IdentityState,
    key_id: &str,
    signer: KeySigner<Arc<dyn KeyStore>>,
) -> Result<Option<DidUrl>, PublishKeyError> {
    let Some(document) = did_web_document(state).await? else {
        return Ok(None);
    };
    let public_key = signer.public_jwk().clone().with_alg(signer.alg().as_str());
    let method = document.added_verification_method(public_key.clone())?.id;

    let _guard = state.document_keys_lock.lock().await;
    command_handler(
        state.authorization_checker.clone(),
        Caller::Internal,
        &document.document_id,
        &state.command.document,
        DocumentCommand::AddPublicKey {
            public_key: Box::new(public_key),
            key_id: key_id.to_string(),
        },
    )
    .await?;
    state
        .services
        .subject
        .set_method_key(method.clone(), MethodKey::Available(Box::new(signer)))
        .await;
    synchronize_subject(state).await?;
    Ok(Some(method))
}

/// Removes the verification method of the key `key_id` from the `did:web` document. Nothing signs for it anymore.
/// Done on this instance's own behalf, for whoever deletes the key. A key no document has is left as it is.
///
/// # Errors
///
/// Fails when the documents can't be loaded, or the `did:web` document that has the key isn't enabled.
pub async fn withdraw_key(state: &IdentityState, key_id: &str) -> Result<(), WithdrawKeyError> {
    let Some(method) = published_keys(state).await?.remove(key_id) else {
        return Ok(());
    };
    let Some(document) = did_web_document(state).await? else {
        return Err(WithdrawKeyError::NoDidWebDocument);
    };

    let _guard = state.document_keys_lock.lock().await;
    let removed = command_handler(
        state.authorization_checker.clone(),
        Caller::Internal,
        &document.document_id,
        &state.command.document,
        DocumentCommand::RemovePublicKey {
            verification_method_id: method,
        },
    )
    .await;
    match removed {
        // Removed since it was looked up.
        Err(CommandHandlerError::Aggregate(AggregateError::UserError(DocumentError::NotAnAddedKeyError(_)))) => {
            return Ok(())
        }
        removed => removed?,
    }
    synchronize_subject(state).await?;
    Ok(())
}

/// The verification method of every key added to a document, by the id of the key.
///
/// # Errors
///
/// Fails when the documents can't be loaded.
pub async fn published_keys(state: &IdentityState) -> Result<HashMap<String, DidUrl>, PersistenceError> {
    Ok(documents(state)
        .await?
        .into_values()
        .flat_map(|document| document.added_keys)
        .map(|(method, key_id)| (key_id, method))
        .collect())
}

/// Loads the key of every verification method added to the `did:web` document from `keys`, then synchronizes the
/// subject with the documents (see [`synchronize_subject`]). Called once, at startup: a key is only asked for again
/// while it isn't available (see [`retry_unavailable_keys`]), and a key that is loaded isn't checked again until it
/// signs.
///
/// Assumes a single instance: changes another instance makes to the documents' keys aren't picked up, so a second
/// replica would need to reload them from the views.
///
/// # Errors
///
/// Fails when the documents can't be loaded.
pub async fn load_signing_keys(state: &IdentityState, keys: &dyn KeySource) -> Result<(), PersistenceError> {
    let added_keys = did_web_document(state)
        .await?
        .map(|document| document.added_keys)
        .unwrap_or_default();
    let loaded = futures::future::join_all(
        added_keys
            .into_iter()
            .map(|(method, key_id)| async move { (method, load_key(keys, &key_id).await) }),
    )
    .await;

    let _guard = state.document_keys_lock.lock().await;
    set_loaded_keys(&state.services.subject, loaded).await;
    synchronize_subject(state).await
}

/// Asks `keys` again for every key of the `did:web` document that is [`MethodKey::Unavailable`], and returns whether
/// any is still unavailable. A key only counts as available again once it signs. Available and gone keys aren't asked
/// for.
///
/// Keys are asked for without holding `document_keys_lock`, so a slow provider holds up no change to the document; a
/// key added or removed meanwhile keeps that change.
///
/// # Errors
///
/// Fails when the documents can't be loaded.
pub async fn retry_unavailable_keys(state: &IdentityState, keys: &dyn KeySource) -> Result<bool, PersistenceError> {
    {
        let _guard = state.document_keys_lock.lock().await;
        synchronize_subject(state).await?;
    }
    let unavailable = unavailable_keys(state).await?;
    if unavailable.is_empty() {
        return Ok(false);
    }

    let retried = futures::future::join_all(
        unavailable
            .into_iter()
            .map(|(method, key_id)| async move { (method, signing_key(keys, &key_id).await) }),
    )
    .await;

    let _guard = state.document_keys_lock.lock().await;
    set_loaded_keys(&state.services.subject, retried).await;
    synchronize_subject(state).await?;
    Ok(!unavailable_keys(state).await?.is_empty())
}

/// Retries the unavailable keys of the `did:web` document (see [`retry_unavailable_keys`]) right away, then after
/// waits that double from one second up to five minutes, until none is left. It starts again whenever a key fails to
/// sign. Available keys are never asked for. Stops once `state` is dropped.
pub fn spawn_key_retry(state: &Arc<IdentityState>, keys: Arc<dyn KeySource>) -> tokio::task::JoinHandle<()> {
    let key_failures = state.services.subject.key_failures();
    let state = Arc::downgrade(state);
    tokio::spawn(async move {
        loop {
            let mut delay = FIRST_RETRY_DELAY;
            loop {
                let Some(state) = state.upgrade() else { return };
                match retry_unavailable_keys(&state, keys.as_ref()).await {
                    Ok(false) => break,
                    Ok(true) => {}
                    Err(error) => warn!(%error, "Retrying the unavailable signing keys failed"),
                }
                drop(state);
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(MAX_RETRY_DELAY);
            }
            key_failures.notified().await;
        }
    })
}

/// The key `keys` names `key_id`, as the subject keeps it.
async fn load_key(keys: &dyn KeySource, key_id: &str) -> MethodKey {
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
async fn signing_key(keys: &dyn KeySource, key_id: &str) -> MethodKey {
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
async fn set_loaded_keys(subject: &Subject, loaded: Vec<(DidUrl, MethodKey)>) {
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
                warn!(%method, reason, "A key of the `did:web` document is gone; nothing signs for it")
            }
        }
        subject.set_method_key(method, key).await;
    }
}

/// The added verification methods of the `did:web` document whose key is [`MethodKey::Unavailable`], with their key.
async fn unavailable_keys(state: &IdentityState) -> Result<Vec<(DidUrl, String)>, PersistenceError> {
    let added_keys = did_web_document(state)
        .await?
        .map(|document| document.added_keys)
        .unwrap_or_default();
    let mut unavailable = Vec::new();
    for (method, key_id) in added_keys {
        if matches!(
            state.services.subject.method_key(&method).await,
            Some(MethodKey::Unavailable(_))
        ) {
            unavailable.push((method, key_id));
        }
    }
    Ok(unavailable)
}

/// Makes the subject agree with the documents: it forgets the keys of verification methods that left them, withholds
/// the key of every added method it holds no key for, and points the signing cache of every DID method at the method
/// that signs for each algorithm in its enabled documents (see [`signing_methods`]).
///
/// Call it holding `document_keys_lock`, so that it sees the documents as the subject's keys were changed for.
async fn synchronize_subject(state: &IdentityState) -> Result<(), PersistenceError> {
    let documents = documents(state).await?;
    let subject = &state.services.subject;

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
            .extend(signing_methods(document));
    }
    for (did_method, methods) in methods_by_did_method {
        subject.set_signing_methods(did_method, methods).await;
    }
    Ok(())
}

/// The verification method each algorithm of `document` signs with: its configured one, which isn't the method of an
/// added key. An algorithm without a configured method, such as ML-DSA, has none.
fn signing_methods(document: &Document) -> Vec<(JwsAlgorithm, DidUrl)> {
    let Some(did_document) = &document.document else {
        return Vec::new();
    };

    did_document
        .methods(None)
        .filter(|method| !document.added_keys.contains_key(&method.id))
        .filter_map(|method| Some((key_algorithm(method)?, method.id.clone())))
        .collect()
}

/// Every document, by id.
async fn documents(state: &IdentityState) -> Result<IndexMap<String, Document>, PersistenceError> {
    Ok(public_query_handler("all_documents", &state.query.all_documents)
        .await?
        .unwrap_or_default()
        .documents)
}

/// The enabled `did:web` document, if there is one.
async fn did_web_document(state: &IdentityState) -> Result<Option<Document>, PersistenceError> {
    Ok(documents(state).await?.into_values().find(is_did_web))
}

fn is_did_web(document: &Document) -> bool {
    document.did_method == Some(SupportedDidMethod::Web)
        && document.status != Status::Disabled
        && document.document.is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::document::aggregate::test_utils::es256_verification_method;
    use crate::document::key_source::NoKeys;
    use crate::services::IdentityServices;
    use crate::state::{identity_state, initialize_documents};
    use agent_secret_manager::signer::SubjectSigner;
    use agent_secret_manager::subject::StorageKey;
    use agent_shared::config::{config, ToggleOptions};
    use agent_store::in_memory::InMemory;
    use async_trait::async_trait;
    use identity_kit::jose::{DefaultVerifier, JwsVerifier, KeyType};
    use identity_kit::keys::{InMemoryKeyStore, KeySigner, KeySpec, KeyStore};
    use shared_kernel::event_bus::EventBusHandle;
    use std::sync::Mutex;
    use tokio::sync::Notify;

    /// Keys in memory, by id. Records every id it is asked for. A key in `unreachable` can't be had now; when asked for
    /// the key `paused` names, it signals `asked` and waits for `resumed`.
    #[derive(Default)]
    struct TestKeys {
        keys: Mutex<HashMap<String, KeySigner<Arc<dyn KeyStore>>>>,
        unreachable: Mutex<HashSet<String>>,
        asked_for: Mutex<Vec<String>>,
        paused: Mutex<Option<String>>,
        asked: Notify,
        resumed: Notify,
    }

    #[async_trait]
    impl KeySource for TestKeys {
        async fn key(&self, id: &str) -> Result<KeySigner<Arc<dyn KeyStore>>, KeySourceError> {
            self.asked_for.lock().unwrap().push(id.to_string());
            if self.paused.lock().unwrap().as_deref() == Some(id) {
                self.asked.notify_one();
                self.resumed.notified().await;
            }
            if self.unreachable.lock().unwrap().contains(id) {
                let reason = "connection refused".to_string();
                return Err(KeySourceError::Unavailable {
                    id: id.to_string(),
                    reason,
                });
            }
            let key = self.keys.lock().unwrap().get(id).cloned();
            key.ok_or_else(|| KeySourceError::NotFound(id.to_string()))
        }
    }

    struct Fixture {
        identity: Arc<IdentityState>,
        keys: Arc<TestKeys>,
    }

    /// An identity without documents.
    async fn identity() -> IdentityState {
        identity_state(&InMemory, IdentityServices::default(), &EventBusHandle::default()).await
    }

    /// An identity with an enabled `did:web` document, and an empty key source.
    async fn fixture() -> Fixture {
        let identity = identity().await;
        let mut configuration = config().clone();
        configuration.did_methods = [(
            SupportedDidMethod::Web,
            ToggleOptions {
                enabled: true,
                preferred: Some(true),
            },
        )]
        .into();
        initialize_documents(&identity, &configuration, &NoKeys).await.unwrap();

        Fixture {
            identity: Arc::new(identity),
            keys: Arc::default(),
        }
    }

    impl Fixture {
        /// A new ES256 key in the key source, by id.
        async fn create_key(&self) -> String {
            let store: Arc<dyn KeyStore> = Arc::new(InMemoryKeyStore::new());
            let key = store
                .generate(KeySpec::new(KeyType::P256, JwsAlgorithm::ES256))
                .await
                .unwrap();
            let id = key.to_string();
            let signer = KeySigner::new(store, key, JwsAlgorithm::ES256).await.unwrap();
            self.keys.keys.lock().unwrap().insert(id.clone(), signer);
            id
        }

        /// A new ML-DSA-65 key in the key source, by id. No configured issuer key signs with ML-DSA-65.
        async fn create_ml_dsa_key(&self) -> String {
            let store: Arc<dyn KeyStore> = Arc::new(InMemoryKeyStore::new());
            let key = store
                .generate(KeySpec::new(KeyType::Akp, JwsAlgorithm::MlDsa65))
                .await
                .unwrap();
            let id = key.to_string();
            let signer = KeySigner::new(store, key, JwsAlgorithm::MlDsa65).await.unwrap();
            self.keys.keys.lock().unwrap().insert(id.clone(), signer);
            id
        }

        fn signer(&self, key_id: &str) -> KeySigner<Arc<dyn KeyStore>> {
            self.keys.keys.lock().unwrap()[key_id].clone()
        }

        /// Publishes the key in the `did:web` document, and returns its verification method.
        async fn add(&self, key_id: &str) -> DidUrl {
            publish_key(&self.identity, key_id, self.signer(key_id))
                .await
                .unwrap()
                .unwrap()
        }

        /// Keeps the key in the key source, but stops it from signing, as disabling it in its provider does.
        async fn disable(&self, key_id: &str) {
            let signer = self.signer(key_id);
            signer.store().delete(signer.key_id()).await.unwrap();
        }

        /// Deletes the key from the key source and its provider.
        async fn delete(&self, key_id: &str) {
            self.disable(key_id).await;
            self.keys.keys.lock().unwrap().remove(key_id);
        }

        /// Signs for `method`, as issuance does.
        async fn sign(&self, method: &DidUrl) {
            let _ = self
                .identity
                .services
                .subject
                .sign_for_method(method, JwsAlgorithm::ES256, b"message")
                .await;
        }

        /// Forgets what the subject knows, as a restart does, and loads the keys again as startup does.
        async fn restart(&self) {
            let subject = &self.identity.services.subject;
            subject.retain_method_keys(|_| false).await;
            subject.verification_method_ids.lock().await.clear();
            load_signing_keys(&self.identity, self.keys.as_ref()).await.unwrap();
        }

        async fn retry(&self) -> bool {
            retry_unavailable_keys(&self.identity, self.keys.as_ref())
                .await
                .unwrap()
        }

        /// The verification method that signs for ES256 in the `did:web` document now.
        async fn es256_signing_method(&self) -> DidUrl {
            self.identity
                .services
                .subject
                .get_verification_method_id(StorageKey::new(SupportedDidMethod::Web, JwsAlgorithm::ES256))
                .await
                .unwrap()
        }

        async fn method_key(&self, method: &DidUrl) -> Option<MethodKey> {
            self.identity.services.subject.method_key(method).await
        }
    }

    fn configured_es256_method() -> DidUrl {
        es256_verification_method::default().id
    }

    #[serial_test::serial]
    #[tokio::test]
    async fn loads_the_key_of_an_added_verification_method() {
        let fixture = fixture().await;
        let method = fixture.add(&fixture.create_key().await).await;

        fixture.restart().await;

        assert!(matches!(
            fixture.method_key(&method).await,
            Some(MethodKey::Available(_))
        ));
    }

    #[serial_test::serial]
    #[tokio::test]
    async fn does_not_load_a_key_its_store_no_longer_holds() {
        let fixture = fixture().await;
        let key = fixture.create_key().await;
        let method = fixture.add(&key).await;
        fixture.delete(&key).await;

        fixture.restart().await;

        assert!(matches!(fixture.method_key(&method).await, Some(MethodKey::Gone(_))));
    }

    #[serial_test::serial]
    #[tokio::test]
    async fn keys_that_fail_to_load_leave_the_added_verification_methods_without_a_key() {
        let fixture = fixture().await;
        let method = fixture.add(&fixture.create_key().await).await;
        fixture.identity.services.subject.retain_method_keys(|_| false).await;

        load_signing_keys(&fixture.identity, &NoKeys).await.unwrap();

        assert!(matches!(fixture.method_key(&method).await, Some(MethodKey::Gone(_))));
    }

    #[serial_test::serial]
    #[tokio::test]
    async fn a_key_whose_provider_cannot_be_reached_at_startup_is_left_to_retry() {
        let fixture = fixture().await;
        let key = fixture.create_key().await;
        let method = fixture.add(&key).await;
        fixture.keys.unreachable.lock().unwrap().insert(key);

        fixture.restart().await;

        assert!(matches!(
            fixture.method_key(&method).await,
            Some(MethodKey::Unavailable(_))
        ));
    }

    #[serial_test::serial]
    #[tokio::test]
    async fn an_unavailable_key_is_retried_and_comes_back() {
        let fixture = fixture().await;
        let key = fixture.create_key().await;
        let method = fixture.add(&key).await;
        fixture.keys.unreachable.lock().unwrap().insert(key.clone());
        fixture.restart().await;
        fixture.keys.unreachable.lock().unwrap().remove(&key);

        fixture.retry().await;

        assert!(matches!(
            fixture.method_key(&method).await,
            Some(MethodKey::Available(_))
        ));
    }

    #[serial_test::serial]
    #[tokio::test]
    async fn a_retried_key_that_is_there_but_cannot_sign_stays_unavailable() {
        let fixture = fixture().await;
        let key = fixture.create_key().await;
        let method = fixture.add(&key).await;
        fixture.disable(&key).await;
        fixture.sign(&method).await;

        fixture.retry().await;

        assert!(matches!(
            fixture.method_key(&method).await,
            Some(MethodKey::Unavailable(_))
        ));
    }

    #[serial_test::serial]
    #[tokio::test]
    async fn a_key_that_stays_unavailable_is_left_to_retry() {
        let fixture = fixture().await;
        let key = fixture.create_key().await;
        fixture.add(&key).await;
        fixture.keys.unreachable.lock().unwrap().insert(key);
        fixture.restart().await;

        let left = fixture.retry().await;

        assert!(left);
    }

    #[serial_test::serial]
    #[tokio::test]
    async fn a_key_gone_from_its_source_is_not_left_to_retry() {
        let fixture = fixture().await;
        let key = fixture.create_key().await;
        let method = fixture.add(&key).await;
        fixture.delete(&key).await;
        fixture.sign(&method).await;

        let left = fixture.retry().await;

        assert!(!left);
    }

    #[serial_test::serial]
    #[tokio::test]
    async fn retrying_asks_for_no_available_key() {
        let fixture = fixture().await;
        let healthy = fixture.create_key().await;
        fixture.add(&healthy).await;
        let failing = fixture.create_key().await;
        let failing_method = fixture.add(&failing).await;
        fixture.disable(&failing).await;
        fixture.sign(&failing_method).await;
        fixture.keys.asked_for.lock().unwrap().clear();

        fixture.retry().await;

        assert_eq!(*fixture.keys.asked_for.lock().unwrap(), [failing]);
    }

    #[serial_test::serial]
    #[tokio::test]
    async fn a_retry_started_before_a_key_is_added_keeps_it() {
        let fixture = fixture().await;
        let first = fixture.create_key().await;
        fixture.add(&first).await;
        fixture.keys.unreachable.lock().unwrap().insert(first.clone());
        fixture.restart().await;
        *fixture.keys.paused.lock().unwrap() = Some(first);
        let retry = tokio::spawn({
            let identity = fixture.identity.clone();
            let keys = fixture.keys.clone();
            async move { retry_unavailable_keys(&identity, keys.as_ref()).await }
        });
        fixture.keys.asked.notified().await;
        let second = fixture.add(&fixture.create_key().await).await;
        fixture.keys.resumed.notify_one();

        retry.await.unwrap().unwrap();

        assert!(matches!(
            fixture.method_key(&second).await,
            Some(MethodKey::Available(_))
        ));
    }

    #[serial_test::serial]
    #[tokio::test]
    async fn publishing_a_key_adds_it_to_the_document_named_by_its_thumbprint() {
        let fixture = fixture().await;
        let key = fixture.create_key().await;

        let method = fixture.add(&key).await;

        let thumbprint = fixture.signer(&key).public_jwk().thumbprint_sha256().unwrap();
        assert_eq!(method.fragment(), Some(thumbprint.as_str()));
        assert_eq!(
            published_keys(&fixture.identity).await.unwrap(),
            HashMap::from([(key, method)])
        );
    }

    #[serial_test::serial]
    #[tokio::test]
    async fn a_published_key_does_not_sign_for_its_algorithm() {
        let fixture = fixture().await;

        fixture.add(&fixture.create_key().await).await;

        assert_eq!(fixture.es256_signing_method().await, configured_es256_method());
    }

    #[serial_test::serial]
    #[tokio::test]
    async fn a_published_key_signs_for_its_verification_method() {
        let fixture = fixture().await;
        let key = fixture.create_ml_dsa_key().await;
        let method = fixture.add(&key).await;
        let signer =
            SubjectSigner::for_method(fixture.identity.services.subject.clone(), method, JwsAlgorithm::MlDsa65);

        let signature = signer.sign(b"message").await.unwrap();

        assert!(DefaultVerifier
            .verify(
                JwsAlgorithm::MlDsa65,
                b"message",
                &signature,
                fixture.signer(&key).public_jwk()
            )
            .is_ok());
    }

    #[serial_test::serial]
    #[tokio::test]
    async fn an_algorithm_without_a_configured_key_has_no_signing_method() {
        let fixture = fixture().await;

        fixture.add(&fixture.create_ml_dsa_key().await).await;

        let signing_method = fixture
            .identity
            .services
            .subject
            .get_verification_method_id(StorageKey::new(SupportedDidMethod::Web, JwsAlgorithm::MlDsa65))
            .await;
        assert_eq!(signing_method, None);
    }

    #[serial_test::serial]
    #[tokio::test]
    async fn publishing_a_key_without_a_did_web_document_publishes_nothing() {
        let fixture = fixture().await;
        let key = fixture.create_key().await;
        let identity = identity().await;

        let method = publish_key(&identity, &key, fixture.signer(&key)).await.unwrap();

        assert_eq!(method, None);
        assert!(published_keys(&identity).await.unwrap().is_empty());
    }

    #[serial_test::serial]
    #[tokio::test]
    async fn withdrawing_a_key_removes_its_verification_method() {
        let fixture = fixture().await;
        let key = fixture.create_key().await;
        fixture.add(&key).await;

        withdraw_key(&fixture.identity, &key).await.unwrap();

        assert!(published_keys(&fixture.identity).await.unwrap().is_empty());
    }

    #[serial_test::serial]
    #[tokio::test]
    async fn withdrawing_a_key_no_document_has_changes_nothing() {
        let fixture = fixture().await;
        let published = fixture.create_key().await;
        let method = fixture.add(&published).await;
        let key = fixture.create_key().await;

        let result = withdraw_key(&fixture.identity, &key).await;

        assert!(result.is_ok(), "{result:?}");
        let keys = published_keys(&fixture.identity).await.unwrap();
        assert_eq!(keys, HashMap::from([(published, method)]));
    }

    #[serial_test::serial]
    #[tokio::test]
    async fn every_document_of_a_did_method_keeps_its_signing_method() {
        let identity = identity().await;
        let mut configuration = config().clone();
        configuration.did_methods = [(
            SupportedDidMethod::Jwk,
            ToggleOptions {
                enabled: true,
                preferred: Some(true),
            },
        )]
        .into();
        let enabled = ToggleOptions {
            enabled: true,
            preferred: None,
        };
        configuration.signing_algorithms_supported = [
            (jsonwebtoken::Algorithm::ES256, enabled.clone()),
            (jsonwebtoken::Algorithm::EdDSA, enabled),
        ]
        .into();
        initialize_documents(&identity, &configuration, &NoKeys).await.unwrap();

        // `did:jwk` has a document per algorithm, and startup synchronizes the subject with both.
        load_signing_keys(&identity, &NoKeys).await.unwrap();

        let subject = &identity.services.subject;
        let mut algorithms = Vec::new();
        for algorithm in [JwsAlgorithm::ES256, JwsAlgorithm::EdDSA] {
            if subject
                .get_verification_method_id(StorageKey::new(SupportedDidMethod::Jwk, algorithm))
                .await
                .is_some()
            {
                algorithms.push(algorithm);
            }
        }
        assert_eq!(algorithms, [JwsAlgorithm::ES256, JwsAlgorithm::EdDSA]);
    }
}
