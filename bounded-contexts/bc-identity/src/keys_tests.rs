//! The keys of the `did:web` document through the facade, on a real `EventSourcingDB`, with the signing cache of the
//! subject of the services: adding keys of a key source, selecting and deselecting them, loading them at start, and
//! retrying those that cannot be had. Ported from the tests of `document/keys.rs` of the context before.

use super::*;
use crate::access::Access;
use crate::configuration::SubjectSigningCache;
use crate::facade::{Identity, IdentityError, Settings, READ_YOUR_WRITES};
use crate::key_source::NoKeys;
use crate::services::IdentityServices;
use crate::test_database::Database;
use agent_secret_manager::signer::SubjectSigner;
use agent_shared::config::{config, ToggleOptions};
use async_trait::async_trait;
use identity_kit::jose::{CompactJws, DefaultVerifier, JwsAlgorithm, JwsVerifier, KeyType};
use identity_kit::keys::{InMemoryKeyStore, KeySigner, KeySpec, KeyStore};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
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
        let paused = self.paused.lock().unwrap().as_deref() == Some(id);
        if paused {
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
    _database: Database,
    identity: Arc<Identity>,
    services: Arc<IdentityServices>,
    keys: Arc<TestKeys>,
}

/// The configuration of the tests, with only `did:web` enabled.
fn did_web_only() -> agent_shared::config::ApplicationConfiguration {
    let mut configuration = config().clone();
    configuration.did_methods = [(
        SupportedDidMethod::Web,
        ToggleOptions {
            enabled: true,
            preferred: Some(true),
        },
    )]
    .into();
    configuration
}

/// The identity context on a database of its own, with the signing cache of the subject of its services, and an empty
/// key source; with an enabled `did:web` document, if `with_did_web`.
async fn start(with_did_web: bool) -> Fixture {
    start_waiting(with_did_web, READ_YOUR_WRITES).await
}

/// As [`start`], with commands that wait for their read model for at most `read_your_writes`.
async fn start_waiting(with_did_web: bool, read_your_writes: Duration) -> Fixture {
    let database = Database::start().await;
    let services = IdentityServices::default();
    let settings = Settings {
        signing_cache: Arc::new(SubjectSigningCache(Arc::clone(&services.subject))),
        read_your_writes,
        ..Settings::isolated(Arc::clone(&services))
    };
    let identity = Arc::new(
        Identity::start(database.client(), "https://unicore.test", settings)
            .await
            .unwrap(),
    );
    if with_did_web {
        identity.ensure_documents(&did_web_only(), &NoKeys).await.unwrap();
    }
    Fixture {
        _database: database,
        identity,
        services,
        keys: Arc::default(),
    }
}

/// An identity with an enabled `did:web` document, and an empty key source.
async fn fixture() -> Fixture {
    start(true).await
}

impl Fixture {
    /// A new ES256 key in the key source, by id.
    async fn create_key(&self) -> String {
        self.create_key_for(KeyType::P256, JwsAlgorithm::ES256).await
    }

    /// A new ML-DSA-65 key in the key source, by id. No configured issuer key signs with ML-DSA-65.
    async fn create_ml_dsa_key(&self) -> String {
        self.create_key_for(KeyType::Akp, JwsAlgorithm::MlDsa65).await
    }

    async fn create_key_for(&self, key_type: KeyType, algorithm: JwsAlgorithm) -> String {
        let store: Arc<dyn KeyStore> = Arc::new(InMemoryKeyStore::new());
        let key = store.generate(KeySpec::new(key_type, algorithm)).await.unwrap();
        let id = key.to_string();
        let signer = KeySigner::new(store, key, algorithm).await.unwrap();
        self.keys.keys.lock().unwrap().insert(id.clone(), signer);
        id
    }

    fn signer(&self, key_id: &str) -> KeySigner<Arc<dyn KeyStore>> {
        self.keys.keys.lock().unwrap()[key_id].clone()
    }

    async fn add(&self, key_id: &str) -> DidUrl {
        self.identity
            .add_key_to_document(&Access::internal(), self.keys.as_ref(), key_id)
            .await
            .unwrap()
    }

    async fn select(&self, method: &DidUrl) {
        self.identity
            .select_signing_key(&Access::internal(), method)
            .await
            .unwrap();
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
        self.sign_with(method, JwsAlgorithm::ES256).await;
    }

    async fn sign_with(&self, method: &DidUrl, algorithm: JwsAlgorithm) {
        let _ = self
            .services
            .subject
            .sign_for_method(method, algorithm, b"message")
            .await;
    }

    /// Forgets what the subject knows, as a restart does, and loads the keys again as the start does.
    async fn restart(&self) {
        let subject = &self.services.subject;
        subject.retain_method_keys(|_| false).await;
        subject.verification_method_ids.lock().await.clear();
        self.identity.load_signing_keys(self.keys.as_ref()).await;
    }

    async fn retry(&self) -> bool {
        self.identity.retry_unavailable_keys(self.keys.as_ref()).await
    }

    /// The verification method that signs for ES256 in the `did:web` document now.
    async fn es256_signing_method(&self) -> DidUrl {
        self.services
            .subject
            .get_verification_method_id(StorageKey::new(SupportedDidMethod::Web, JwsAlgorithm::ES256))
            .await
            .unwrap()
    }

    /// The verification method that signs for ML-DSA-65 in the `did:web` document now, if any.
    async fn ml_dsa_signing_method(&self) -> Option<DidUrl> {
        self.services
            .subject
            .get_verification_method_id(StorageKey::new(SupportedDidMethod::Web, JwsAlgorithm::MlDsa65))
            .await
    }

    async fn method_key(&self, method: &DidUrl) -> Option<MethodKey> {
        self.services.subject.method_key(method).await
    }
}

/// The verification method of the configured ES256 issuer key of the tests in the `did:web` document.
fn configured_es256_method() -> DidUrl {
    "did:web:my-domain.example.org#oOY2dMVU7GK5al1q7EAxuoYloxMQlv5ZNZOatiUXQHg"
        .parse()
        .unwrap()
}

#[serial_test::serial]
#[tokio::test]
async fn adding_a_key_names_its_verification_method_by_its_thumbprint() {
    let fixture = fixture().await;
    let key = fixture.create_key().await;

    let method = fixture.add(&key).await;

    let thumbprint = fixture.signer(&key).public_jwk().thumbprint_sha256().unwrap();
    assert_eq!(method.fragment(), Some(thumbprint.as_str()));
}

#[serial_test::serial]
#[tokio::test]
async fn adding_a_key_without_a_did_web_document_fails() {
    let fixture = start(false).await;
    let key = fixture.create_key().await;

    let result = fixture
        .identity
        .add_key_to_document(&Access::internal(), fixture.keys.as_ref(), &key)
        .await;

    assert!(matches!(result, Err(IdentityError::NoDidWebDocument)), "{result:?}");
}

#[serial_test::serial]
#[tokio::test]
async fn adding_an_unknown_key_fails() {
    let fixture = fixture().await;

    let result = fixture
        .identity
        .add_key_to_document(&Access::internal(), fixture.keys.as_ref(), "missing")
        .await;

    assert!(
        matches!(result, Err(IdentityError::Key(KeySourceError::NotFound(_)))),
        "{result:?}"
    );
}

#[serial_test::serial]
#[tokio::test]
async fn an_added_key_can_be_selected_right_away() {
    let fixture = fixture().await;
    let method = fixture.add(&fixture.create_key().await).await;

    let result = fixture.identity.select_signing_key(&Access::internal(), &method).await;

    assert!(result.is_ok(), "{result:?}");
}

#[serial_test::serial]
#[tokio::test]
async fn an_added_key_does_not_sign_until_it_is_selected() {
    let fixture = fixture().await;

    fixture.add(&fixture.create_key().await).await;

    assert_eq!(fixture.es256_signing_method().await, configured_es256_method());
}

#[serial_test::serial]
#[tokio::test]
async fn selecting_a_key_signs_with_it_right_away() {
    let fixture = fixture().await;
    let method = fixture.add(&fixture.create_key().await).await;

    fixture.select(&method).await;

    assert_eq!(fixture.es256_signing_method().await, method);
}

#[serial_test::serial]
#[tokio::test]
async fn deselecting_a_key_signs_with_the_configured_key_right_away() {
    let fixture = fixture().await;
    let method = fixture.add(&fixture.create_key().await).await;
    fixture.select(&method).await;

    fixture
        .identity
        .deselect_signing_key(&Access::internal(), JwsAlgorithm::ES256)
        .await
        .unwrap();

    assert_eq!(fixture.es256_signing_method().await, configured_es256_method());
}

#[serial_test::serial]
#[tokio::test]
async fn selecting_a_key_of_an_unknown_did_fails() {
    let fixture = fixture().await;

    let result = fixture
        .identity
        .select_signing_key(&Access::internal(), &"did:web:other.example#key".parse().unwrap())
        .await;

    assert!(
        matches!(&result, Err(IdentityError::UnknownDid(did)) if did == "did:web:other.example"),
        "{result:?}"
    );
}

#[serial_test::serial]
#[tokio::test]
async fn selecting_a_key_that_is_not_available_fails() {
    let fixture = fixture().await;
    let key = fixture.create_key().await;
    let method = fixture.add(&key).await;
    fixture.disable(&key).await;
    fixture.sign(&method).await;

    let result = fixture.identity.select_signing_key(&Access::internal(), &method).await;

    assert!(
        matches!(result, Err(IdentityError::KeyNotAvailable { .. })),
        "{result:?}"
    );
}

#[serial_test::serial]
#[tokio::test]
async fn a_selected_key_signs() {
    let fixture = fixture().await;
    let method = fixture.add(&fixture.create_key().await).await;
    fixture.select(&method).await;

    fixture.restart().await;

    assert_eq!(fixture.es256_signing_method().await, method);
}

#[serial_test::serial]
#[tokio::test]
async fn a_selected_key_that_is_not_available_does_not_sign() {
    let fixture = fixture().await;
    let key = fixture.create_key().await;
    let method = fixture.add(&key).await;
    fixture.select(&method).await;
    fixture.delete(&key).await;

    fixture.restart().await;

    assert_eq!(fixture.es256_signing_method().await, configured_es256_method());
}

#[serial_test::serial]
#[tokio::test]
async fn a_selected_key_that_left_the_document_does_not_sign() {
    let fixture = fixture().await;
    let mut document = fixture
        .identity
        .documents(&Access::internal(), Some(SupportedDidMethod::Web))
        .await
        .unwrap()
        .remove(0);
    document.signing_methods.insert(
        JwsAlgorithm::ES256,
        "did:web:my-domain.example.org#replaced-key".parse().unwrap(),
    );

    let methods = signing_methods(&document, &fixture.services.subject).await;

    assert!(methods.contains(&(JwsAlgorithm::ES256, configured_es256_method())));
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
    fixture.services.subject.retain_method_keys(|_| false).await;

    fixture.identity.load_signing_keys(&NoKeys).await;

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
async fn a_selected_key_that_fails_to_sign_stops_signing() {
    let fixture = fixture().await;
    let key = fixture.create_key().await;
    let method = fixture.add(&key).await;
    fixture.select(&method).await;
    fixture.disable(&key).await;
    fixture.sign(&method).await;

    fixture.retry().await;

    assert_eq!(fixture.es256_signing_method().await, configured_es256_method());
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
        let identity = Arc::clone(&fixture.identity);
        let keys = Arc::clone(&fixture.keys);
        async move { identity.retry_unavailable_keys(keys.as_ref()).await }
    });
    fixture.keys.asked.notified().await;
    let second = fixture.add(&fixture.create_key().await).await;
    fixture.keys.resumed.notify_one();

    retry.await.unwrap();

    assert!(matches!(
        fixture.method_key(&second).await,
        Some(MethodKey::Available(_))
    ));
}

#[serial_test::serial]
#[tokio::test]
async fn finds_the_verification_method_of_a_key_that_is_not_selected() {
    let fixture = fixture().await;
    let key = fixture.create_key().await;
    let method = fixture.add(&key).await;

    let found = fixture.identity.verification_method_of_key(&key).await.unwrap();

    assert_eq!(found, Some(method));
}

/// A key just added is in use although the read model does not show it yet.
#[serial_test::serial]
#[tokio::test]
async fn finds_the_verification_method_of_a_key_the_read_model_does_not_show() {
    let fixture = start_waiting(true, Duration::from_millis(50)).await;
    let key = fixture.create_key().await;
    while fixture.identity.did_web_document().await.is_none() {
        tokio::task::yield_now().await;
    }
    let held = fixture.identity.inner.documents.hold.lock().await;
    let method = fixture.add(&key).await;

    let found = fixture.identity.verification_method_of_key(&key).await.unwrap();

    assert_eq!(found, Some(method));
    drop(held);
}

#[serial_test::serial]
#[tokio::test]
async fn reports_a_selected_key_that_is_not_available() {
    let fixture = fixture().await;
    let key = fixture.create_key().await;
    let method = fixture.add(&key).await;
    fixture.select(&method).await;
    fixture.disable(&key).await;
    fixture.sign(&method).await;
    fixture.retry().await;

    let signing_keys = fixture.identity.signing_keys(&Access::internal()).await.unwrap();

    let es256 = signing_keys
        .into_iter()
        .find(|signing_key| signing_key.algorithm == JwsAlgorithm::ES256)
        .unwrap();
    assert_eq!(
        (
            es256.verification_method_id,
            es256.selected_verification_method_id,
            es256.problem.is_some()
        ),
        (configured_es256_method(), Some(method), true)
    );
}

/// The linked domains are due for renewal, but an added key of the document cannot sign: the renewal fails, the
/// published credentials stay, and the maintenance does not fail. Ported from the test of `service/lifecycle.rs` of
/// the context before.
#[serial_test::serial]
#[tokio::test]
async fn linked_domains_due_for_renewal_with_a_key_that_cannot_sign_do_not_fail_maintenance() {
    use agent_secret_manager::subject::Subject;
    use std::sync::atomic::{AtomicI64, Ordering};

    let now = Arc::new(AtomicI64::new(0));
    let services = Arc::new(IdentityServices {
        linkage_clock: {
            let now = Arc::clone(&now);
            Arc::new(move || chrono::DateTime::from_timestamp(now.load(Ordering::SeqCst), 0).unwrap())
        },
        ..IdentityServices::new(
            Arc::new(Subject::new().await),
            "https://my-domain.example.org/".parse().unwrap(),
        )
    });
    let database = Database::start().await;
    let settings = Settings {
        signing_cache: Arc::new(SubjectSigningCache(Arc::clone(&services.subject))),
        ..Settings::isolated(Arc::clone(&services))
    };
    let identity = Identity::start(database.client(), "https://unicore.test", settings)
        .await
        .unwrap();
    identity.ensure_documents(&did_web_only(), &NoKeys).await.unwrap();
    let access = Access::internal();
    identity
        .add_linked_domains(&access, vec!["https://my-domain.example.org".parse().unwrap()])
        .await
        .unwrap();
    let keys = TestKeys::default();
    let store: Arc<dyn KeyStore> = Arc::new(InMemoryKeyStore::new());
    let key = store
        .generate(KeySpec::new(KeyType::P256, JwsAlgorithm::ES256))
        .await
        .unwrap();
    let signer = KeySigner::new(store, key.clone(), JwsAlgorithm::ES256).await.unwrap();
    keys.keys.lock().unwrap().insert(key.to_string(), signer);
    identity
        .add_key_to_document(&access, &keys, key.as_str())
        .await
        .unwrap();
    // The key is gone after a restart: nothing signs for its verification method.
    services.subject.retain_method_keys(|_| false).await;
    identity.load_signing_keys(&NoKeys).await;
    let published = identity.did_configuration().await;
    now.store(chrono::TimeDelta::days(350).num_seconds(), Ordering::SeqCst);

    let result = identity.maintain_services().await;

    assert!(result.is_ok(), "{result:?}");
    assert_eq!(
        serde_json::to_value(identity.did_configuration().await).unwrap(),
        serde_json::to_value(published).unwrap()
    );
}

/// A deselected and then a removed key no longer sign once the requests have answered, while the `documents` read
/// model has not caught up: the signing cache is told the documents as their events say.
#[serial_test::serial]
#[tokio::test]
async fn a_deselected_or_removed_key_no_longer_signs_while_the_read_model_lags() {
    let database = Database::start().await;
    let services = IdentityServices::default();
    let settings = Settings {
        signing_cache: Arc::new(SubjectSigningCache(Arc::clone(&services.subject))),
        read_your_writes: std::time::Duration::from_millis(1),
        ..Settings::isolated(Arc::clone(&services))
    };
    let identity = Arc::new(
        Identity::start(database.client(), "https://unicore.test", settings)
            .await
            .unwrap(),
    );
    identity.ensure_documents(&did_web_only(), &NoKeys).await.unwrap();
    let fixture = Fixture {
        _database: database,
        identity,
        services,
        keys: Arc::default(),
    };
    let key_id = fixture.create_key().await;
    let method = fixture.add(&key_id).await;
    fixture.select(&method).await;
    let signing = || {
        fixture
            .services
            .subject
            .get_verification_method_id(StorageKey::new(SupportedDidMethod::Web, JwsAlgorithm::ES256))
    };
    assert_eq!(signing().await, Some(method.clone()));
    // The commands waited for the read model only briefly; it catches up with the selection before it is held.
    while !fixture
        .identity
        .documents(&Access::internal(), Some(SupportedDidMethod::Web))
        .await
        .unwrap()
        .iter()
        .any(|document| document.signing_methods.get(&JwsAlgorithm::ES256) == Some(&method))
    {
        tokio::task::yield_now().await;
    }

    let held = fixture.identity.inner.documents.hold.lock().await;
    fixture
        .identity
        .deselect_signing_key(&Access::internal(), JwsAlgorithm::ES256)
        .await
        .unwrap();
    assert_ne!(signing().await, Some(method.clone()), "the configured key signs");
    fixture
        .identity
        .remove_key_from_document(&Access::internal(), &method)
        .await
        .unwrap();
    assert!(
        fixture.services.subject.method_key(&method).await.is_none(),
        "the key of the removed method is forgotten"
    );
    drop(held);
}

#[serial_test::serial]
#[tokio::test]
async fn a_selected_key_signs_for_an_unconfigured_algorithm() {
    let fixture = fixture().await;
    let key = fixture.create_ml_dsa_key().await;
    let method = fixture.add(&key).await;
    assert_eq!(fixture.ml_dsa_signing_method().await, None);
    fixture.select(&method).await;

    for restarted in [false, true] {
        if restarted {
            fixture.restart().await;
        }
        let signer = SubjectSigner::new(
            Arc::clone(&fixture.services.subject),
            SupportedDidMethod::Web,
            JwsAlgorithm::MlDsa65,
        )
        .await
        .unwrap();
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
}

/// Nothing else signs for ML-DSA-65, so its signatures fail rather than its method going missing.
#[serial_test::serial]
#[tokio::test]
async fn an_unconfigured_algorithm_keeps_its_selected_key_while_it_cannot_sign() {
    let fixture = fixture().await;
    let key = fixture.create_ml_dsa_key().await;
    let method = fixture.add(&key).await;
    fixture.select(&method).await;
    fixture.disable(&key).await;
    fixture.sign_with(&method, JwsAlgorithm::MlDsa65).await;

    fixture.retry().await;

    assert_eq!(fixture.ml_dsa_signing_method().await, Some(method));
}

#[serial_test::serial]
#[tokio::test]
async fn deselecting_an_unconfigured_algorithm_leaves_it_without_a_signing_method() {
    let fixture = fixture().await;
    let method = fixture.add(&fixture.create_ml_dsa_key().await).await;
    fixture.select(&method).await;

    fixture
        .identity
        .deselect_signing_key(&Access::internal(), JwsAlgorithm::MlDsa65)
        .await
        .unwrap();

    assert_eq!(fixture.ml_dsa_signing_method().await, None);
}

/// `did:jwk` has a document per algorithm, and the start synchronizes the subject with both.
#[serial_test::serial]
#[tokio::test]
async fn every_document_of_a_did_method_keeps_its_signing_method() {
    let fixture = start(false).await;
    let enabled = |preferred| ToggleOptions {
        enabled: true,
        preferred,
    };
    let mut configuration = config().clone();
    configuration.did_methods = [(SupportedDidMethod::Jwk, enabled(Some(true)))].into();
    configuration.signing_algorithms_supported = [
        (jsonwebtoken::Algorithm::ES256, enabled(None)),
        (jsonwebtoken::Algorithm::EdDSA, enabled(None)),
    ]
    .into();
    fixture
        .identity
        .ensure_documents(&configuration, &NoKeys)
        .await
        .unwrap();

    fixture.restart().await;

    for algorithm in [JwsAlgorithm::ES256, JwsAlgorithm::EdDSA] {
        let method = fixture
            .services
            .subject
            .get_verification_method_id(StorageKey::new(SupportedDidMethod::Jwk, algorithm))
            .await;
        assert!(method.is_some(), "{algorithm}");
    }
}

/// The domain linkage credentials are signed with every method of the `did:web` document, an ML-DSA one too.
#[serial_test::serial]
#[tokio::test]
async fn domain_linkage_signs_with_an_ml_dsa_method() {
    let fixture = fixture().await;
    let key = fixture.create_ml_dsa_key().await;
    fixture.add(&key).await;

    fixture
        .identity
        .add_linked_domains(
            &Access::internal(),
            vec!["https://my-domain.example.org".parse().unwrap()],
        )
        .await
        .unwrap();

    let configuration = serde_json::to_value(fixture.identity.did_configuration().await.unwrap()).unwrap();
    let signed_by_the_key = configuration["linked_dids"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|credential| {
            CompactJws::decode(credential.as_str().unwrap())
                .unwrap()
                .verify(&DefaultVerifier, fixture.signer(&key).public_jwk())
                .is_ok()
        })
        .count();
    assert_eq!(signed_by_the_key, 1, "{configuration}");
}
