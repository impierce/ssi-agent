//! The facade against a real `EventSourcingDB`. Every test starts a database of its own, see
//! [`crate::test_database`]: the binary that `EVENTSOURCINGDB_BINARY` names, or else a container. The key providers are
//! [`FakeProvider`]s, which record what they are asked.

use crate::access::Access;
use crate::adapter::test_utils::InMemoryFactory;
use crate::error::{KeyError, KeyProviderError};
use crate::facade::{KeyManagement, KeyManagementError, RecordFailure, RecordedKey, Settings, SigningKeyError};
use crate::key::key_id;
use crate::key_providers::RemoveKeyProvider;
use crate::settings::tests::stackit;
use crate::test_database::Database;
use crate::test_utils::{Failures, FakeProvider, Gate};
use crate::usage::{KeyUsage, KeyUsageError, Unused};
use crate::values::{KeyProviderAdapter, KeyProviderAdapters, KeyProviderType, KeyReference, KeyRefusal};
use crate::Id;
use architecturekit::eventsourcingdb::request_options::ReadEventsOptions;
use architecturekit::eventsourcingdb::Event as StoredEvent;
use async_trait::async_trait;
use eventsourcingdb::StoreFailure;
use futures::TryStreamExt as _;
use identity_kit::jose::{encode_compact, CompactJws, DefaultVerifier, JwsAlgorithm, JwsHeader, KeyType};
use identity_kit::keys::{KeySpec, KeyStore as _};
use shared_kernel::authorization::{
    Actor, AuthorizationChecker, AuthorizationError, AuthorizationOperation, AuthorizationRequest, Caller,
};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

const SOURCE: &str = "https://unicore.test";
const IN_MEMORY: KeyProviderType = KeyProviderType::InMemory;

/// The context on `database`, under the `development` profile, with `provider` as the in-memory provider.
async fn start_with(database: &Database, provider: &Arc<FakeProvider>, key_usage: Arc<dyn KeyUsage>) -> KeyManagement {
    let adapters = KeyProviderAdapters::from([(IN_MEMORY, Arc::clone(provider) as Arc<dyn KeyProviderAdapter>)]);
    KeyManagement::start(
        database.client(),
        SOURCE,
        Settings {
            development_providers_allowed: true,
            adapters,
            key_usage,
        },
    )
    .await
    .unwrap()
}

async fn start(database: &Database, provider: &Arc<FakeProvider>) -> KeyManagement {
    start_with(database, provider, Arc::new(Unused)).await
}

fn internal() -> &'static Access {
    static INTERNAL: LazyLock<Access> = LazyLock::new(Access::internal);
    &INTERNAL
}

/// The context with the in-memory provider added.
async fn with_provider(database: &Database, provider: &Arc<FakeProvider>) -> KeyManagement {
    let key_management = start(database, provider).await;
    key_management
        .add_key_provider(internal(), IN_MEMORY, "Local keys", None)
        .await
        .unwrap();
    key_management
}

/// Every event stored below `/key-management`, oldest first.
async fn stored(database: &Database) -> Vec<StoredEvent> {
    database
        .client()
        .read_events(
            "/key-management",
            Some(ReadEventsOptions {
                recursive: true,
                ..Default::default()
            }),
        )
        .await
        .unwrap()
        .try_collect()
        .await
        .unwrap()
}

/// Generates a key in the provider under `label`, as if it had been created there before.
async fn put(provider: &FakeProvider, label: &str) {
    provider
        .store
        .generate(KeySpec::new(KeyType::P256, JwsAlgorithm::ES256).with_label(label))
        .await
        .unwrap();
}

async fn ids(key_management: &KeyManagement) -> Vec<String> {
    key_management
        .keys(internal())
        .await
        .unwrap()
        .into_iter()
        .map(|key| key.id)
        .collect()
}

#[tokio::test]
#[allow(clippy::too_many_lines, reason = "every use case in turn, on one database")]
async fn serves_the_use_cases_of_the_routes_and_of_identity() {
    let database = Database::start().await;
    let provider = Arc::new(FakeProvider::default());
    let key_management = start(&database, &provider).await;
    let access = Access::internal();

    let added = key_management
        .add_key_provider(&access, IN_MEMORY, "  Local keys ", None)
        .await
        .unwrap();
    assert_eq!(added.name, "Local keys");
    let providers = key_management.key_providers(&access).await.unwrap();
    assert_eq!(
        providers
            .iter()
            .map(|item| (item.provider_type, item.name.as_str()))
            .collect::<Vec<_>>(),
        [(IN_MEMORY, "Local keys")]
    );
    assert!(key_management
        .test_key_provider_connection(&access, IN_MEMORY)
        .await
        .unwrap()
        .is_ok());
    assert_eq!(
        key_management
            .key_provider_keys(&access, IN_MEMORY)
            .await
            .unwrap()
            .unwrap()
            .keys,
        []
    );

    let created = key_management
        .create_key(&access, IN_MEMORY, JwsAlgorithm::ES256, Some("issuer".to_string()))
        .await
        .unwrap();
    assert_eq!(created.id, key_id(IN_MEMORY, None, "issuer").as_str());
    assert_eq!(
        created.reference.public_key,
        provider.store.public_jwk(&"issuer".into()).await.unwrap()
    );
    // The key signs as soon as the request that created it has answered.
    let signer = key_management.signing_key(&created.id).await.unwrap();
    let token = encode_compact(&JwsHeader::new(JwsAlgorithm::ES256), b"{}", &signer)
        .await
        .unwrap();
    assert!(CompactJws::decode(&token)
        .unwrap()
        .verify(&DefaultVerifier, &created.reference.public_key)
        .is_ok());

    put(&provider, "signer").await;
    let adopted = key_management
        .adopt_key(&access, IN_MEMORY, "signer".to_string())
        .await
        .unwrap();
    assert_eq!(ids(&key_management).await, [created.id.clone(), adopted.id.clone()]);
    assert_eq!(key_management.key(&adopted.id).await, Some(adopted.reference.clone()));

    let removal = key_management.remove_key_provider(&access, IN_MEMORY).await;
    assert!(
        matches!(removal, Err(KeyManagementError::HasKeys(IN_MEMORY))),
        "{removal:?}"
    );

    key_management.delete_key(&access, &created.id).await.unwrap();
    key_management.delete_key(&access, &adopted.id).await.unwrap();
    assert!(provider.key_ids().is_empty());
    assert!(ids(&key_management).await.is_empty());
    assert!(matches!(
        key_management.signing_key(&created.id).await,
        Err(SigningKeyError::NotFound(_))
    ));
    let again = key_management.delete_key(&access, &created.id).await;
    assert!(matches!(again, Err(KeyManagementError::KeyNotFound(_))), "{again:?}");

    key_management.remove_key_provider(&access, IN_MEMORY).await.unwrap();
    assert!(key_management.key_providers(&access).await.unwrap().is_empty());

    let events = stored(&database).await;
    let written: Vec<(&str, &str)> = events.iter().map(|event| (event.subject(), event.ty())).collect();
    let created_subject = format!("/key-management/key/{}", created.id);
    let adopted_subject = format!("/key-management/key/{}", adopted.id);
    assert_eq!(
        written,
        [
            (
                "/key-management/key-providers",
                "com.impierce.unicore.key-management.key-providers.added"
            ),
            (
                created_subject.as_str(),
                "com.impierce.unicore.key-management.key.created"
            ),
            (
                adopted_subject.as_str(),
                "com.impierce.unicore.key-management.key.adopted"
            ),
            (
                created_subject.as_str(),
                "com.impierce.unicore.key-management.key.deleted"
            ),
            (
                adopted_subject.as_str(),
                "com.impierce.unicore.key-management.key.deleted"
            ),
            (
                "/key-management/key-providers",
                "com.impierce.unicore.key-management.key-providers.removed"
            ),
        ]
    );
    assert!(events.iter().all(|event| event.source() == SOURCE));
}

/// Two requests that adopt one provider key at the same time decide on one subject: one records it, the other fails
/// with a conflict or as recorded, and the key is listed once.
#[tokio::test]
async fn two_adoptions_of_one_key_record_it_once() {
    let database = Database::start().await;
    let provider = Arc::new(FakeProvider::default());
    let key_management = with_provider(&database, &provider).await;
    put(&provider, "issuer").await;

    let (first, second) = tokio::join!(
        key_management.adopt_key(internal(), IN_MEMORY, "issuer".to_string()),
        key_management.adopt_key(internal(), IN_MEMORY, "issuer".to_string()),
    );

    let outcomes = [&first, &second];
    assert_eq!(
        outcomes.iter().filter(|outcome| outcome.is_ok()).count(),
        1,
        "{outcomes:?}"
    );
    assert!(outcomes.iter().any(|outcome| matches!(
        outcome,
        Err(KeyManagementError::Store(StoreFailure::Conflict)
            | KeyManagementError::AlreadyRecorded(_)
            | KeyManagementError::Key(KeyError::AlreadyRecorded))
    )));
    assert_eq!(ids(&key_management).await.len(), 1);
    let again = key_management
        .adopt_key(internal(), IN_MEMORY, "issuer".to_string())
        .await;
    assert!(
        matches!(again, Err(KeyManagementError::AlreadyRecorded(_))),
        "{again:?}"
    );
}

/// Another version of a recorded key is the same key: its ID is the same, so adopting it is refused.
#[tokio::test]
async fn another_version_of_a_recorded_key_is_recorded_already() {
    let database = Database::start().await;
    let provider = Arc::new(FakeProvider::versioned());
    let key_management = with_provider(&database, &provider).await;
    let created = key_management
        .create_key(internal(), IN_MEMORY, JwsAlgorithm::ES256, Some("issuer".to_string()))
        .await
        .unwrap();
    assert_eq!(created.reference.provider_key_id.as_str(), "issuer/1");
    assert_eq!(
        provider.find_key("issuer").await.unwrap().unwrap().as_str(),
        "issuer/2",
        "the provider names the key by another version now"
    );

    let adopted = key_management
        .adopt_key(internal(), IN_MEMORY, "issuer".to_string())
        .await;

    assert!(
        matches!(adopted, Err(KeyManagementError::AlreadyRecorded(_))),
        "{adopted:?}"
    );
}

/// Two deletions of one key at the same time delete it in the provider and record it once.
#[tokio::test]
async fn two_deletions_of_one_key_record_it_once() {
    let database = Database::start().await;
    let provider = Arc::new(FakeProvider::default());
    let key_management = with_provider(&database, &provider).await;
    let key = key_management
        .create_key(internal(), IN_MEMORY, JwsAlgorithm::ES256, None)
        .await
        .unwrap();

    let (first, second) = tokio::join!(
        key_management.delete_key(internal(), &key.id),
        key_management.delete_key(internal(), &key.id),
    );

    let outcomes = [&first, &second];
    assert!(outcomes.iter().any(|outcome| outcome.is_ok()), "{outcomes:?}");
    assert!(outcomes.iter().all(|outcome| matches!(
        outcome,
        Ok(())
            | Err(KeyManagementError::Store(StoreFailure::Conflict)
                | KeyManagementError::KeyNotFound(_)
                | KeyManagementError::Key(KeyError::NotFound))
    )));
    let deletions = stored(&database)
        .await
        .iter()
        .filter(|event| event.ty().ends_with("key.deleted"))
        .count();
    assert_eq!(deletions, 1);
}

/// A deletion records only the deletion of the record it read: a key deleted and adopted again while a deletion that
/// read it before waits for its provider stays recorded, and that deletion fails with a conflict.
#[tokio::test]
async fn a_deletion_keeps_a_key_recorded_again_meanwhile() {
    let database = Database::start().await;
    let provider = Arc::new(FakeProvider::default());
    let key_management = Arc::new(with_provider(&database, &provider).await);
    put(&provider, "issuer").await;
    let key = key_management
        .adopt_key(internal(), IN_MEMORY, "issuer".to_string())
        .await
        .unwrap();
    let gate = Arc::new(Gate::default());
    provider.fail(Failures {
        deletion_gate: Some(Arc::clone(&gate)),
        ..Failures::default()
    });
    let delayed = {
        let key_management = Arc::clone(&key_management);
        let id = key.id.clone();
        tokio::spawn(async move { key_management.delete_key(internal(), &id).await })
    };
    gate.entered().await;
    provider.fail(Failures::default());

    key_management.delete_key(internal(), &key.id).await.unwrap();
    put(&provider, "issuer").await;
    let again = key_management
        .adopt_key(internal(), IN_MEMORY, "issuer".to_string())
        .await
        .unwrap();
    gate.release();
    let deleted = delayed.await.unwrap();

    assert!(
        matches!(deleted, Err(KeyManagementError::Store(StoreFailure::Conflict))),
        "{deleted:?}"
    );
    assert_eq!(again.id, key.id);
    assert_eq!(ids(&key_management).await, std::slice::from_ref(&key.id));
    assert!(key_management.signing_key(&key.id).await.is_ok());
}

/// A key deleted and adopted again, as one whose deletion was cancelled in its provider, is recorded again under its
/// ID, and signs again.
#[tokio::test]
async fn a_deleted_key_adopted_again_keeps_its_id() {
    let database = Database::start().await;
    let provider = Arc::new(FakeProvider::default());
    let key_management = with_provider(&database, &provider).await;
    put(&provider, "issuer").await;
    let first = key_management
        .adopt_key(internal(), IN_MEMORY, "issuer".to_string())
        .await
        .unwrap();
    key_management.delete_key(internal(), &first.id).await.unwrap();
    put(&provider, "issuer").await;

    let again = key_management
        .adopt_key(internal(), IN_MEMORY, "issuer".to_string())
        .await
        .unwrap();

    assert_eq!(again.id, first.id);
    assert_eq!(ids(&key_management).await, std::slice::from_ref(&first.id));
    assert!(key_management.signing_key(&first.id).await.is_ok());
}

#[tokio::test]
async fn rebuilds_the_read_models_on_a_new_start() {
    let database = Database::start().await;
    let provider = Arc::new(FakeProvider::default());
    let key_management = with_provider(&database, &provider).await;
    let first = key_management
        .create_key(internal(), IN_MEMORY, JwsAlgorithm::ES256, Some("first".to_string()))
        .await
        .unwrap();
    let second = key_management
        .create_key(internal(), IN_MEMORY, JwsAlgorithm::EdDSA, Some("second".to_string()))
        .await
        .unwrap();
    key_management.delete_key(internal(), &first.id).await.unwrap();
    key_management.stop().await;

    let restarted = start(&database, &provider).await;

    assert_eq!(
        restarted.key_providers(internal()).await.unwrap(),
        key_management.key_providers(internal()).await.unwrap()
    );
    assert_eq!(restarted.keys(internal()).await.unwrap(), std::slice::from_ref(&second));
    assert!(restarted.signing_key(&second.id).await.is_ok());
}

/// A provider or key whose event would exceed 64 KiB is refused before anything is written, and a key is deleted
/// from its provider again.
#[tokio::test]
async fn refuses_events_too_large_before_anything_is_written() {
    let database = Database::start().await;
    let provider = Arc::new(FakeProvider::default());
    let key_management = start(&database, &provider).await;

    let added = key_management
        .add_key_provider(internal(), IN_MEMORY, &"n".repeat(64 * 1024), None)
        .await;
    assert!(
        matches!(added, Err(KeyManagementError::KeyProvider(KeyProviderError::TooLarge))),
        "{added:?}"
    );
    assert!(stored(&database).await.is_empty());

    key_management
        .add_key_provider(internal(), IN_MEMORY, "Local keys", None)
        .await
        .unwrap();
    let created = key_management
        .create_key(internal(), IN_MEMORY, JwsAlgorithm::ES256, Some("l".repeat(64 * 1024)))
        .await;
    assert!(
        matches!(created, Err(KeyManagementError::Key(KeyError::TooLarge))),
        "{created:?}"
    );
    assert!(provider.key_ids().is_empty());
    assert_eq!(stored(&database).await.len(), 1);
}

/// Refuses every operation named `self.0`, allows every other.
struct Refusing(&'static str);

#[async_trait]
impl AuthorizationChecker for Refusing {
    async fn is_authorized(&self, request: &AuthorizationRequest) -> Result<(), AuthorizationError> {
        let operation = match &request.operation {
            AuthorizationOperation::Command { operation_name, .. }
            | AuthorizationOperation::Query { operation_name, .. } => *operation_name,
        };
        if operation == self.0 {
            Err(AuthorizationError::Forbidden)
        } else {
            Ok(())
        }
    }
}

/// A use case whose question is refused asks its provider nothing and writes nothing, whichever of its questions is
/// refused.
#[tokio::test]
async fn asks_the_provider_nothing_before_every_question_is_answered() {
    let database = Database::start().await;
    let provider = Arc::new(FakeProvider::default());
    let key_management = with_provider(&database, &provider).await;
    put(&provider, "issuer").await;
    let key = key_management
        .adopt_key(internal(), IN_MEMORY, "issuer".to_string())
        .await
        .unwrap();
    let before = provider.calls().len();
    let events = stored(&database).await.len();
    let refused = |operation| Access::new(Arc::new(Refusing(operation)), Caller::Actor(actor()));
    let forbidden = |result: Result<(), KeyManagementError>| {
        assert!(
            matches!(
                result,
                Err(KeyManagementError::Authorization(AuthorizationError::Forbidden))
            ),
            "{result:?}"
        );
    };

    for operation in ["kms.key_providers.test_connection", "kms.key_providers.list"] {
        forbidden(
            key_management
                .test_key_provider_connection(&refused(operation), IN_MEMORY)
                .await
                .map(|_| ()),
        );
    }
    for operation in ["kms.key_providers.keys.list", "kms.key_providers.list"] {
        forbidden(
            key_management
                .key_provider_keys(&refused(operation), IN_MEMORY)
                .await
                .map(|_| ()),
        );
    }
    for operation in ["kms.keys.create", "kms.key_providers.list"] {
        forbidden(
            key_management
                .create_key(&refused(operation), IN_MEMORY, JwsAlgorithm::ES256, None)
                .await
                .map(|_| ()),
        );
    }
    for operation in ["kms.keys.adopt", "kms.key_providers.list"] {
        forbidden(
            key_management
                .adopt_key(&refused(operation), IN_MEMORY, "issuer".to_string())
                .await
                .map(|_| ()),
        );
    }
    forbidden(key_management.delete_key(&refused("kms.keys.delete"), &key.id).await);
    forbidden(
        key_management
            .add_key_provider(
                &refused("kms.key_providers.add"),
                KeyProviderType::AwsKmsAmbient,
                "AWS",
                None,
            )
            .await
            .map(|_| ()),
    );
    forbidden(
        key_management
            .remove_key_provider(&refused("kms.key_providers.remove"), IN_MEMORY)
            .await,
    );

    assert_eq!(provider.calls().len(), before, "{:?}", &provider.calls()[before..]);
    assert_eq!(stored(&database).await.len(), events);
}

/// Records every request it is asked, and allows it.
struct Capturing(Arc<Mutex<Vec<AuthorizationRequest>>>);

#[async_trait]
impl AuthorizationChecker for Capturing {
    async fn is_authorized(&self, request: &AuthorizationRequest) -> Result<(), AuthorizationError> {
        self.0.lock().unwrap().push(request.clone());
        Ok(())
    }
}

fn actor() -> Actor {
    Actor::user("user@example.test")
}

/// A request, with the ID of the key it concerns replaced.
fn normalized(request: &AuthorizationRequest, key_id: &str) -> String {
    let caller = match &request.caller {
        Caller::Actor(_) => "actor",
        Caller::Internal => "internal",
        Caller::Anonymous => "anonymous",
    };
    match &request.operation {
        AuthorizationOperation::Command {
            aggregate_id,
            operation_name,
            ..
        } => {
            let id = if aggregate_id == key_id {
                "<key>"
            } else {
                aggregate_id.as_str()
            };
            format!("{caller} command {operation_name} {id}")
        }
        AuthorizationOperation::Query {
            resource_id,
            operation_name,
        } => format!(
            "{caller} query {operation_name} {}",
            resource_id.as_deref().unwrap_or("-")
        ),
    }
}

/// The questions every use case asks the authorization checker, in order. They are those the `cqrs-es`
/// implementation asked, but for the changes `K-B-5` records: each question is asked once, and creating and adopting
/// a key are asked on the provider type instead of a random key ID.
#[tokio::test]
async fn asks_the_authorization_checker_its_questions() {
    let database = Database::start().await;
    let provider = Arc::new(FakeProvider::default());
    let key_management = with_provider(&database, &provider).await;
    put(&provider, "signer").await;
    let asked = Arc::new(Mutex::new(Vec::new()));
    let access = Access::new(Arc::new(Capturing(Arc::clone(&asked))), Caller::Actor(actor()));
    let mut key = String::new();
    let mut use_cases = 0;

    macro_rules! asks {
        ($call:expr, [$($expected:literal),* $(,)?]) => {{
            asked.lock().unwrap().clear();
            $call;
            let requests: Vec<String> =
                asked.lock().unwrap().iter().map(|request| normalized(request, &key)).collect();
            assert_eq!(requests, vec![$($expected),*], "{}", stringify!($call));
            use_cases += 1;
        }};
    }

    asks!(
        key_management
            .add_key_provider(&access, KeyProviderType::AwsKmsAmbient, "AWS", None)
            .await
            .unwrap(),
        ["actor command kms.key_providers.add key_providers"]
    );
    asks!(
        key_management.key_providers(&access).await.unwrap(),
        ["actor query kms.key_providers.list -"]
    );
    asks!(
        key_management
            .test_key_provider_connection(&access, IN_MEMORY)
            .await
            .unwrap()
            .unwrap(),
        [
            "actor command kms.key_providers.test_connection in_memory",
            "actor query kms.key_providers.list -"
        ]
    );
    asks!(
        key_management
            .key_provider_keys(&access, IN_MEMORY)
            .await
            .unwrap()
            .unwrap(),
        [
            "actor command kms.key_providers.keys.list in_memory",
            "actor query kms.key_providers.list -"
        ]
    );
    asks!(
        key = key_management
            .create_key(&access, IN_MEMORY, JwsAlgorithm::ES256, None)
            .await
            .unwrap()
            .id,
        [
            "actor command kms.keys.create in_memory",
            "actor query kms.key_providers.list -"
        ]
    );
    asks!(
        key_management
            .adopt_key(&access, IN_MEMORY, "signer".to_string())
            .await
            .unwrap(),
        [
            "actor command kms.keys.adopt in_memory",
            "actor query kms.key_providers.list -"
        ]
    );
    asks!(
        key_management.keys(&access).await.unwrap(),
        ["actor query kms.keys.list -"]
    );
    asks!(
        key_management.delete_key(&access, &key).await.unwrap(),
        ["actor command kms.keys.delete <key>"]
    );
    asks!(
        key_management
            .remove_key_provider(&access, KeyProviderType::AwsKmsAmbient)
            .await
            .unwrap(),
        ["actor command kms.key_providers.remove key_providers"]
    );
    assert_eq!(use_cases, 9);
}

/// Creating a key, with a step after the provider created it failing: what the provider is asked, and what is left.
#[tokio::test]
async fn a_creation_failing_at_each_step_leaves_no_unrecorded_key_unless_it_must() {
    let database = Database::start().await;
    let provider = Arc::new(FakeProvider::default());
    let key_management = with_provider(&database, &provider).await;
    let create = || key_management.create_key(internal(), IN_MEMORY, JwsAlgorithm::ES256, Some("issuer".to_string()));
    let events = stored(&database).await.len();

    provider.fail(Failures {
        refusal: Some(KeyRefusal::InvalidLabel("no".to_string())),
        ..Failures::default()
    });
    assert!(matches!(create().await, Err(KeyManagementError::Refused(_))));
    assert_eq!(provider.calls(), ["check_spec"]);

    provider.fail(Failures {
        create_key: true,
        ..Failures::default()
    });
    assert!(matches!(create().await, Err(KeyManagementError::Provider(_))));
    assert!(provider.key_ids().is_empty());

    provider.fail(Failures {
        public_jwk: true,
        ..Failures::default()
    });
    assert!(matches!(create().await, Err(KeyManagementError::Provider(_))));
    assert!(provider.key_ids().is_empty(), "deleted again");

    provider.fail(Failures {
        public_jwk: true,
        delete: true,
        ..Failures::default()
    });
    let abandoned = create().await;
    assert!(
        matches!(&abandoned, Err(KeyManagementError::Abandoned { key, .. }) if key.as_str() == "issuer"),
        "{abandoned:?}"
    );
    assert_eq!(provider.key_ids().len(), 1, "left in the provider, unrecorded");
    assert_eq!(stored(&database).await.len(), events, "nothing recorded");

    // The key left behind can be adopted.
    provider.fail(Failures::default());
    let adopted = key_management
        .adopt_key(internal(), IN_MEMORY, "issuer".to_string())
        .await
        .unwrap();
    assert_eq!(adopted.id, key_id(IN_MEMORY, None, "issuer").as_str());
}

/// A key created again under the label of a recorded in-memory key, which the provider lost, is refused by the
/// decider, and deleted from the provider again.
#[tokio::test]
async fn a_creation_refused_by_the_decider_deletes_the_key_again() {
    let database = Database::start().await;
    let provider = Arc::new(FakeProvider::default());
    let key_management = with_provider(&database, &provider).await;
    key_management
        .create_key(internal(), IN_MEMORY, JwsAlgorithm::ES256, Some("issuer".to_string()))
        .await
        .unwrap();
    provider.store.delete(&"issuer".into()).await.unwrap();

    let again = key_management
        .create_key(internal(), IN_MEMORY, JwsAlgorithm::ES256, Some("issuer".to_string()))
        .await;

    assert!(
        matches!(again, Err(KeyManagementError::Key(KeyError::AlreadyRecorded))),
        "{again:?}"
    );
    assert!(provider.key_ids().is_empty());
    assert_eq!(provider.calls().last(), Some(&"delete"));
}

/// A key `label` the provider holds, as it would be recorded in the in-memory provider, with its ID.
async fn attempt(provider: &FakeProvider, label: &str) -> (Id, KeyReference) {
    put(provider, label).await;
    let reference = KeyReference {
        provider_type: IN_MEMORY,
        settings: None,
        provider_key_id: label.into(),
        label: Some(label.to_string()),
        algorithm: JwsAlgorithm::ES256,
        public_key: provider.store.public_jwk(&label.into()).await.unwrap(),
    };
    (key_id(IN_MEMORY, None, label), reference)
}

/// A creation whose store cannot tell whether it recorded the key reads the key's events: a key recorded is answered
/// and kept, one not recorded is deleted from the provider again, and one whose events cannot be read either is kept
/// in the provider and named.
#[tokio::test]
async fn a_creation_of_unknown_outcome_reads_whether_the_key_is_recorded() {
    let database = Database::start().await;
    let provider = Arc::new(FakeProvider::default());
    let key_management = with_provider(&database, &provider).await;
    let adapter: &dyn KeyProviderAdapter = provider.as_ref();
    let unknown = || KeyManagementError::Store(StoreFailure::OutcomeUnknown("the connection was lost".to_string()));

    let recorded = key_management
        .create_key(internal(), IN_MEMORY, JwsAlgorithm::ES256, Some("recorded".to_string()))
        .await
        .unwrap();
    let settled = key_management
        .inner
        .settle_unrecorded(
            adapter,
            "recorded".into(),
            unknown(),
            Some((Id::new(&recorded.id).unwrap(), recorded.reference.clone())),
        )
        .await;
    assert_eq!(settled.unwrap(), recorded);
    assert!(provider.store.exists(&"recorded".into()).await.unwrap());

    let unrecorded = attempt(&provider, "unrecorded").await;
    let settled = key_management
        .inner
        .settle_unrecorded(adapter, "unrecorded".into(), unknown(), Some(unrecorded))
        .await;
    assert!(
        matches!(settled, Err(KeyManagementError::Store(StoreFailure::OutcomeUnknown(_)))),
        "{settled:?}"
    );
    assert!(!provider.store.exists(&"unrecorded".into()).await.unwrap());

    let unreadable = attempt(&provider, "unreadable").await;
    drop(database);
    let settled = key_management
        .inner
        .settle_unrecorded(adapter, "unreadable".into(), unknown(), Some(unreadable))
        .await;
    assert!(
        matches!(
            &settled,
            Err(KeyManagementError::Unresolved { key, read: StoreFailure::Unavailable(_), .. })
                if key.as_str() == "unreadable"
        ),
        "{settled:?}"
    );
    assert!(provider.store.exists(&"unreadable".into()).await.unwrap());
}

/// A key whose record was written stays in the provider, also when what was written cannot be read back.
#[tokio::test]
async fn a_creation_whose_record_was_written_keeps_the_key() {
    let database = Database::start().await;
    let provider = Arc::new(FakeProvider::default());
    let key_management = with_provider(&database, &provider).await;
    put(&provider, "issuer").await;
    let failure = RecordFailure::Written(KeyManagementError::Store(StoreFailure::OutcomeUnknown(
        "no key was written".to_string(),
    )));

    let answered = key_management
        .inner
        .finish_creation(provider.as_ref(), "issuer".into(), Err(failure))
        .await;

    assert!(
        matches!(
            answered,
            Err(KeyManagementError::Store(StoreFailure::OutcomeUnknown(_)))
        ),
        "{answered:?}"
    );
    assert!(!provider.calls().contains(&"delete"));
    assert!(provider.store.exists(&"issuer".into()).await.unwrap());
}

/// A key adopted by its label while its creation runs is the key the creation made: the creation answers with it as
/// recorded, and does not delete it from the provider, where the adopted record names it.
#[tokio::test]
async fn a_key_adopted_while_it_is_created_is_kept() {
    let database = Database::start().await;
    let provider = Arc::new(FakeProvider::default());
    let key_management = Arc::new(with_provider(&database, &provider).await);
    let gate = Arc::new(Gate::default());
    provider.fail(Failures {
        creation_gate: Some(Arc::clone(&gate)),
        ..Failures::default()
    });
    let creating = {
        let key_management = Arc::clone(&key_management);
        tokio::spawn(async move {
            key_management
                .create_key(internal(), IN_MEMORY, JwsAlgorithm::ES256, Some("issuer".to_string()))
                .await
        })
    };
    gate.entered().await;
    provider.fail(Failures::default());

    let adopted = key_management
        .adopt_key(internal(), IN_MEMORY, "issuer".to_string())
        .await
        .unwrap();
    gate.release();
    let created = creating.await.unwrap().unwrap();

    assert_eq!(created, adopted);
    assert!(!provider.calls().contains(&"delete"));
    assert!(provider.store.exists(&"issuer".into()).await.unwrap());
    assert_eq!(ids(&key_management).await, std::slice::from_ref(&adopted.id));
    assert!(key_management.signing_key(&adopted.id).await.is_ok());
}

/// A key adopted by its label while its creation runs stays in the provider when the database cannot be reached any
/// more to record the creation: the adopted record, which the creation cannot read, names it.
#[tokio::test]
async fn a_key_adopted_before_the_database_stops_is_kept() {
    let database = Database::start().await;
    let provider = Arc::new(FakeProvider::default());
    let key_management = Arc::new(with_provider(&database, &provider).await);
    let gate = Arc::new(Gate::default());
    provider.fail(Failures {
        creation_gate: Some(Arc::clone(&gate)),
        ..Failures::default()
    });
    let creating = {
        let key_management = Arc::clone(&key_management);
        tokio::spawn(async move {
            key_management
                .create_key(internal(), IN_MEMORY, JwsAlgorithm::ES256, Some("issuer".to_string()))
                .await
        })
    };
    gate.entered().await;
    provider.fail(Failures::default());
    key_management
        .adopt_key(internal(), IN_MEMORY, "issuer".to_string())
        .await
        .unwrap();

    drop(database);
    gate.release();
    let error = creating.await.unwrap().unwrap_err();

    assert!(matches!(error, KeyManagementError::Unresolved { .. }), "{error:?}");
    assert!(!provider.calls().contains(&"delete"));
    assert!(provider.store.exists(&"issuer".into()).await.unwrap());
}

/// A key adopted by its label while its creation runs, before the creation fails to read its public key, stays in the
/// provider, where the adopted record names it: the creation fails, and the adopted key is listed and signs. The
/// provider names the created key by another version than the adopted one.
#[tokio::test]
async fn a_key_adopted_while_its_public_key_is_unreadable_is_kept() {
    let database = Database::start().await;
    let provider = Arc::new(FakeProvider::versioned());
    let key_management = Arc::new(with_provider(&database, &provider).await);
    let gate = Arc::new(Gate::default());
    provider.fail(Failures {
        creation_gate: Some(Arc::clone(&gate)),
        ..Failures::default()
    });
    let creating = {
        let key_management = Arc::clone(&key_management);
        tokio::spawn(async move {
            key_management
                .create_key(internal(), IN_MEMORY, JwsAlgorithm::ES256, Some("issuer".to_string()))
                .await
        })
    };
    gate.entered().await;
    provider.fail(Failures::default());

    let adopted = key_management
        .adopt_key(internal(), IN_MEMORY, "issuer".to_string())
        .await
        .unwrap();
    provider.fail(Failures {
        public_jwk: true,
        ..Failures::default()
    });
    gate.release();
    let created = creating.await.unwrap();
    provider.fail(Failures::default());

    assert!(matches!(created, Err(KeyManagementError::Provider(_))), "{created:?}");
    assert!(!provider.calls().contains(&"delete"));
    assert!(provider.store.exists(&"issuer".into()).await.unwrap());
    assert_eq!(ids(&key_management).await, std::slice::from_ref(&adopted.id));
    assert!(key_management.signing_key(&adopted.id).await.is_ok());
}

/// A creation during which the list of providers changes fails with a conflict when it records the key, and deletes
/// the key from the provider again: no key is recorded with settings that may no longer be those of its provider.
#[tokio::test]
async fn a_creation_during_which_the_providers_change_fails_with_a_conflict() {
    let database = Database::start().await;
    let provider = Arc::new(FakeProvider::default());
    let key_management = Arc::new(with_provider(&database, &provider).await);
    let gate = Arc::new(Gate::default());
    provider.fail(Failures {
        creation_gate: Some(Arc::clone(&gate)),
        ..Failures::default()
    });
    let creating = {
        let key_management = Arc::clone(&key_management);
        tokio::spawn(async move {
            key_management
                .create_key(internal(), IN_MEMORY, JwsAlgorithm::ES256, None)
                .await
        })
    };
    gate.entered().await;

    key_management
        .add_key_provider(internal(), KeyProviderType::AwsKmsAmbient, "AWS", None)
        .await
        .unwrap();
    gate.release();

    let created = creating.await.unwrap();
    assert!(
        matches!(created, Err(KeyManagementError::Store(StoreFailure::Conflict))),
        "{created:?}"
    );
    assert!(provider.key_ids().is_empty());
    assert!(ids(&key_management).await.is_empty());
}

/// Once the provider is asked to create a key, the key is recorded although the caller gives up.
#[tokio::test]
async fn records_the_key_although_the_caller_gives_up() {
    let database = Database::start().await;
    let provider = Arc::new(FakeProvider::default());
    let key_management = with_provider(&database, &provider).await;
    let gate = Arc::new(Gate::default());
    provider.fail(Failures {
        creation_gate: Some(Arc::clone(&gate)),
        ..Failures::default()
    });
    let creation = key_management.create_key(internal(), IN_MEMORY, JwsAlgorithm::ES256, None);
    tokio::select! {
        _ = creation => panic!("the creation finished while the provider held it"),
        () = gate.entered() => {}
    }
    // The caller has given up: its future is dropped.
    gate.release();

    // A guard against a creation that never finishes, not an order of events: the read model shows the key once the
    // creation has recorded it.
    let recorded = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let recorded = ids(&key_management).await;
            if !recorded.is_empty() {
                break recorded;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the key is recorded");
    assert_eq!(recorded.len(), 1);
}

/// Adopting a key, with a call to the provider failing: nothing is recorded.
#[tokio::test]
async fn an_adoption_failing_at_each_step_records_nothing() {
    let database = Database::start().await;
    let provider = Arc::new(FakeProvider::default());
    let key_management = with_provider(&database, &provider).await;
    put(&provider, "issuer").await;
    let adopt = || key_management.adopt_key(internal(), IN_MEMORY, "issuer".to_string());

    provider.fail(Failures {
        find_key: true,
        ..Failures::default()
    });
    let adopted = adopt().await;
    assert!(matches!(adopted, Err(KeyManagementError::Provider(_))), "{adopted:?}");
    assert_eq!(provider.calls().last(), Some(&"find_key"));

    provider.fail(Failures {
        public_jwk: true,
        ..Failures::default()
    });
    let adopted = adopt().await;
    assert!(matches!(adopted, Err(KeyManagementError::Provider(_))), "{adopted:?}");
    assert_eq!(provider.calls().last(), Some(&"public_jwk"));

    provider.fail(Failures {
        refusal: Some(KeyRefusal::AlgorithmRefused("no".to_string())),
        ..Failures::default()
    });
    let adopted = adopt().await;
    assert!(
        matches!(
            adopted,
            Err(KeyManagementError::Refused(KeyRefusal::AlgorithmRefused(_)))
        ),
        "{adopted:?}"
    );
    assert_eq!(provider.calls().last(), Some(&"check_spec"));
    provider.fail(Failures::default());
    let missing = key_management
        .adopt_key(internal(), IN_MEMORY, "missing".to_string())
        .await;
    assert!(
        matches!(missing, Err(KeyManagementError::LabelNotFound(_))),
        "{missing:?}"
    );

    assert!(ids(&key_management).await.is_empty());
    assert_eq!(provider.key_ids().len(), 1);
}

/// Fails every question what uses keys is asked.
struct Failing;

#[async_trait]
impl KeyUsage for Failing {
    async fn user(&self, _id: &str) -> Result<Option<String>, KeyUsageError> {
        Err(KeyUsageError("the documents cannot be read".to_string()))
    }
}

/// Something signs with every key.
struct SignsWithEveryKey;

#[async_trait]
impl KeyUsage for SignsWithEveryKey {
    async fn user(&self, _id: &str) -> Result<Option<String>, KeyUsageError> {
        Ok(Some("did:web:example.org#key".to_string()))
    }
}

/// Whether a use case failed as expected.
type ExpectedFailure = fn(&KeyManagementError) -> bool;

/// Deleting a key, with what uses keys or the provider failing: the key stays recorded, and in the provider unless
/// the provider deleted it; asking again deletes and records it.
#[tokio::test]
async fn a_deletion_failing_at_each_step_keeps_the_key_recorded() {
    let database = Database::start().await;
    let provider = Arc::new(FakeProvider::default());
    let key = {
        let key_management = with_provider(&database, &provider).await;
        key_management
            .create_key(internal(), IN_MEMORY, JwsAlgorithm::ES256, Some("issuer".to_string()))
            .await
            .unwrap()
    };

    let cases: [(Arc<dyn KeyUsage>, Failures, ExpectedFailure); 3] = [
        (Arc::new(Failing), Failures::default(), |error| {
            matches!(error, KeyManagementError::KeyUsage(_))
        }),
        (
            Arc::new(SignsWithEveryKey),
            Failures::default(),
            |error| matches!(error, KeyManagementError::InUse { user, .. } if user == "did:web:example.org#key"),
        ),
        (
            Arc::new(Unused),
            Failures {
                delete: true,
                ..Failures::default()
            },
            |error| matches!(error, KeyManagementError::Provider(_)),
        ),
    ];
    for (usage, failures, expected) in cases {
        let key_management = start_with(&database, &provider, usage).await;
        provider.fail(failures);
        let deleted = key_management.delete_key(internal(), &key.id).await;
        assert!(deleted.as_ref().is_err_and(expected), "{deleted:?}");
        assert_eq!(ids(&key_management).await, std::slice::from_ref(&key.id));
        assert_eq!(provider.key_ids().len(), 1);
    }

    // A key its provider no longer has counts as deleted there.
    provider.fail(Failures::default());
    provider.store.delete(&"issuer".into()).await.unwrap();
    let key_management = start(&database, &provider).await;
    key_management.delete_key(internal(), &key.id).await.unwrap();
    assert!(ids(&key_management).await.is_empty());
}

/// Signing with a key whose provider cannot be asked, or no longer holds it.
#[tokio::test]
async fn a_key_signs_only_while_its_provider_holds_it() {
    let database = Database::start().await;
    let provider = Arc::new(FakeProvider::default());
    let key_management = with_provider(&database, &provider).await;
    let key: RecordedKey = key_management
        .create_key(internal(), IN_MEMORY, JwsAlgorithm::EdDSA, Some("issuer".to_string()))
        .await
        .unwrap();

    provider.fail(Failures {
        exists: true,
        ..Failures::default()
    });
    assert!(matches!(
        key_management.signing_key(&key.id).await,
        Err(SigningKeyError::Provider(_))
    ));
    provider.fail(Failures::default());
    provider.store.delete(&"issuer".into()).await.unwrap();
    assert!(matches!(
        key_management.signing_key(&key.id).await,
        Err(SigningKeyError::NotFound(_))
    ));
    assert!(matches!(
        key_management.signing_key("no key").await,
        Err(SigningKeyError::NotFound(_))
    ));
    let never_recorded = key_id(IN_MEMORY, None, "never recorded");
    assert!(matches!(
        key_management.signing_key(never_recorded.as_str()).await,
        Err(SigningKeyError::NotFound(_))
    ));
}

/// A failing provider is answered, not stored: testing it answers its reason, listing its keys fails.
#[tokio::test]
async fn calls_that_record_nothing_answer_the_provider() {
    let database = Database::start().await;
    let provider = Arc::new(FakeProvider::default());
    let key_management = with_provider(&database, &provider).await;
    provider.fail(Failures {
        test_connection: true,
        list_keys: true,
        ..Failures::default()
    });

    assert!(key_management
        .test_key_provider_connection(internal(), IN_MEMORY)
        .await
        .unwrap()
        .is_err());
    assert!(key_management
        .key_provider_keys(internal(), IN_MEMORY)
        .await
        .unwrap()
        .is_err());
    let unknown = key_management
        .test_key_provider_connection(internal(), KeyProviderType::AwsKmsAmbient)
        .await;
    assert!(
        matches!(
            unknown,
            Err(KeyManagementError::KeyProvider(KeyProviderError::NotFound(_)))
        ),
        "{unknown:?}"
    );
    key_management
        .add_key_provider(internal(), KeyProviderType::AwsKmsAmbient, "AWS", None)
        .await
        .unwrap();
    let unsupported = key_management
        .test_key_provider_connection(internal(), KeyProviderType::AwsKmsAmbient)
        .await;
    assert!(
        matches!(unsupported, Err(KeyManagementError::Unsupported(_))),
        "{unsupported:?}"
    );
}

/// A command on a database that has stopped fails as unavailable, and nothing is asked of the provider after it.
#[tokio::test]
async fn a_stopped_database_is_unavailable() {
    let database = Database::start().await;
    let provider = Arc::new(FakeProvider::default());
    let key_management = with_provider(&database, &provider).await;
    drop(database);

    let created = key_management
        .create_key(internal(), IN_MEMORY, JwsAlgorithm::ES256, None)
        .await;

    assert!(
        matches!(created, Err(KeyManagementError::Store(StoreFailure::Unavailable(_)))),
        "{created:?}"
    );
    assert!(!provider.calls().contains(&"create_key"));
}

// Ported from the tests of the services of `agent_kms`.

#[tokio::test]
async fn refuses_an_algorithm_it_does_not_create_keys_for() {
    let database = Database::start().await;
    let provider = Arc::new(FakeProvider::default());
    let key_management = with_provider(&database, &provider).await;

    let result = key_management
        .create_key(internal(), IN_MEMORY, JwsAlgorithm::ES256K, None)
        .await;

    assert!(
        matches!(
            result,
            Err(KeyManagementError::UnsupportedAlgorithm(JwsAlgorithm::ES256K))
        ),
        "{result:?}"
    );
    assert!(!provider.calls().contains(&"create_key"));
}

/// The keys of every ML-DSA parameter set have the type `AKP`, so the algorithm is that of the key's `alg`.
#[tokio::test]
async fn adopts_an_akp_key_by_its_alg() {
    let database = Database::start().await;
    let provider = Arc::new(FakeProvider::default());
    let key_management = with_provider(&database, &provider).await;
    for algorithm in [JwsAlgorithm::MlDsa44, JwsAlgorithm::MlDsa65, JwsAlgorithm::MlDsa87] {
        provider
            .store
            .generate(KeySpec::new(KeyType::Akp, algorithm).with_label(algorithm.as_str()))
            .await
            .unwrap();

        let key = key_management
            .adopt_key(internal(), IN_MEMORY, algorithm.as_str().to_string())
            .await
            .unwrap();

        assert_eq!(key.reference.algorithm, algorithm);
        assert!(key_management.signing_key(&key.id).await.is_ok());
    }
}

#[tokio::test]
async fn adopts_an_ed25519_key_for_eddsa() {
    let database = Database::start().await;
    let provider = Arc::new(FakeProvider::default());
    let key_management = with_provider(&database, &provider).await;
    provider
        .store
        .generate(KeySpec::new(KeyType::Ed25519, JwsAlgorithm::EdDSA).with_label("issuer"))
        .await
        .unwrap();

    let key = key_management
        .adopt_key(internal(), IN_MEMORY, "issuer".to_string())
        .await
        .unwrap();

    assert_eq!(
        (key.reference.provider_key_id.as_str(), key.reference.algorithm),
        ("issuer", JwsAlgorithm::EdDSA)
    );
}

/// The reference of a key in the provider `provider`, as recorded, with `algorithm`.
async fn reference_of(
    provider: &FakeProvider,
    provider_type: KeyProviderType,
    algorithm: JwsAlgorithm,
) -> KeyReference {
    let key = provider
        .store
        .generate(KeySpec::new(KeyType::P256, JwsAlgorithm::ES256))
        .await
        .unwrap();
    KeyReference {
        provider_type,
        settings: None,
        public_key: provider.store.public_jwk(&key).await.unwrap(),
        provider_key_id: key,
        label: None,
        algorithm,
    }
}

/// Records `reference` without asking `provider`, under the ID `provider` names it by.
async fn record(key_management: &KeyManagement, provider: &FakeProvider, reference: KeyReference) -> RecordedKey {
    let identity = provider.key_identity(&reference.provider_key_id);
    key_management.record_key(reference, &identity).await.unwrap()
}

/// A key recorded without its provider gets the ID adopting it gives it, also under another version.
#[tokio::test]
async fn a_key_recorded_without_its_provider_has_the_id_of_an_adopted_one() {
    let database = Database::start().await;
    let provider = Arc::new(FakeProvider::versioned());
    let key_management = with_provider(&database, &provider).await;
    let mut reference = reference_of(&provider, IN_MEMORY, JwsAlgorithm::ES256).await;
    let label = reference.provider_key_id.to_string();
    reference.provider_key_id = format!("{label}/3").into();

    let recorded = record(&key_management, &provider, reference).await;

    assert_eq!(recorded.id, key_id(IN_MEMORY, None, &label).as_str());
    let adopted = key_management.adopt_key(internal(), IN_MEMORY, label).await;
    assert!(
        matches!(adopted, Err(KeyManagementError::AlreadyRecorded(_))),
        "{adopted:?}"
    );
}

#[tokio::test]
async fn a_key_signs_with_the_adapter_of_its_provider() {
    let database = Database::start().await;
    let provider = Arc::new(FakeProvider::default());
    let aws = Arc::new(FakeProvider::default());
    let adapters = KeyProviderAdapters::from([
        (IN_MEMORY, Arc::clone(&provider) as Arc<dyn KeyProviderAdapter>),
        (
            KeyProviderType::AwsKmsAmbient,
            Arc::clone(&aws) as Arc<dyn KeyProviderAdapter>,
        ),
    ]);
    let key_management = KeyManagement::start(
        database.client(),
        SOURCE,
        Settings {
            development_providers_allowed: true,
            adapters,
            key_usage: Arc::new(Unused),
        },
    )
    .await
    .unwrap();
    let key = record(
        &key_management,
        &aws,
        reference_of(&aws, KeyProviderType::AwsKmsAmbient, JwsAlgorithm::ES256).await,
    )
    .await;

    let signer = key_management.signing_key(&key.id).await.unwrap();

    let token = encode_compact(&JwsHeader::new(JwsAlgorithm::ES256), b"{}", &signer)
        .await
        .unwrap();
    assert!(CompactJws::decode(&token)
        .unwrap()
        .verify(&DefaultVerifier, &key.reference.public_key)
        .is_ok());
    assert!(aws.calls().contains(&"sign"));
    assert!(!provider.calls().contains(&"sign"));
}

#[tokio::test]
async fn a_key_without_an_adapter_or_of_another_algorithm_cannot_sign() {
    let database = Database::start().await;
    let provider = Arc::new(FakeProvider::default());
    let key_management = with_provider(&database, &provider).await;
    let without_adapter = record(
        &key_management,
        &provider,
        reference_of(&provider, KeyProviderType::AwsKmsAmbient, JwsAlgorithm::ES256).await,
    )
    .await;
    let other_algorithm = record(
        &key_management,
        &provider,
        reference_of(&provider, IN_MEMORY, JwsAlgorithm::EdDSA).await,
    )
    .await;

    assert!(matches!(
        key_management.signing_key(&without_adapter.id).await,
        Err(SigningKeyError::Unsupported(KeyProviderType::AwsKmsAmbient))
    ));
    assert!(matches!(
        key_management.signing_key(&other_algorithm.id).await,
        Err(SigningKeyError::Unusable(_))
    ));
}

/// The context with STACKIT KMS added with the settings of the key ring `key_ring`, its adapters built by `factory`.
async fn with_stackit(database: &Database, factory: &InMemoryFactory, key_ring: &str) -> KeyManagement {
    let key_management = KeyManagement::start(
        database.client(),
        SOURCE,
        Settings {
            development_providers_allowed: false,
            adapters: KeyProviderAdapters::default().with_factory(KeyProviderType::StackitKms, factory.clone()),
            key_usage: Arc::new(Unused),
        },
    )
    .await
    .unwrap();
    key_management
        .add_key_provider(
            internal(),
            KeyProviderType::StackitKms,
            "Customer keys",
            Some(stackit(key_ring)),
        )
        .await
        .unwrap();
    key_management
}

#[tokio::test]
async fn builds_the_adapter_from_the_settings_the_provider_was_added_with() {
    let database = Database::start().await;
    let factory = InMemoryFactory::default();
    let key_management = with_stackit(&database, &factory, "key-ring").await;

    key_management
        .test_key_provider_connection(internal(), KeyProviderType::StackitKms)
        .await
        .unwrap()
        .unwrap();

    assert_eq!(*factory.builds.lock().unwrap(), [stackit("key-ring")]);
}

#[tokio::test]
async fn a_provider_whose_adapter_cannot_be_built_is_reported_unreachable() {
    let database = Database::start().await;
    let factory = InMemoryFactory {
        failure: Some("no workload identity token".to_string()),
        ..InMemoryFactory::default()
    };
    let key_management = with_stackit(&database, &factory, "key-ring").await;

    let result = key_management
        .test_key_provider_connection(internal(), KeyProviderType::StackitKms)
        .await
        .unwrap();

    assert_eq!(result.unwrap_err().to_string(), "no workload identity token");
}

/// Removes the STACKIT KMS provider although it has keys, which `remove_key_provider` refuses, as a removal racing
/// the record of a key can.
async fn remove_stackit(key_management: &KeyManagement) {
    key_management
        .inner
        .execute(
            &key_management.inner.deciders.remove_key_provider,
            RemoveKeyProvider {
                provider_type: KeyProviderType::StackitKms,
            },
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn a_key_signs_after_its_provider_is_removed_with_the_settings_it_was_created_with() {
    let database = Database::start().await;
    let factory = InMemoryFactory::default();
    let key_management = with_stackit(&database, &factory, "key-ring").await;
    let key = key_management
        .create_key(
            internal(),
            KeyProviderType::StackitKms,
            JwsAlgorithm::ES256,
            Some("issuer".to_string()),
        )
        .await
        .unwrap();
    remove_stackit(&key_management).await;
    assert!(key_management.signing_key(&key.id).await.is_ok());

    key_management
        .add_key_provider(
            internal(),
            KeyProviderType::StackitKms,
            "Customer keys",
            Some(stackit("other-key-ring")),
        )
        .await
        .unwrap();

    let result = key_management.signing_key(&key.id).await;
    assert!(result.is_ok(), "{:?}", result.err());
    assert_eq!(
        *factory.builds.lock().unwrap(),
        [stackit("key-ring")],
        "the key is reached with the settings it was created with"
    );
}

/// The container path of the test database (feature `docker-tests`): the context starts on a database in a Docker
/// container, whatever `EVENTSOURCINGDB_BINARY` names, and keeps a provider it adds.
#[cfg(feature = "docker-tests")]
#[tokio::test]
async fn runs_on_a_database_in_a_container() {
    let database = Database::start_in_container().await;
    let provider = Arc::new(FakeProvider::default());
    let key_management = with_provider(&database, &provider).await;
    assert_eq!(key_management.key_providers(internal()).await.unwrap().len(), 1);
}
