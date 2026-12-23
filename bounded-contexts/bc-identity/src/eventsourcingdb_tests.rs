//! The facade against a real `EventSourcingDB`. Every test starts a database of its own, see
//! [`crate::test_database`]: the binary that `EVENTSOURCINGDB_BINARY` names, or else a container.

use crate::access::Access;
use crate::configuration::ProfileObserver;
use crate::configuration::SubjectSigningCache;
use crate::connection::{add_connection, AddConnection, ConnectionEvent, Fetched};
use crate::document::{add_public_key, AddPublicKey};
use crate::error::{ConnectionError, DocumentError, ProfileError, ServiceError};
use crate::facade::{Identity, IdentityError, ProfileChanges, Settings};
use crate::key_source::{KeySource, KeySourceError};
use crate::profile::{Profile, Source};
use crate::services::IdentityServices;
use crate::services::LinkedVerifiablePresentationSource;
use crate::test_database::Database;
use crate::test_fakes::FakeIssuer;
use crate::Id;
use agent_secret_manager::subject::StorageKey;
use agent_shared::config::{ApplicationConfiguration, SupportedDidMethod, ToggleOptions};
use agent_shared::config::{Display, Logo};
use architecturekit::eventsourcingdb::request_options::ReadEventsOptions;
use architecturekit::eventsourcingdb::Event as StoredEvent;
use async_trait::async_trait;
use eventsourcingdb::StoreFailure;
use futures::TryStreamExt as _;
use identity_kit::jose::{JwsAlgorithm, KeyType};
use identity_kit::keys::{InMemoryKeyStore, KeyId, KeySigner, KeySpec, KeyStore};
use identity_kit::vc::Jwt;
use jsonwebtoken::Algorithm;
use shared_kernel::authorization::{
    AuthorizationChecker, AuthorizationError, AuthorizationOperation, AuthorizationRequest, Caller,
};
use shared_kernel::event_bus::CloudEvent;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use wiremock::ResponseTemplate;

const SOURCE: &str = "https://unicore.test";

/// Records every profile it is told.
#[derive(Default)]
struct RecordingObserver(Mutex<Vec<Profile>>);

impl ProfileObserver for RecordingObserver {
    fn profile_changed(&self, profile: &Profile) {
        self.0.lock().unwrap().push(profile.clone());
    }
}

async fn start_with(database: &Database, settings: Settings) -> Identity {
    Identity::start(database.client(), SOURCE, settings).await.unwrap()
}

/// The settings of the tests: the test services, which may fetch from the local network.
fn settings() -> Settings {
    Settings::isolated(IdentityServices::default())
}

async fn start(database: &Database) -> Identity {
    start_with(database, settings()).await
}

/// Every event stored below `/identity`, oldest first.
async fn stored(database: &Database) -> Vec<StoredEvent> {
    database
        .client()
        .read_events(
            "/identity",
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

/// The subject and type of every event stored below `/identity`, oldest first.
async fn written(database: &Database) -> Vec<(String, String)> {
    stored(database)
        .await
        .iter()
        .map(|event| (event.subject().to_string(), event.ty().to_string()))
        .collect()
}

fn profile_event(name: &str) -> (String, String) {
    (
        "/identity/profile".to_string(),
        format!("com.impierce.unicore.identity.profile.{name}"),
    )
}

fn display(name: &str) -> Display {
    Display {
        name: name.to_string(),
        description: Some("Issues diplomas.".to_string()),
        locale: Some("en".to_string()),
        logo: Some(Logo {
            uri: Some("https://example.org/logo.png".parse().unwrap()),
            alt_text: Some("Logo".to_string()),
        }),
        country: Some("NL".to_string()),
    }
}

#[tokio::test]
async fn serves_the_use_cases_of_the_profile() {
    let database = Database::start().await;
    let observer = Arc::new(RecordingObserver::default());
    let identity = start_with(
        &database,
        Settings {
            profile_observer: Arc::clone(&observer) as Arc<dyn ProfileObserver>,
            ..settings()
        },
    )
    .await;
    let access = Access::internal();
    assert_eq!(identity.profile(&access).await.unwrap(), None);

    identity
        .ensure_profile(Some(&display("Example Organisation")), false)
        .await
        .unwrap();
    let profile = identity.profile(&access).await.unwrap().unwrap();
    assert_eq!(profile.display_name.as_deref(), Some("Example Organisation"));
    assert_eq!(profile.source, Source::Default);

    identity
        .update_profile(
            &access,
            ProfileChanges {
                display_name: Some(None),
                country: Some(Some("DE".to_string())),
                ..ProfileChanges::default()
            },
        )
        .await
        .unwrap();
    let profile = identity.profile(&access).await.unwrap().unwrap();
    assert_eq!(profile.display_name.as_deref(), Some(""));
    assert_eq!(profile.country.as_deref(), Some("DE"));
    assert_eq!(profile.source, Source::Runtime);

    assert_eq!(
        written(&database).await,
        [
            profile_event("created"),
            profile_event("display-name-updated"),
            profile_event("country-updated"),
        ]
    );
    assert!(stored(&database).await.iter().all(|event| event.source() == SOURCE));
    let told = observer.0.lock().unwrap().clone();
    assert_eq!(told.len(), 2, "told at the start and after the change");
    assert_eq!(told[1].country.as_deref(), Some("DE"));
}

/// A provisioned display taken at one start, and again at the next, writes nothing the second time; so does a start
/// without display after the fields of a provisioned profile were cleared, and a start without display over a
/// profile set at runtime.
#[tokio::test]
async fn starting_twice_changes_nothing_the_second_time() {
    let database = Database::start().await;
    let identity = start(&database).await;
    let provisioned = display("Example Organisation");

    identity.ensure_profile(Some(&provisioned), true).await.unwrap();
    identity.ensure_profile(Some(&provisioned), true).await.unwrap();
    assert_eq!(written(&database).await, [profile_event("created")]);

    let changed = display("Other Organisation");
    identity.ensure_profile(Some(&changed), true).await.unwrap();
    identity.ensure_profile(Some(&changed), true).await.unwrap();
    assert_eq!(written(&database).await.len(), 2, "the display name only");

    identity.ensure_profile(None, false).await.unwrap();
    identity.ensure_profile(None, false).await.unwrap();
    let names: Vec<String> = written(&database).await.into_iter().map(|(_, ty)| ty).collect();
    assert_eq!(
        names[2..],
        [
            "com.impierce.unicore.identity.profile.display-name-updated",
            "com.impierce.unicore.identity.profile.logo-updated",
            "com.impierce.unicore.identity.profile.country-updated",
        ]
    );

    let access = Access::internal();
    identity
        .update_profile(
            &access,
            ProfileChanges {
                display_name: Some(Some("Set at runtime".to_string())),
                ..ProfileChanges::default()
            },
        )
        .await
        .unwrap();
    let before = written(&database).await.len();
    identity.ensure_profile(None, false).await.unwrap();
    assert_eq!(
        written(&database).await.len(),
        before,
        "a profile set at runtime is kept"
    );
    let profile = identity.profile(&access).await.unwrap().unwrap();
    assert_eq!(profile.display_name.as_deref(), Some("Set at runtime"));
}

/// Two starts at the same time create the profile once: the other fails with a conflict, or is refused if it read
/// the profile after the first wrote it.
#[tokio::test]
async fn two_changes_of_one_subject_end_in_one_conflict() {
    let database = Database::start().await;
    let identity = Arc::new(start(&database).await);
    let provisioned = display("Example Organisation");
    let tasks: Vec<_> = (0..2)
        .map(|_| {
            let identity = Arc::clone(&identity);
            let provisioned = provisioned.clone();
            tokio::spawn(async move { identity.ensure_profile(Some(&provisioned), true).await })
        })
        .collect();
    let mut outcomes = Vec::new();
    for task in tasks {
        outcomes.push(task.await.unwrap());
    }
    assert_eq!(written(&database).await, [profile_event("created")]);
    assert!(outcomes.iter().any(Result::is_ok));
    for outcome in outcomes {
        assert!(
            matches!(
                outcome,
                Ok(())
                    | Err(IdentityError::Store(StoreFailure::Conflict)
                        | IdentityError::Profile(ProfileError::AlreadyCreated))
            ),
            "{outcome:?}"
        );
    }
}

#[tokio::test]
async fn refuses_events_too_large_before_anything_is_written() {
    let database = Database::start().await;
    let identity = start(&database).await;
    identity.ensure_profile(None, false).await.unwrap();
    let logo = |bytes: usize| Logo {
        uri: Some(format!("data:image/png;base64,{}", "A".repeat(bytes)).parse().unwrap()),
        alt_text: None,
    };
    let change = |logo| ProfileChanges {
        logo: Some(Some(logo)),
        ..ProfileChanges::default()
    };
    let access = Access::internal();

    let refused = identity.update_profile(&access, change(logo(64 * 1024))).await;
    assert!(
        matches!(refused, Err(IdentityError::Profile(ProfileError::TooLarge))),
        "{refused:?}"
    );
    assert_eq!(written(&database).await.len(), 1);

    // The largest logo that fits, measured: about 64 KiB less what the event carries besides it.
    let mut fitting = 0;
    for bytes in (60_000..64 * 1024).step_by(256) {
        if identity.update_profile(&access, change(logo(bytes))).await.is_ok() {
            fitting = bytes;
        } else {
            break;
        }
    }
    assert!(fitting >= 64_000, "a logo of {fitting} bytes fits");
}

/// Refuses every operation named `self.0`, allows every other, and records every question.
struct Refusing(&'static str, Mutex<Vec<&'static str>>);

#[async_trait]
impl AuthorizationChecker for Refusing {
    async fn is_authorized(&self, request: &AuthorizationRequest) -> Result<(), AuthorizationError> {
        let operation = match &request.operation {
            AuthorizationOperation::Command { operation_name, .. }
            | AuthorizationOperation::Query { operation_name, .. } => *operation_name,
        };
        self.1.lock().unwrap().push(operation);
        if operation == self.0 {
            Err(AuthorizationError::Forbidden)
        } else {
            Ok(())
        }
    }
}

#[tokio::test]
async fn asks_every_question_before_the_first_write() {
    let database = Database::start().await;
    let identity = start(&database).await;
    identity.ensure_profile(None, false).await.unwrap();
    let checker = Arc::new(Refusing("identity.profile.country.update", Mutex::default()));
    let access = Access::new(Arc::clone(&checker) as Arc<dyn AuthorizationChecker>, Caller::Anonymous);

    let refused = identity
        .update_profile(
            &access,
            ProfileChanges {
                display_name: Some(Some("Other Organisation".to_string())),
                description: Some(None),
                country: Some(None),
                ..ProfileChanges::default()
            },
        )
        .await;

    assert!(matches!(refused, Err(IdentityError::Authorization(_))), "{refused:?}");
    assert_eq!(written(&database).await.len(), 1, "nothing written");
    assert_eq!(
        *checker.1.lock().unwrap(),
        [
            "identity.profile.display_name.update",
            "identity.profile.description.update",
            "identity.profile.country.update",
        ]
    );
    let reader = Access::new(
        Arc::new(Refusing("identity.profile.get", Mutex::default())),
        Caller::Anonymous,
    );
    assert!(matches!(
        identity.profile(&reader).await,
        Err(IdentityError::Authorization(_))
    ));
}

#[tokio::test]
#[serial_test::serial]
async fn rebuilds_the_read_models_on_a_new_start() {
    let database = Database::start().await;
    let access = Access::internal();
    let issuer = issuer("Example Issuer").await;
    let snapshot = |identity: Arc<Identity>| async move {
        (
            identity.profile(&access_internal()).await.unwrap(),
            identity.connections(&access_internal(), None, None).await.unwrap(),
            serde_json::to_value(identity.documents(&access_internal(), None).await.unwrap()).unwrap(),
            serde_json::to_value(identity.services(&access_internal()).await.unwrap()).unwrap(),
        )
    };
    let before = {
        let holder = Arc::new(RecordingHolder {
            presentation: None,
            asked: Mutex::default(),
        });
        let (identity, _) = with_documents(&database, holder).await;
        identity
            .ensure_profile(Some(&display("Example Organisation")), true)
            .await
            .unwrap();
        identity
            .add_connection(&access, Id::generate(), issuer.url().parse().unwrap())
            .await
            .unwrap();
        identity
            .add_linked_domains(&access, vec!["https://a.example".parse().unwrap()])
            .await
            .unwrap();
        let identity = Arc::new(identity);
        let before = snapshot(Arc::clone(&identity)).await;
        identity.stop().await;
        before
    };
    let identity = Arc::new(start(&database).await);
    assert!(identity.supervision().is_ready());
    let after = snapshot(Arc::clone(&identity)).await;
    assert_eq!(after, before);
    assert_eq!(after.1.len(), 1);
    assert_eq!(after.3.as_array().map(Vec::len), Some(1));
}

fn access_internal() -> Access {
    Access::internal()
}

/// The container path of the test database (feature `docker-tests`): the context starts on a database in a Docker
/// container, whatever `EVENTSOURCINGDB_BINARY` names, and keeps the profile it creates.
#[cfg(feature = "docker-tests")]
#[tokio::test]
async fn runs_on_a_database_in_a_container() {
    let database = Database::start_in_container().await;
    let identity = start(&database).await;
    identity.ensure_profile(None, false).await.unwrap();
    assert!(identity.profile(&Access::internal()).await.unwrap().is_some());
}

// Connections.

/// An issuer that serves metadata named `name` and no DID configuration (`404`).
async fn issuer(name: &str) -> FakeIssuer {
    let issuer = FakeIssuer::start().await;
    issuer
        .serve_metadata(Some(serde_json::json!({ "name": name, "locale": "en" })))
        .await;
    issuer
        .serve("/.well-known/did-configuration.json", ResponseTemplate::new(404))
        .await;
    issuer
}

/// Counts the events of each connection, as the bridge of the application does, and records the integration event of
/// every connection event.
#[derive(Default)]
struct RecordingIntegrationEvents {
    sequences: Mutex<HashMap<String, usize>>,
    published: Mutex<Vec<CloudEvent>>,
}

impl architecturekit::Projection for RecordingIntegrationEvents {
    type Event = ConnectionEvent;
    type Error = std::convert::Infallible;

    async fn apply(&self, event: architecturekit::Envelope<ConnectionEvent>) -> Result<(), Self::Error> {
        let Some(id) = crate::subjects::CONNECTIONS.value(&event.subject, "connection_id") else {
            return Ok(());
        };
        let sequence = {
            let mut sequences = self.sequences.lock().unwrap();
            let sequence = sequences.entry(id.to_string()).or_default();
            *sequence += 1;
            *sequence
        };
        if let Some(published) = crate::integration_events::cloud_event(&event.data, id, sequence, event.time) {
            self.published.lock().unwrap().push(published);
        }
        Ok(())
    }
}

#[tokio::test]
async fn serves_the_use_cases_of_connections() {
    let database = Database::start().await;
    let identity = start(&database).await;
    let access = Access::internal();
    let issuer = issuer("Example Issuer").await;
    let url: url::Url = issuer.url().parse().unwrap();
    let id = Id::generate();

    let added = identity.add_connection(&access, id.clone(), url.clone()).await.unwrap();
    assert_eq!(added.id, id.as_str());
    assert_eq!(
        added.display.as_ref().and_then(|display| display.name.as_deref()),
        Some("Example Issuer")
    );
    assert_eq!(
        identity.connection(&access, id.as_str()).await.unwrap(),
        Some(added.clone())
    );
    assert_eq!(identity.connections(&access, Some(&url), None).await.unwrap(), [added]);

    identity.sync_connection(&access, id.as_str()).await.unwrap();
    identity.accept_connection_changes(&access, id.as_str()).await.unwrap();
    identity.remove_connection(&access, id.as_str()).await.unwrap();
    assert_eq!(identity.connection(&access, id.as_str()).await.unwrap(), None);
    assert!(identity.connections(&access, None, None).await.unwrap().is_empty());
    for refused in [
        identity.sync_connection(&access, id.as_str()).await,
        identity.remove_connection(&access, id.as_str()).await,
        identity.remove_connection(&access, "no/segment").await,
    ] {
        assert!(
            matches!(
                refused,
                Err(IdentityError::Connection(ConnectionError::ConnectionNotFound))
            ),
            "{refused:?}"
        );
    }
    let again = identity.add_connection(&access, id.clone(), url).await;
    assert!(
        matches!(again, Err(IdentityError::Connection(ConnectionError::AlreadyExists))),
        "{again:?}"
    );

    let subject = format!("/identity/connection/{id}");
    let event = |name: &str| {
        (
            subject.clone(),
            format!("com.impierce.unicore.identity.connection.{name}"),
        )
    };
    assert_eq!(
        written(&database).await,
        [event("added"), event("synced"), event("removed")],
        "accepting without pending changes writes nothing"
    );
    let requests = issuer.server.received_requests().await.unwrap();
    assert_eq!(
        requests.len(),
        4,
        "metadata and DID configuration, at the addition and the sync only"
    );

    // The integration events, from the first event on, once the projection has caught up.
    let recording = Arc::new(RecordingIntegrationEvents::default());
    let run = identity.start_connection_projection(
        Arc::clone(&recording),
        "recording-integration-events",
        identity.child_token(),
    );
    architecturekit::wait_caught_up(&[&run]).await.unwrap();
    let published: Vec<(String, String)> = recording
        .published
        .lock()
        .unwrap()
        .iter()
        .map(|event| (event.id.clone(), event.event_type.clone()))
        .collect();
    assert_eq!(
        published,
        [
            (
                format!("connection:{id}:1"),
                "com.impierce.unicore.connection.invitation.created".to_string()
            ),
            (
                format!("connection:{id}:2"),
                "com.impierce.unicore.connection.established".to_string()
            ),
        ]
    );
}

/// An issuer whose metadata cannot be had refuses the addition, and nothing is written; a connection is not fetched
/// before its question is answered.
#[tokio::test]
async fn asks_every_question_before_the_issuer_is_fetched() {
    let database = Database::start().await;
    let identity = start(&database).await;
    let issuer = issuer("Example Issuer").await;
    let url: url::Url = issuer.url().parse().unwrap();
    for refused_operation in ["identity.connections.add", "identity.connections.get"] {
        let checker = Arc::new(Refusing(refused_operation, Mutex::default()));
        let access = Access::new(Arc::clone(&checker) as Arc<dyn AuthorizationChecker>, Caller::Anonymous);
        let refused = identity.add_connection(&access, Id::generate(), url.clone()).await;
        assert!(matches!(refused, Err(IdentityError::Authorization(_))), "{refused:?}");
    }
    assert!(issuer.server.received_requests().await.unwrap().is_empty());

    let without_metadata = FakeIssuer::start().await;
    let refused = identity
        .add_connection(
            &Access::internal(),
            Id::generate(),
            without_metadata.url().parse().unwrap(),
        )
        .await;
    assert!(
        matches!(
            refused,
            Err(IdentityError::Connection(
                ConnectionError::CredentialIssuerMetadataFetchFailed(_)
            ))
        ),
        "{refused:?}"
    );
    assert!(written(&database).await.is_empty());
}

#[tokio::test]
async fn two_additions_of_one_connection_add_it_once() {
    let database = Database::start().await;
    let identity = Arc::new(start(&database).await);
    let issuer = issuer("Example Issuer").await;
    let url: url::Url = issuer.url().parse().unwrap();
    let id = Id::generate();
    let tasks: Vec<_> = (0..2)
        .map(|_| {
            let identity = Arc::clone(&identity);
            let (id, url) = (id.clone(), url.clone());
            tokio::spawn(async move { identity.add_connection(&Access::internal(), id, url).await })
        })
        .collect();
    let mut outcomes = Vec::new();
    for task in tasks {
        outcomes.push(task.await.unwrap());
    }
    assert_eq!(written(&database).await.len(), 1);
    assert!(outcomes.iter().any(Result::is_ok));
    for outcome in outcomes {
        assert!(
            matches!(
                outcome,
                Ok(_)
                    | Err(IdentityError::Store(StoreFailure::Conflict)
                        | IdentityError::Connection(ConnectionError::AlreadyExists))
            ),
            "{outcome:?}"
        );
    }
}

/// The linked presentations of the linked issuer of the fakes, `copies` times, as fetched.
async fn linked_presentations(services: &IdentityServices, copies: usize) -> (Fetched, url::Url, Vec<FakeIssuer>) {
    let (issuers, _) = crate::test_fakes::fake_issuers().await;
    let url: url::Url = issuers[0].url().parse().unwrap();
    let mut fetched = Box::pin(Fetched::from(services, &url, chrono::Utc::now())).await;
    let valid = fetched
        .presentations
        .iter()
        .find(|presentation| presentation.result.valid)
        .cloned()
        .unwrap();
    fetched.presentations = vec![valid; copies];
    (fetched, url, issuers)
}

/// The most copies of the valid linked presentation of the fakes, with its one credential as JWT and decoded, that fit
/// into one `added`, measured with the decider; one more is refused before anything is written, and the most that
/// fit are written.
#[tokio::test]
async fn refuses_a_connection_too_large_for_an_event() {
    let database = Database::start().await;
    let identity = start(&database).await;
    let services = IdentityServices::default();
    let decide = |copies: usize| {
        let services = Arc::clone(&services);
        async move {
            let (fetched, url, _issuers) = linked_presentations(&services, copies).await;
            architecturekit::testing::given(
                &add_connection(crate::conformance::size(), Arc::new(fetched)),
                Vec::<ConnectionEvent>::new(),
            )
            .when(AddConnection {
                connection_id: Id::new("connection-1").unwrap(),
                url,
            })
            .await
            .result()
            .is_ok()
        }
    };
    let mut fitting = 0;
    while decide(fitting + 1).await {
        fitting += 1;
    }
    eprintln!("{fitting} linked presentations of one credential fit into an `added`");
    assert!(fitting > 0);

    let (fetched, url, _issuers) = linked_presentations(&services, fitting).await;
    let inner = &identity.inner;
    inner
        .execute_on_connection(
            &add_connection(inner.size.clone(), Arc::new(fetched)),
            AddConnection {
                connection_id: Id::generate(),
                url: url.clone(),
            },
        )
        .await
        .unwrap();
    let (fetched, _, _issuers) = linked_presentations(&services, fitting + 1).await;
    let refused = inner
        .execute_on_connection(
            &add_connection(inner.size.clone(), Arc::new(fetched)),
            AddConnection {
                connection_id: Id::generate(),
                url,
            },
        )
        .await;
    assert!(
        matches!(refused, Err(IdentityError::Connection(ConnectionError::TooLarge))),
        "{refused:?}"
    );
    assert_eq!(written(&database).await.len(), 1);
}

// Documents.

/// Gives the keys of an in-memory key store, by their ID in it.
struct InMemoryKeys(Arc<dyn KeyStore>);

#[async_trait]
impl KeySource for InMemoryKeys {
    async fn key(&self, id: &str) -> Result<KeySigner<Arc<dyn KeyStore>>, KeySourceError> {
        KeySigner::new(Arc::clone(&self.0), KeyId::new(id), JwsAlgorithm::ES256)
            .await
            .map_err(|error| KeySourceError::NotFound(error.to_string()))
    }
}

/// The configuration of the tests with only `did:web` and `did:key` enabled, at the public URL of the test services.
fn document_configuration(services: &IdentityServices) -> ApplicationConfiguration {
    let mut configuration = agent_shared::config::config().clone();
    configuration.public_url = services.public_url.clone();
    configuration.overwrite_previous_did_web = None;
    let enabled = |enabled| ToggleOptions {
        enabled,
        preferred: None,
    };
    configuration.did_methods = HashMap::from([
        (SupportedDidMethod::Web, enabled(true)),
        (SupportedDidMethod::Key, enabled(true)),
        (SupportedDidMethod::Jwk, enabled(false)),
    ]);
    configuration
}

/// The context with the signing cache of the secret manager of its services.
async fn start_with_signing_cache(database: &Database) -> (Identity, Arc<IdentityServices>) {
    let services = IdentityServices::default();
    let settings = Settings {
        signing_cache: Arc::new(SubjectSigningCache(Arc::clone(&services.subject))),
        ..Settings::isolated(Arc::clone(&services))
    };
    (start_with(database, settings).await, services)
}

#[tokio::test]
#[serial_test::serial]
async fn serves_the_use_cases_of_documents() {
    let database = Database::start().await;
    let (identity, services) = start_with_signing_cache(&database).await;
    let access = Access::internal();
    let configuration = document_configuration(&services);
    let store: Arc<dyn KeyStore> = Arc::new(InMemoryKeyStore::new());
    let key = store
        .generate(KeySpec::new(KeyType::P256, JwsAlgorithm::ES256))
        .await
        .unwrap();
    let keys = InMemoryKeys(Arc::clone(&store));

    let ensured = identity.ensure_documents(&configuration, &keys).await.unwrap();
    assert!(!ensured.did_web_overwritten);
    let documents = identity.documents(&access, None).await.unwrap();
    assert!(documents.len() >= 2, "{documents:?}");
    let did_web = identity.did_web_document().await.unwrap();
    assert_eq!(did_web.id.as_str(), "did:web:my-domain.example.org");
    let web = identity
        .documents(&access, Some(SupportedDidMethod::Web))
        .await
        .unwrap()
        .remove(0);
    assert_eq!(
        identity
            .document(&access, &web.document_id)
            .await
            .unwrap()
            .map(|document| document.document_id),
        Some(web.document_id.clone())
    );

    let method = identity
        .add_key_to_document(&access, &keys, key.as_str())
        .await
        .unwrap();
    assert_eq!(
        identity.verification_method_of_key(key.as_str()).await.unwrap(),
        Some(method.clone())
    );
    identity.select_signing_key(&access, &method).await.unwrap();
    let signing = services
        .subject
        .get_verification_method_id(StorageKey::new(SupportedDidMethod::Web, Algorithm::ES256))
        .await;
    assert_eq!(signing, Some(method.clone()), "the signing cache follows the selection");
    let keys_now = identity.signing_keys(&access).await.unwrap();
    assert!(keys_now
        .iter()
        .any(|signing| signing.verification_method_id == method && signing.problem.is_none()));

    let refused = identity.remove_key_from_document(&access, &method).await;
    assert!(
        matches!(
            refused,
            Err(IdentityError::Document(DocumentError::SelectedSigningKeyError(_)))
        ),
        "{refused:?}"
    );
    identity.deselect_signing_key(&access, Algorithm::ES256).await.unwrap();
    assert_ne!(
        services
            .subject
            .get_verification_method_id(StorageKey::new(SupportedDidMethod::Web, Algorithm::ES256))
            .await,
        Some(method.clone()),
        "the configured key signs again"
    );
    identity.remove_key_from_document(&access, &method).await.unwrap();
    assert_eq!(identity.verification_method_of_key(key.as_str()).await.unwrap(), None);
    assert!(stored(&database)
        .await
        .iter()
        .all(|event| event.subject().starts_with("/identity/document/")));
}

/// Two instances that start at the same time on an empty database create each document once.
#[tokio::test]
#[serial_test::serial]
async fn two_instances_starting_together_create_each_document_once() {
    let database = Database::start().await;
    let (first, services) = start_with_signing_cache(&database).await;
    let (second, _) = start_with_signing_cache(&database).await;
    let configuration = document_configuration(&services);
    let keys = InMemoryKeys(Arc::new(InMemoryKeyStore::new()));

    let (on_first, on_second) = tokio::join!(
        first.ensure_documents(&configuration, &keys),
        second.ensure_documents(&configuration, &keys)
    );
    on_first.unwrap();
    on_second.unwrap();

    let mut created: Vec<String> = stored(&database)
        .await
        .iter()
        .filter(|event| event.ty().ends_with("document.created"))
        .map(|event| {
            format!(
                "{} {}",
                event.data()["did_method"],
                event.data()["with_fixed_algorithm"]
            )
        })
        .collect();
    created.sort();
    let mut once = created.clone();
    once.dedup();
    assert!(!created.is_empty());
    assert_eq!(created, once);
}

/// A start over documents that exist writes nothing, also after a key and a service were added to the `did:web`
/// document, which stay.
#[tokio::test]
#[serial_test::serial]
async fn ensuring_the_documents_twice_changes_nothing_and_keeps_added_keys() {
    let database = Database::start().await;
    let (identity, services) = start_with_signing_cache(&database).await;
    let configuration = document_configuration(&services);
    let store: Arc<dyn KeyStore> = Arc::new(InMemoryKeyStore::new());
    let key = store
        .generate(KeySpec::new(KeyType::P256, JwsAlgorithm::ES256))
        .await
        .unwrap();
    let keys = InMemoryKeys(Arc::clone(&store));
    identity.ensure_documents(&configuration, &keys).await.unwrap();
    let after_first = written(&database).await.len();
    identity.ensure_documents(&configuration, &keys).await.unwrap();
    assert_eq!(
        written(&database).await.len(),
        after_first,
        "the second start writes nothing"
    );

    let access = Access::internal();
    let method = identity
        .add_key_to_document(&access, &keys, key.as_str())
        .await
        .unwrap();
    let web = identity
        .documents(&access, Some(SupportedDidMethod::Web))
        .await
        .unwrap()
        .remove(0);
    let service = identity_kit::domain_linkage::service(
        "did:web:my-domain.example.org#linked-domains-service".parse().unwrap(),
        ["https://a.example".parse().unwrap()],
    )
    .unwrap();
    identity
        .add_service_to_document(&web.document_id, "linked-domains-service", service)
        .await
        .unwrap();
    let before = written(&database).await.len();
    identity.ensure_documents(&configuration, &keys).await.unwrap();
    assert_eq!(written(&database).await.len(), before);
    let did_web = identity.did_web_document().await.unwrap();
    assert!(did_web.verification_method(&method).is_some(), "the added key stays");
    assert_eq!(did_web.service.len(), 1, "the service stays");

    let mut disabled = configuration.clone();
    disabled.did_methods.insert(
        SupportedDidMethod::Web,
        ToggleOptions {
            enabled: false,
            preferred: None,
        },
    );
    identity.ensure_documents(&disabled, &keys).await.unwrap();
    assert_eq!(identity.did_web_document().await, None);
    identity.ensure_documents(&configuration, &keys).await.unwrap();
    assert!(identity
        .did_web_document()
        .await
        .unwrap()
        .verification_method(&method)
        .is_some());

    let mut moved = configuration.clone();
    moved.public_url = "https://other.example.org/".parse().unwrap();
    let refused = identity.ensure_documents(&moved, &keys).await;
    assert!(matches!(refused, Err(IdentityError::Start(_))), "{refused:?}");
}

/// The services of the tests with a secret manager whose configured issuer keys are new keys, under the same key IDs,
/// as after an operator replaced them.
async fn with_new_issuer_keys(earlier: &IdentityServices) -> Arc<IdentityServices> {
    let store = InMemoryKeyStore::new();
    let (es256, eddsa) = {
        let secret_manager = &agent_shared::config::config().secret_manager;
        (
            secret_manager.issuer_es256_key_id.clone(),
            secret_manager.issuer_eddsa_key_id.clone(),
        )
    };
    for (key_type, algorithm, key_id) in [
        (KeyType::P256, JwsAlgorithm::ES256, es256),
        (KeyType::Ed25519, JwsAlgorithm::EdDSA, eddsa),
    ] {
        store
            .generate(KeySpec::new(key_type, algorithm).with_label(key_id.as_str()))
            .await
            .unwrap();
    }
    let mut subject = agent_secret_manager::subject::Subject::new()
        .await
        .with_local_network_resolver();
    subject.key_store = Arc::new(store);
    let mut services = IdentityServices::new(Arc::new(subject), earlier.public_url.clone());
    services.allow_local_network_outbound = true;
    Arc::new(services)
}

/// The enabled `did:key` document of `ES256`.
async fn did_key_document(identity: &Identity) -> crate::values::document::Document {
    identity
        .documents(&Access::internal(), Some(SupportedDidMethod::Key))
        .await
        .unwrap()
        .into_iter()
        .find(|document| document.with_fixed_algorithm == Some(Algorithm::ES256))
        .unwrap()
}

/// A `did:key` document whose configured issuer key changed between two starts gets the DID of the new key, and the
/// selection under the earlier DID is withdrawn: what is signed for `did:key` after the second start verifies with the
/// key a verifier derives from the DID.
#[tokio::test]
#[serial_test::serial]
async fn a_changed_issuer_key_gives_a_did_key_document_the_did_of_the_new_key() {
    use identity_kit::jose::{DefaultVerifier, JwsVerifier as _};
    use oid4vc_core::Sign as _;

    let database = Database::start().await;
    let access = Access::internal();
    let keys = InMemoryKeys(Arc::new(InMemoryKeyStore::new()));
    let (earlier_did, earlier_method) = {
        let (identity, services) = start_with_signing_cache(&database).await;
        identity
            .ensure_documents(&document_configuration(&services), &keys)
            .await
            .unwrap();
        let document = did_key_document(&identity).await;
        let did_document = document.document.unwrap();
        let method = did_document.methods(None).next().unwrap().id.clone();
        identity.select_signing_key(&access, &method).await.unwrap();
        identity.stop().await;
        (did_document.id, method)
    };

    let services = with_new_issuer_keys(&IdentityServices::default()).await;
    let settings = Settings {
        signing_cache: Arc::new(SubjectSigningCache(Arc::clone(&services.subject))),
        ..Settings::isolated(Arc::clone(&services))
    };
    let identity = start_with(&database, settings).await;
    identity
        .ensure_documents(&document_configuration(&services), &keys)
        .await
        .unwrap();

    let document = did_key_document(&identity).await;
    let did_document = document.document.clone().unwrap();
    assert_ne!(did_document.id, earlier_did, "the document has the DID of the new key");
    assert!(document.signing_methods.is_empty(), "{document:?}");
    let refused = identity.select_signing_key(&access, &earlier_method).await;
    assert!(matches!(refused, Err(IdentityError::UnknownDid(_))), "{refused:?}");

    let message = "signed after the second start";
    let method = services.subject.key_id("did:key", Algorithm::ES256).await.unwrap();
    assert!(method.starts_with(did_document.id.as_str()), "{method}");
    let signature = services
        .subject
        .sign(message, "did:key", Algorithm::ES256)
        .await
        .unwrap();
    let derived = services.subject.resolve_public_key(&method).await.unwrap();
    DefaultVerifier
        .verify(JwsAlgorithm::ES256, message.as_bytes(), &signature, &derived)
        .unwrap();

    let before = written(&database).await.len();
    identity
        .ensure_documents(&document_configuration(&services), &keys)
        .await
        .unwrap();
    assert_eq!(written(&database).await.len(), before, "a further start writes nothing");
}

/// A start that stopped between creating the `did:web` document and updating its keys left it without the
/// verification methods of the configured keys: the next start puts them in, as the first would have.
#[tokio::test]
#[serial_test::serial]
async fn a_did_web_document_without_its_keys_gets_them_at_the_next_start() {
    use crate::document::{create_document, CreateDocument};

    let database = Database::start().await;
    let (identity, services) = start_with_signing_cache(&database).await;
    let command = CreateDocument {
        document_id: Id::generate(),
        did_method: SupportedDidMethod::Web,
        with_fixed_algorithm: None,
    };
    identity
        .inner
        .execute_on_document(
            &create_document(identity.inner.size.clone(), Arc::clone(&services)),
            command,
        )
        .await
        .unwrap();
    assert_eq!(identity.did_web_document().await.unwrap().methods(None).count(), 0);

    identity
        .ensure_documents(
            &document_configuration(&services),
            &InMemoryKeys(Arc::new(InMemoryKeyStore::new())),
        )
        .await
        .unwrap();
    assert_eq!(identity.did_web_document().await.unwrap().methods(None).count(), 2);
}

/// How many added keys fit into one event of a `did:web` document, measured with the decider; one more is refused.
#[tokio::test]
#[serial_test::serial]
async fn refuses_a_document_too_large_for_an_event() {
    let database = Database::start().await;
    let (identity, services) = start_with_signing_cache(&database).await;
    let configuration = document_configuration(&services);
    identity
        .ensure_documents(&configuration, &InMemoryKeys(Arc::new(InMemoryKeyStore::new())))
        .await
        .unwrap();
    let web = identity
        .documents(&Access::internal(), Some(SupportedDidMethod::Web))
        .await
        .unwrap()
        .remove(0);
    let id = Id::new(web.document_id.clone()).unwrap();
    let store: Arc<dyn KeyStore> = Arc::new(InMemoryKeyStore::new());
    let mut fitting = 0;
    loop {
        let key = store
            .generate(KeySpec::new(KeyType::P256, JwsAlgorithm::ES256))
            .await
            .unwrap();
        let public_key = store.public_jwk(&key).await.unwrap().with_alg("ES256");
        let command = AddPublicKey {
            document_id: id.clone(),
            public_key: Box::new(public_key),
            key_id: key.to_string(),
        };
        let written_before = written(&database).await.len();
        match identity
            .inner
            .execute_on_document(&add_public_key(identity.inner.size.clone()), command)
            .await
        {
            Ok(_) => fitting += 1,
            Err(IdentityError::Document(DocumentError::TooLarge)) => {
                assert_eq!(written(&database).await.len(), written_before, "nothing is written");
                break;
            }
            Err(other) => panic!("{other:?}"),
        }
    }
    eprintln!("{fitting} added keys fit into the `did:web` document of one event, besides its issuer keys");
    assert!(fitting > 10);
}

// Services.

/// A holder that has the presentation `presentation-1` and records every presentation it is asked for, or fails.
struct RecordingHolder {
    presentation: Option<Jwt>,
    asked: Mutex<Vec<String>>,
}

#[async_trait]
impl LinkedVerifiablePresentationSource for RecordingHolder {
    async fn signed_presentation(&self, presentation_id: &str) -> anyhow::Result<Option<Jwt>> {
        self.asked.lock().unwrap().push(presentation_id.to_string());
        match &self.presentation {
            Some(presentation) => Ok((presentation_id == "presentation-1").then(|| presentation.clone())),
            None => anyhow::bail!("the holder does not answer"),
        }
    }
}

/// The context with the `did:web` and `did:key` documents of the test configuration, the signing cache of its
/// services, and `holder` as the source of presentations.
async fn with_documents(database: &Database, holder: Arc<RecordingHolder>) -> (Identity, Arc<IdentityServices>) {
    let defaults = IdentityServices::default();
    let services = Arc::new(IdentityServices {
        subject: Arc::clone(&defaults.subject),
        public_url: defaults.public_url.clone(),
        linkage_clock: Arc::clone(&defaults.linkage_clock),
        cname_resolver: Arc::clone(&defaults.cname_resolver),
        client: defaults.client.clone(),
        allow_local_network_outbound: defaults.allow_local_network_outbound,
        linked_verifiable_presentations: holder,
    });
    let settings = Settings {
        signing_cache: Arc::new(SubjectSigningCache(Arc::clone(&services.subject))),
        ..Settings::isolated(Arc::clone(&services))
    };
    let identity = start_with(database, settings).await;
    identity
        .ensure_documents(
            &document_configuration(&services),
            &InMemoryKeys(Arc::new(InMemoryKeyStore::new())),
        )
        .await
        .unwrap();
    (identity, services)
}

/// The presentation of the organisation of the fakes, signed with its configured ES256 issuer key.
async fn presentation_of_the_organisation(services: &IdentityServices) -> Jwt {
    let presentations = crate::test_fakes::presentations(services).await;
    let (_, presentation) = presentations
        .into_iter()
        .find(|(placeholder, _)| *placeholder == "<presentation of the organisation>")
        .unwrap();
    presentation.as_str().unwrap().parse().unwrap()
}

#[tokio::test]
#[serial_test::serial]
async fn serves_the_use_cases_of_services() {
    let database = Database::start().await;
    let holder = Arc::new(RecordingHolder {
        presentation: None,
        asked: Mutex::default(),
    });
    let (identity, services) = with_documents(&database, Arc::clone(&holder)).await;
    let access = Access::internal();
    let origins = vec![
        "https://a.example".parse().unwrap(),
        "https://b.example/path".parse().unwrap(),
    ];

    let change = identity.add_linked_domains(&access, origins.clone()).await.unwrap();
    assert!(change.documents_not_synchronized.is_none());
    let configuration = identity.did_configuration().await.unwrap();
    assert_eq!(configuration.linked_dids.len(), 4, "two origins, two issuer keys");
    let did_web = identity.did_web_document().await.unwrap();
    assert_eq!(did_web.service.len(), 1, "the linked domains in the `did:web` document");
    let listed = identity.services(&access).await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].origins.len(), 2);

    identity.remove_linked_domains(&access, origins).await.unwrap();
    assert_eq!(identity.did_configuration().await, None);
    assert!(identity.did_web_document().await.unwrap().service.is_empty());
    assert!(identity
        .service(&access, "linked-domains-service")
        .await
        .unwrap()
        .is_none());

    // The presentations of the holder.
    let refused = identity
        .add_linked_verifiable_presentations(&access, vec!["presentation-1".to_string()])
        .await;
    assert!(matches!(refused, Err(IdentityError::Holder(_))), "{refused:?}");
    drop(identity);
    let holder = Arc::new(RecordingHolder {
        presentation: Some(presentation_of_the_organisation(&services).await),
        asked: Mutex::default(),
    });
    let (identity, _) = with_documents(&database, Arc::clone(&holder)).await;
    identity
        .add_linked_verifiable_presentations(&access, vec!["presentation-1".to_string()])
        .await
        .unwrap();
    assert!(identity
        .published_linked_verifiable_presentation("presentation-1")
        .await
        .unwrap()
        .is_some());
    assert_eq!(identity.did_web_document().await.unwrap().service.len(), 1);
    identity
        .remove_linked_verifiable_presentations(&access, vec!["presentation-1".to_string()])
        .await
        .unwrap();
    assert!(identity
        .published_linked_verifiable_presentation("presentation-1")
        .await
        .unwrap()
        .is_none());
    assert!(identity.did_web_document().await.unwrap().service.is_empty());
    let types: Vec<String> = written(&database)
        .await
        .into_iter()
        .filter(|(subject, _)| subject.starts_with("/identity/service/"))
        .map(|(_, ty)| ty)
        .collect();
    assert_eq!(
        types,
        [
            "com.impierce.unicore.identity.service.linked-domains-added",
            "com.impierce.unicore.identity.service.linked-domains-removed",
            "com.impierce.unicore.identity.service.linked-verifiable-presentations-added",
            "com.impierce.unicore.identity.service.linked-verifiable-presentations-removed",
        ]
    );
}

/// A refused question asks the holder nothing and writes nothing; a signing key that cannot sign refuses the linking
/// before anything is written.
#[tokio::test]
#[serial_test::serial]
async fn asks_every_question_before_the_holder_or_the_signer() {
    let database = Database::start().await;
    let holder = Arc::new(RecordingHolder {
        presentation: None,
        asked: Mutex::default(),
    });
    let (identity, services) = with_documents(&database, Arc::clone(&holder)).await;
    let before = written(&database).await.len();
    let checker = Arc::new(Refusing(
        "identity.services.linked_verifiable_presentations.add",
        Mutex::default(),
    ));
    let access = Access::new(checker, Caller::Anonymous);
    let refused = identity
        .add_linked_verifiable_presentations(&access, vec!["presentation-1".to_string()])
        .await;
    assert!(matches!(refused, Err(IdentityError::Authorization(_))), "{refused:?}");
    assert!(holder.asked.lock().unwrap().is_empty());

    let web = identity
        .documents(&Access::internal(), Some(SupportedDidMethod::Web))
        .await
        .unwrap()
        .remove(0);
    let es256 = web
        .document
        .unwrap()
        .methods(None)
        .find(|method| method.public_key_jwk().and_then(|jwk| jwk.alg()) == Some("ES256"))
        .unwrap()
        .id
        .clone();
    services
        .subject
        .set_method_key(
            es256.clone(),
            agent_secret_manager::subject::MethodKey::Unavailable("its provider does not answer".to_string()),
        )
        .await;
    let refused = identity
        .add_linked_domains(&Access::internal(), vec!["https://a.example".parse().unwrap()])
        .await;
    services.subject.retain_method_keys(|method| *method != es256).await;
    assert!(
        matches!(refused, Err(IdentityError::Service(ServiceError::SigningError(_)))),
        "{refused:?}"
    );
    assert_eq!(written(&database).await.len(), before, "nothing is written");
}

/// The most origins one `linked-domains-added` holds with the two issuer keys, measured through the facade; one more
/// is refused before anything is written. A command whose documents cannot be synchronized after it was written
/// answers that it was written.
#[tokio::test]
#[serial_test::serial]
async fn refuses_a_service_too_large_for_an_event() {
    let database = Database::start().await;
    let holder = Arc::new(RecordingHolder {
        presentation: None,
        asked: Mutex::default(),
    });
    let (identity, _) = with_documents(&database, holder).await;
    let access = Access::internal();
    let mut fitting = 0;
    loop {
        let origin: url::Url = format!("https://origin-{fitting}.example").parse().unwrap();
        let before = written(&database).await.len();
        match identity.add_linked_domains(&access, vec![origin]).await {
            Ok(change) => {
                assert!(change.documents_not_synchronized.is_none());
                fitting += 1;
            }
            Err(IdentityError::Service(ServiceError::TooLarge)) => {
                assert_eq!(written(&database).await.len(), before, "nothing is written");
                break;
            }
            Err(other) => panic!("{other:?}"),
        }
    }
    eprintln!("{fitting} linked origins fit into one `linked-domains-added` with two verification methods");
    assert!(fitting > 10);
}

/// The documents cannot take the entry of the linked domains: the maintenance fails, a change that leads to a larger
/// entry is refused before anything is written, and a removal, which is not checked, is written and answers that the
/// documents were not synchronized.
#[tokio::test]
#[serial_test::serial]
async fn a_failing_synchronization_answers_that_the_command_was_written() {
    use crate::test_fakes::documents_that_cannot_take_the_linked_domains;

    let database = Database::start().await;
    let holder = Arc::new(RecordingHolder {
        presentation: None,
        asked: Mutex::default(),
    });
    let (identity, _) = with_documents(&database, holder).await;
    let access = Access::internal();
    documents_that_cannot_take_the_linked_domains(&identity).await;

    let maintained = identity.maintain_services().await;
    assert!(
        matches!(maintained, Err(IdentityError::Document(DocumentError::TooLarge))),
        "{maintained:?}"
    );

    let before = written(&database).await.len();
    let refused = identity
        .add_linked_domains(&access, vec!["https://c.example".parse().unwrap()])
        .await;
    assert!(
        matches!(refused, Err(IdentityError::Service(ServiceError::DocumentTooLarge))),
        "{refused:?}"
    );
    assert_eq!(written(&database).await.len(), before, "nothing is written");

    let change = identity
        .remove_linked_domains(&access, vec!["https://b.example".parse().unwrap()])
        .await
        .unwrap();
    assert!(
        matches!(
            change.documents_not_synchronized,
            Some(IdentityError::Document(DocumentError::TooLarge))
        ),
        "{change:?}"
    );
    assert_eq!(written(&database).await.len(), before + 1, "the service was written");
    assert!(identity.did_configuration().await.is_some());
}
