//! The facade against a real `EventSourcingDB`. Every test starts a database of its own, see
//! [`crate::test_database`]: the binary that `EVENTSOURCINGDB_BINARY` names, or else a container.

use crate::access::Access;
use crate::configuration::ProfileObserver;
use crate::error::ProfileError;
use crate::facade::{Identity, IdentityError, ProfileChanges, Settings};
use crate::profile::{Profile, Source};
use crate::test_database::Database;
use agent_shared::config::{Display, Logo};
use architecturekit::eventsourcingdb::request_options::ReadEventsOptions;
use architecturekit::eventsourcingdb::Event as StoredEvent;
use async_trait::async_trait;
use eventsourcingdb::StoreFailure;
use futures::TryStreamExt as _;
use shared_kernel::authorization::{
    AuthorizationChecker, AuthorizationError, AuthorizationOperation, AuthorizationRequest, Caller,
};
use std::sync::{Arc, Mutex};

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

async fn start(database: &Database) -> Identity {
    start_with(database, Settings::default()).await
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
async fn rebuilds_the_read_models_on_a_new_start() {
    let database = Database::start().await;
    let access = Access::internal();
    let profile = {
        let identity = start(&database).await;
        identity
            .ensure_profile(Some(&display("Example Organisation")), true)
            .await
            .unwrap();
        let profile = identity.profile(&access).await.unwrap();
        identity.stop().await;
        profile
    };
    let identity = start(&database).await;
    assert_eq!(identity.profile(&access).await.unwrap(), profile);
    assert!(identity.supervision().is_ready());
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
