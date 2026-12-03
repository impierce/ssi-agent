//! The facade against a real `EventSourcingDB`. Every test starts a database of its own
//! (`eventsourcingdb::test_database`): the binary that `EVENTSOURCINGDB_BINARY` names, or else a container.

use crate::access::Access;
use crate::domain::event_publisher::config::{
    EventPublisherConfig, EventPublisherFilter, HttpPublisherConfig, REDACTED_HEADER_VALUE,
};
use crate::domain::event_publisher::error::CreateEventPublisherError;
use crate::domain::event_publisher::error::EventPublisherError;
use crate::domain::event_publisher::services::KnownEventTypes;
use crate::facade::{EventPublishing, EventPublishingError, NewPublisher, PublisherChanges, Settings};
use crate::publisher::subjects;
use architecturekit::eventsourcingdb::request_options::ReadEventsOptions;
use chrono::{DateTime, Utc};
use eventsourcingdb::test_database::Database;
use futures::TryStreamExt as _;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

const SOURCE: &str = "https://unicore.test";
const ISSUED: &str = "com.impierce.unicore.issuance.credential.issued";

fn time(minute: u32) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(&format!("2026-01-01T00:{minute:02}:00Z"))
        .unwrap()
        .to_utc()
}

/// Settings with a clock that moves on by a minute on every reading and IDs counted from 1.
fn settings() -> Settings {
    let minutes = Arc::new(AtomicUsize::new(0));
    let ids = Arc::new(AtomicUsize::new(0));
    Settings {
        known_event_types: KnownEventTypes::with_event_types([ISSUED]),
        allow_local_network_targets: false,
        clock: Arc::new(move || time(u32::try_from(minutes.fetch_add(1, Ordering::SeqCst)).unwrap())),
        ids: Arc::new(move || uuid::Uuid::from_u128(ids.fetch_add(1, Ordering::SeqCst) as u128 + 1)),
    }
}

fn webhook(headers: &[(&str, &str)]) -> EventPublisherConfig {
    EventPublisherConfig::Http(HttpPublisherConfig {
        target_url: "https://webhook.example.org/unicore".to_string(),
        headers: Some(
            headers
                .iter()
                .map(|(name, value)| ((*name).to_string(), (*value).to_string()))
                .collect(),
        ),
    })
}

fn new_publisher() -> NewPublisher {
    NewPublisher {
        name: " Example Webhook ".to_string(),
        description: None,
        enabled: true,
        filter: EventPublisherFilter {
            types: vec![ISSUED.to_string()],
        },
        config: webhook(&[("Authorization", "Bearer example-token")]),
    }
}

fn headers_of(config: Option<&EventPublisherConfig>) -> BTreeMap<String, String> {
    match config {
        Some(EventPublisherConfig::Http(http)) => http.headers.clone().unwrap_or_default(),
        other => panic!("no HTTP configuration: {other:?}"),
    }
}

/// The publisher answered on creation is the one the read model holds afterwards, its header values redacted; the
/// event stores them, on the publisher's subject.
#[tokio::test]
async fn a_created_publisher_is_answered_and_read_with_its_headers_redacted() {
    let database = Database::start().await;
    let context = EventPublishing::start(database.client(), SOURCE, settings())
        .await
        .unwrap();
    let access = Access::internal();

    let created = context.create_event_publisher(&access, new_publisher()).await.unwrap();
    assert_eq!(created.id, "00000000-0000-0000-0000-000000000001");
    assert_eq!(created.name, "Example Webhook");
    assert_eq!(created.created_at, time(0));
    assert_eq!(
        headers_of(created.config.as_ref())["authorization"],
        REDACTED_HEADER_VALUE
    );
    assert_eq!(
        context.event_publisher(&access, &created.id).await.unwrap(),
        Some(created.clone())
    );
    assert_eq!(
        context.event_publishers(&access).await.unwrap(),
        std::slice::from_ref(&created)
    );

    let stored: Vec<_> = database
        .client()
        .read_events(
            subjects::of(&created.id).unwrap().as_str(),
            Some(ReadEventsOptions::default()),
        )
        .await
        .unwrap()
        .try_collect()
        .await
        .unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(
        stored[0].ty(),
        "com.impierce.unicore.event-publishing.event-publisher.created"
    );
    assert_eq!(
        stored[0].data()["config"]["headers"]["authorization"],
        "Bearer example-token"
    );
}

/// An update with the placeholder keeps the header value; one that changes nothing writes nothing and answers the
/// publisher as it is; deactivating, activating and deleting follow, and a deleted publisher is no longer read.
#[tokio::test]
async fn a_publisher_is_updated_deactivated_activated_and_deleted() {
    let database = Database::start().await;
    let context = EventPublishing::start(database.client(), SOURCE, settings())
        .await
        .unwrap();
    let access = Access::internal();
    let created = context.create_event_publisher(&access, new_publisher()).await.unwrap();

    let updated = context
        .update_event_publisher(
            &access,
            &created.id,
            PublisherChanges {
                description: Some(Some("Forwards issuance events".to_string())),
                config: Some(webhook(&[("authorization", REDACTED_HEADER_VALUE)])),
                ..PublisherChanges::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(updated.description.as_deref(), Some("Forwards issuance events"));
    assert_eq!(updated.created_at, time(0));
    assert_eq!(updated.last_modified_at, time(1));
    let unchanged = context
        .update_event_publisher(&access, &created.id, PublisherChanges::default())
        .await
        .unwrap();
    assert_eq!(unchanged, updated);

    context.deactivate_event_publisher(&access, &created.id).await.unwrap();
    assert!(
        !context
            .event_publisher(&access, &created.id)
            .await
            .unwrap()
            .unwrap()
            .enabled
    );
    context.activate_event_publisher(&access, &created.id).await.unwrap();
    let activated = context.event_publisher(&access, &created.id).await.unwrap().unwrap();
    assert!(activated.enabled);
    assert_eq!(activated.last_modified_at, time(3));

    let stored: Vec<_> = database
        .client()
        .read_events(
            subjects::of(&created.id).unwrap().as_str(),
            Some(ReadEventsOptions::default()),
        )
        .await
        .unwrap()
        .try_collect()
        .await
        .unwrap();
    assert_eq!(
        stored[3].data()["config"]["headers"]["authorization"],
        "Bearer example-token",
        "the placeholder kept the value"
    );

    assert_eq!(
        context.delete_event_publisher(&access, &created.id).await.unwrap(),
        created.id
    );
    assert_eq!(context.event_publisher(&access, &created.id).await.unwrap(), None);
    assert!(context.event_publishers(&access).await.unwrap().is_empty());
    assert!(matches!(
        context.activate_event_publisher(&access, &created.id).await,
        Err(EventPublishingError::Refused(
            EventPublisherError::EventPublisherNotFound
        ))
    ));
}

/// An ID that cannot be a segment of a subject names no publisher, for every command.
#[tokio::test]
async fn an_id_that_cannot_name_a_subject_is_not_found() {
    let database = Database::start().await;
    let context = EventPublishing::start(database.client(), SOURCE, settings())
        .await
        .unwrap();
    let access = Access::internal();
    for id in ["a/b", "pub 1", "../x"] {
        assert!(matches!(
            context
                .update_event_publisher(&access, id, PublisherChanges::default())
                .await,
            Err(EventPublishingError::Refused(
                EventPublisherError::EventPublisherNotFound
            ))
        ));
        for result in [
            context.activate_event_publisher(&access, id).await,
            context.deactivate_event_publisher(&access, id).await,
            context.delete_event_publisher(&access, id).await,
        ] {
            assert!(matches!(
                result,
                Err(EventPublishingError::Refused(
                    EventPublisherError::EventPublisherNotFound
                ))
            ));
        }
        assert_eq!(context.event_publisher(&access, id).await.unwrap(), None);
    }
}

/// A publisher whose event would not fit into an event of 64 KiB is refused, and nothing is written; the largest one
/// that is not refused is stored. With the name, filter and target URL of [`new_publisher`], the largest value of a
/// single header is printed (`--nocapture`); measured: 64,561 bytes.
#[tokio::test]
async fn a_publisher_too_large_for_an_event_is_refused() {
    let database = Database::start().await;
    let context = EventPublishing::start(database.client(), SOURCE, settings())
        .await
        .unwrap();
    let access = Access::internal();
    let with_header_bytes = |bytes: usize| NewPublisher {
        config: webhook(&[("x-large", &"a".repeat(bytes))]),
        ..new_publisher()
    };
    let fits = |bytes: usize| {
        let config = match with_header_bytes(bytes).config {
            EventPublisherConfig::Http(http) => http,
            EventPublisherConfig::Nats(_) => unreachable!(),
        };
        let event = crate::publisher::Created {
            id: "00000000-0000-0000-0000-000000000001".to_string(),
            name: "Example Webhook".to_string(),
            description: None,
            enabled: true,
            filter: EventPublisherFilter {
                types: vec![ISSUED.to_string()],
            },
            config: EventPublisherConfig::Http(config),
            occurred_at: time(0),
        };
        eventsourcingdb::EventSize::new(SOURCE)
            .fits(&subjects::of("00000000-0000-0000-0000-000000000001").unwrap(), &event)
    };
    let (mut low, mut high) = (0, 70_000);
    while high - low > 1 {
        let middle = usize::midpoint(low, high);
        if fits(middle) {
            low = middle;
        } else {
            high = middle;
        }
    }
    println!("largest header value that fits: {low} bytes");

    assert!(context
        .create_event_publisher(&access, with_header_bytes(low))
        .await
        .is_ok());
    assert!(matches!(
        context
            .create_event_publisher(&access, with_header_bytes(low + 1))
            .await,
        Err(EventPublishingError::Refused(EventPublisherError::TooLarge))
    ));
    assert_eq!(context.event_publishers(&access).await.unwrap().len(), 1);
}

/// Creating under an ID that has a publisher is refused, as the IDs come from the facade only when the ID source
/// repeats one.
#[tokio::test]
async fn a_publisher_is_created_once_per_id() {
    let database = Database::start().await;
    let context = EventPublishing::start(
        database.client(),
        SOURCE,
        Settings {
            ids: Arc::new(|| uuid::Uuid::from_u128(7)),
            ..settings()
        },
    )
    .await
    .unwrap();
    let access = Access::internal();
    context.create_event_publisher(&access, new_publisher()).await.unwrap();
    assert!(matches!(
        context.create_event_publisher(&access, new_publisher()).await,
        Err(EventPublishingError::Refused(
            EventPublisherError::CreateEventPublisherError(CreateEventPublisherError::AlreadyExists(_))
        ))
    ));
}

/// Two updates of one publisher at the same time both take effect: the one that meets a conflict is decided again on
/// the state the other left. The first update is held while it decides, at its first reading of the clock, until the
/// second has written. It waits with `block_in_place`, so that the worker thread hands its queued tasks to another
/// thread first: among them can be the connection to the database that the second update needs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_updates_at_the_same_time_both_take_effect() {
    let database = Database::start().await;
    let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let gate = Arc::new(Mutex::new(Some((entered_tx, release_rx))));
    let readings = Arc::new(AtomicUsize::new(0));
    let clock = {
        let gate = Arc::clone(&gate);
        let readings = Arc::clone(&readings);
        Arc::new(move || {
            // The second reading of the clock is that of the first update; it waits for the release.
            if readings.fetch_add(1, Ordering::SeqCst) == 1 {
                let held = gate.lock().unwrap().take();
                if let Some((entered, release)) = held {
                    entered.send(()).unwrap();
                    tokio::task::block_in_place(|| release.recv().unwrap());
                }
            }
            time(0)
        })
    };
    let context = Arc::new(
        EventPublishing::start(database.client(), SOURCE, Settings { clock, ..settings() })
            .await
            .unwrap(),
    );
    let access = Access::internal();
    let created = context.create_event_publisher(&access, new_publisher()).await.unwrap();

    let first = tokio::spawn({
        let context = Arc::clone(&context);
        let id = created.id.clone();
        async move {
            context
                .update_event_publisher(
                    &Access::internal(),
                    &id,
                    PublisherChanges {
                        name: Some("Renamed".to_string()),
                        ..PublisherChanges::default()
                    },
                )
                .await
        }
    });
    tokio::task::spawn_blocking(move || entered_rx.recv().unwrap())
        .await
        .unwrap();
    context
        .update_event_publisher(
            &access,
            &created.id,
            PublisherChanges {
                description: Some(Some("Described".to_string())),
                ..PublisherChanges::default()
            },
        )
        .await
        .unwrap();
    release_tx.send(()).unwrap();
    let first = first.await.unwrap().unwrap();

    assert_eq!(first.name, "Renamed");
    assert_eq!(first.description.as_deref(), Some("Described"));
}

mod workers {
    //! The workers follow the publisher events stored in the database, whichever instance wrote them.

    use super::*;
    use crate::stream::FanOut;
    use crate::workers::PublisherWorkers;
    use architecturekit::{CancellationToken, Revisioned as _};
    use shared_kernel::event_bus::CloudEvent;
    use std::time::Duration;
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn local_settings() -> Settings {
        Settings {
            allow_local_network_targets: true,
            ..settings()
        }
    }

    fn to(server: &MockServer, hook: &str, enabled: bool) -> NewPublisher {
        NewPublisher {
            enabled,
            config: EventPublisherConfig::Http(HttpPublisherConfig {
                target_url: format!("{}/{hook}", server.uri()),
                headers: None,
            }),
            ..new_publisher()
        }
    }

    /// Waits until `workers` have followed every event stored in `database`.
    async fn followed(database: &Database, workers: &PublisherWorkers) {
        let stored: Vec<_> = database
            .client()
            .read_events(
                "/",
                Some(ReadEventsOptions {
                    recursive: true,
                    ..ReadEventsOptions::default()
                }),
            )
            .await
            .unwrap()
            .try_collect()
            .await
            .unwrap();
        let last = stored.last().unwrap().id().parse().unwrap();
        tokio::time::timeout(Duration::from_secs(10), workers.progress().wait_for(last))
            .await
            .expect("the workers follow within 10 seconds")
            .unwrap();
    }

    async fn requests_to(server: &MockServer, hook: &str) -> usize {
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|request| request.url.path() == format!("/{hook}"))
            .count()
    }

    /// At the start, the workers of the enabled publishers run, and deliver what the fan-out hands them; a disabled
    /// publisher has none.
    #[tokio::test]
    async fn the_enabled_publishers_have_workers_from_the_start() {
        let database = Database::start().await;
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        let context = EventPublishing::start(database.client(), SOURCE, local_settings())
            .await
            .unwrap();
        let access = Access::internal();
        let enabled = context
            .create_event_publisher(&access, to(&server, "on", true))
            .await
            .unwrap();
        let disabled = context
            .create_event_publisher(&access, to(&server, "off", false))
            .await
            .unwrap();

        let fan_out = FanOut::new(16);
        let workers = PublisherWorkers::start(
            context.store(),
            Arc::new(fan_out.clone()),
            true,
            CancellationToken::new(),
        )
        .await
        .unwrap();
        assert!(workers.is_active(&enabled.id));
        assert!(!workers.is_active(&disabled.id));
        assert_eq!(workers.active_count(), 1);

        fan_out.send(CloudEvent::new(ISSUED, "/services/issuance").with_id("1"));
        tokio::time::timeout(Duration::from_secs(10), async {
            while requests_to(&server, "on").await == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the enabled publisher delivers");
        assert_eq!(requests_to(&server, "off").await, 0);
    }

    /// Waits until `server` has received a request to `hook`.
    async fn delivered_to(server: &MockServer, hook: &str, count: usize) {
        tokio::time::timeout(Duration::from_secs(10), async {
            while requests_to(server, hook).await < count {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the publisher delivers");
    }

    /// A command answers after the workers of this instance have followed it: a publisher created or activated has a
    /// worker, and one deactivated or deleted delivers nothing of what is fanned out right after the answer, while a
    /// publisher that stays enabled delivers it.
    #[tokio::test]
    async fn a_command_answers_after_the_workers_of_this_instance_followed_it() {
        let database = Database::start().await;
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        let context = EventPublishing::start(database.client(), SOURCE, local_settings())
            .await
            .unwrap();
        let fan_out = FanOut::new(16);
        let workers = PublisherWorkers::start(
            context.store(),
            Arc::new(fan_out.clone()),
            true,
            CancellationToken::new(),
        )
        .await
        .unwrap();
        context.wait_for_workers(&workers);
        let access = Access::internal();

        let stays = context
            .create_event_publisher(&access, to(&server, "stays", true))
            .await
            .unwrap();
        assert!(workers.is_active(&stays.id));
        let created = context
            .create_event_publisher(&access, to(&server, "stops", true))
            .await
            .unwrap();
        assert!(workers.is_active(&created.id));

        context.deactivate_event_publisher(&access, &created.id).await.unwrap();
        assert!(!workers.is_active(&created.id));
        fan_out.send(CloudEvent::new(ISSUED, "/services/issuance").with_id("1"));
        delivered_to(&server, "stays", 1).await;
        assert_eq!(requests_to(&server, "stops").await, 0);

        context.activate_event_publisher(&access, &created.id).await.unwrap();
        assert!(workers.is_active(&created.id));
        context.delete_event_publisher(&access, &created.id).await.unwrap();
        assert!(!workers.is_active(&created.id));
        fan_out.send(CloudEvent::new(ISSUED, "/services/issuance").with_id("2"));
        delivered_to(&server, "stays", 2).await;
        assert_eq!(requests_to(&server, "stops").await, 0);
    }

    /// Changes made through another instance on the same database start, keep, replace and stop the workers of this
    /// one, without a restart.
    #[tokio::test]
    async fn changes_through_another_instance_take_effect() {
        let database = Database::start().await;
        let server = MockServer::start().await;
        let this = EventPublishing::start(database.client(), SOURCE, local_settings())
            .await
            .unwrap();
        let workers = PublisherWorkers::start(this.store(), Arc::new(FanOut::new(16)), true, CancellationToken::new())
            .await
            .unwrap();
        let other = EventPublishing::start(database.client(), SOURCE, local_settings())
            .await
            .unwrap();
        let access = Access::internal();

        let created = other
            .create_event_publisher(&access, to(&server, "a", true))
            .await
            .unwrap();
        followed(&database, &workers).await;
        assert!(workers.is_active(&created.id));

        other.deactivate_event_publisher(&access, &created.id).await.unwrap();
        followed(&database, &workers).await;
        assert!(!workers.is_active(&created.id));

        other.activate_event_publisher(&access, &created.id).await.unwrap();
        followed(&database, &workers).await;
        assert!(workers.is_active(&created.id));

        other
            .update_event_publisher(
                &access,
                &created.id,
                PublisherChanges {
                    name: Some("Renamed".to_string()),
                    ..PublisherChanges::default()
                },
            )
            .await
            .unwrap();
        followed(&database, &workers).await;
        let kept = workers.task_of(&created.id).unwrap();

        other
            .update_event_publisher(
                &access,
                &created.id,
                PublisherChanges {
                    name: Some("Renamed again".to_string()),
                    ..PublisherChanges::default()
                },
            )
            .await
            .unwrap();
        followed(&database, &workers).await;
        assert_eq!(workers.task_of(&created.id), Some(kept), "a rename keeps the worker");

        other
            .update_event_publisher(
                &access,
                &created.id,
                PublisherChanges {
                    filter: Some(EventPublisherFilter {
                        types: vec!["com.impierce.unicore.issuance.*".to_string()],
                    }),
                    ..PublisherChanges::default()
                },
            )
            .await
            .unwrap();
        followed(&database, &workers).await;
        let after_filter = workers.task_of(&created.id).unwrap();
        assert_ne!(after_filter, kept, "a change of filter replaces the worker");

        other
            .update_event_publisher(
                &access,
                &created.id,
                PublisherChanges {
                    config: Some(EventPublisherConfig::Http(HttpPublisherConfig {
                        target_url: format!("{}/b", server.uri()),
                        headers: None,
                    })),
                    ..PublisherChanges::default()
                },
            )
            .await
            .unwrap();
        followed(&database, &workers).await;
        let after_config = workers.task_of(&created.id).unwrap();
        assert_ne!(
            after_config, after_filter,
            "a change of configuration replaces the worker"
        );

        other.delete_event_publisher(&access, &created.id).await.unwrap();
        followed(&database, &workers).await;
        assert!(!workers.is_active(&created.id));
        assert_eq!(workers.active_count(), 0);
    }
}
