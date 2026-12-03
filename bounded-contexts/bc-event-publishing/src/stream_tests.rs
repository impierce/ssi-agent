//! The integration event stream against a real `EventSourcingDB`, with a context of its own: events of type
//! `com.impierce.unicore.test.thing.happened` are integration events, other events are not.

use crate::stream::{CatchUp, IntegrationEventStream};
use architecturekit::eventsourcingdb::event::EventCandidate;
use architecturekit::CancellationToken;
use eventsourcingdb::test_database::Database;
use futures::StreamExt as _;
use serde_json::{json, Value};
use shared_kernel::event_bus::{CloudEvent, EventBus as _, EventBusError, EventFilter};
use shared_kernel::{ContextIntegrationEvents, IntegrationEventGroupDoc, IntegrationEventVariantDoc};
use std::time::Duration;

const SOURCE: &str = "https://unicore.test";
const HAPPENED: &str = "com.impierce.unicore.test.thing.happened";
const IGNORED: &str = "com.impierce.unicore.test.thing.ignored";

/// The integration event of a stored event of the tests; data without a string `id` does not decode.
fn integration_event(event_type: &str, data: &Value) -> Result<Option<CloudEvent>, serde_json::Error> {
    if event_type != HAPPENED {
        return Ok(None);
    }
    let id: String = serde_json::from_value(data["id"].clone())?;
    Ok(Some(
        CloudEvent::new("com.impierce.unicore.test.happened", "/services/test")
            .with_subject(id)
            .with_data(data.clone()),
    ))
}

const TEST_CONTEXT: ContextIntegrationEvents = ContextIntegrationEvents {
    docs: IntegrationEventGroupDoc {
        name: "TestIntegrationEvent",
        source: "/services/test",
        description: "",
        variants: &[IntegrationEventVariantDoc {
            variant_name: "Happened",
            event_type: "com.impierce.unicore.test.happened",
            description: "",
            subject_field: Some("id"),
            fields: &[],
        }],
    },
    stored_event_types: &[&[HAPPENED]],
    integration_event,
};

/// Writes an event of `event_type` about the thing `id`, and answers with the ID the database gave it.
async fn write(database: &Database, event_type: &str, id: &str) -> String {
    let written = database
        .client()
        .write_events(
            vec![EventCandidate::builder()
                .source(SOURCE.to_string())
                .subject(format!("/test/thing/{id}"))
                .ty(event_type.to_string())
                .data(json!({ "id": id }))
                .build()],
            vec![],
        )
        .await
        .unwrap();
    written[0].id().to_string()
}

async fn start(database: &Database) -> IntegrationEventStream {
    IntegrationEventStream::start(database.client(), SOURCE, vec![TEST_CONTEXT], CancellationToken::new())
        .await
        .unwrap()
}

async fn next(events: &mut shared_kernel::BusEventStream) -> Result<CloudEvent, EventBusError> {
    tokio::time::timeout(Duration::from_secs(10), events.next())
        .await
        .expect("an integration event within 10 seconds")
        .expect("the stream goes on")
}

fn ids(catch_up: &CatchUp) -> Vec<&str> {
    catch_up.events.iter().map(|event| event.id.as_str()).collect()
}

/// A subscriber gets the integration event of each event stored after the stream started, with the stored event's ID
/// and time, and nothing for an event without integration event or of before the start.
#[tokio::test]
async fn the_stream_fans_out_the_integration_events_of_the_events_stored_after_its_start() {
    let database = Database::start().await;
    write(&database, HAPPENED, "before").await;
    let stream = start(&database).await;
    let mut events = stream.subscribe(EventFilter::default());

    write(&database, IGNORED, "a").await;
    let id = write(&database, HAPPENED, "b").await;
    let event = next(&mut events).await.unwrap();
    assert_eq!(event.id, id);
    assert_eq!(event.event_type, "com.impierce.unicore.test.happened");
    assert_eq!(event.source, "/services/test");
    assert_eq!(event.subject.as_deref(), Some("b"));
    assert_eq!(event.data, Some(json!({ "id": "b" })));
    assert!(event.time.is_some());
    assert_eq!(
        stream
            .known_event_types()
            .validate_and_normalize(vec!["test.happened".to_string()])
            .unwrap()
            .len(),
        1
    );
}

/// The catch-up reads the database: the latest events up to the limit, those after a `Last-Event-ID` with a cut it
/// reports, and the latest for an ID that is no position of the database.
#[tokio::test]
async fn the_catch_up_reads_the_integration_events_of_before_from_the_database() {
    let database = Database::start().await;
    let first = write(&database, HAPPENED, "a").await;
    write(&database, IGNORED, "x").await;
    let second = write(&database, HAPPENED, "b").await;
    let third = write(&database, HAPPENED, "a").await;
    let stream = start(&database).await;
    let all = EventFilter::default();

    let latest = stream.catch_up(&all, None, 2).await.unwrap();
    assert_eq!(ids(&latest), [second.as_str(), third.as_str()]);
    assert!(!latest.truncated && !latest.unknown_last_event_id);
    assert_eq!(latest.up_to.as_deref(), Some(third.as_str()));

    let after = stream.catch_up(&all, Some(&first), 100).await.unwrap();
    assert_eq!(ids(&after), [second.as_str(), third.as_str()]);
    let cut = stream.catch_up(&all, Some(&first), 1).await.unwrap();
    assert_eq!(ids(&cut), [second.as_str()]);
    assert!(cut.truncated);
    assert_eq!(cut.resume_after.as_deref(), Some(second.as_str()));
    assert_eq!(cut.up_to.as_deref(), Some(third.as_str()));
    assert!(stream
        .catch_up(&all, Some(&third), 100)
        .await
        .unwrap()
        .events
        .is_empty());

    let subject_a = EventFilter {
        subject: Some("a".to_string()),
        ..EventFilter::default()
    };
    assert_eq!(
        ids(&stream.catch_up(&subject_a, None, 100).await.unwrap()),
        [first.as_str(), third.as_str()]
    );

    for unknown in ["offer:a:1", "", "99999"] {
        let caught_up = stream.catch_up(&all, Some(unknown), 1).await.unwrap();
        assert!(caught_up.unknown_last_event_id, "{unknown:?}");
        assert_eq!(ids(&caught_up), [third.as_str()]);
    }
}

/// A subscriber that falls more than the capacity of the fan-out behind loses the oldest events and is told how many.
#[tokio::test]
async fn a_subscriber_that_falls_behind_is_told_how_many_it_lost() {
    let database = Database::start().await;
    let stream = IntegrationEventStream::start_with_capacity(
        database.client(),
        SOURCE,
        vec![TEST_CONTEXT],
        CancellationToken::new(),
        2,
    )
    .await
    .unwrap();
    let mut lagging = stream.subscribe(EventFilter::default());
    let mut written = Vec::new();
    for index in 0..5 {
        written.push(write(&database, HAPPENED, &format!("t{index}")).await);
    }
    architecturekit::Revisioned::wait_for(stream.progress(), written[4].parse().unwrap())
        .await
        .unwrap();

    assert!(matches!(next(&mut lagging).await, Err(EventBusError::Lagged(3))));
    assert_eq!(next(&mut lagging).await.unwrap().id, written[3]);
    assert_eq!(next(&mut lagging).await.unwrap().id, written[4]);
}

/// A catch-up reads at most as many stored events as its cap, matching or not: after a `Last-Event-ID` it reports a
/// cut with the last event read to resume after; the latest events are those that matched among the events read, and
/// the cut is reported without a position. A cap the range does not exceed cuts nothing.
#[tokio::test]
async fn the_catch_up_reads_at_most_its_cap_of_stored_events() {
    let database = Database::start().await;
    let first = write(&database, HAPPENED, "a").await;
    let mut ignored = Vec::new();
    for index in 0..3 {
        ignored.push(write(&database, IGNORED, &format!("x{index}")).await);
    }
    let last = write(&database, HAPPENED, "b").await;
    let stream = start(&database).await;
    let all = EventFilter::default();

    let after = stream
        .catch_up_reading_at_most(&all, Some(&first), 100, 3)
        .await
        .unwrap();
    assert!(after.events.is_empty());
    assert!(after.truncated);
    assert_eq!(after.resume_after.as_deref(), Some(ignored[2].as_str()));
    let resumed = stream
        .catch_up_reading_at_most(&all, after.resume_after.as_deref(), 100, 3)
        .await
        .unwrap();
    assert_eq!(ids(&resumed), [last.as_str()]);
    assert!(!resumed.truncated);
    assert_eq!(resumed.resume_after, None);
    let exactly = stream
        .catch_up_reading_at_most(&all, Some(&first), 100, 4)
        .await
        .unwrap();
    assert_eq!(ids(&exactly), [last.as_str()]);
    assert!(!exactly.truncated);

    let latest = stream.catch_up_reading_at_most(&all, None, 100, 3).await.unwrap();
    assert_eq!(ids(&latest), [last.as_str()]);
    assert!(latest.truncated);
    assert_eq!(latest.resume_after, None);
    let whole = stream.catch_up_reading_at_most(&all, None, 100, 5).await.unwrap();
    assert_eq!(ids(&whole), [first.as_str(), last.as_str()]);
    assert!(!whole.truncated);
}

/// A stored event of a type a context reads whose data does not decode is skipped: live, it is logged once at `warn`
/// with its ID and type only, and the stream goes on, ready, with the next event; the catch-up skips it.
#[tokio::test]
#[tracing_test::traced_test]
async fn a_stored_event_that_does_not_decode_is_skipped_and_the_stream_goes_on() {
    let database = Database::start().await;
    let stream = start(&database).await;
    let mut events = stream.subscribe(EventFilter::default());

    let undecodable = database
        .client()
        .write_events(
            vec![EventCandidate::builder()
                .source(SOURCE.to_string())
                .subject("/test/thing/broken".to_string())
                .ty(HAPPENED.to_string())
                .data(json!({ "id": 7, "secret": "not-logged" }))
                .build()],
            vec![],
        )
        .await
        .unwrap()[0]
        .id()
        .to_string();
    let next_id = write(&database, HAPPENED, "b").await;
    assert_eq!(next(&mut events).await.unwrap().id, next_id);
    assert!(stream.supervision().is_ready());

    let message = "Integration event stream skips a stored event whose data does not decode";
    logs_assert(|lines: &[&str]| {
        let skipped: Vec<_> = lines.iter().filter(|line| line.contains(message)).collect();
        match skipped.as_slice() {
            [line]
                if line.contains(" WARN ")
                    && line.contains(&format!("event_id={undecodable}"))
                    && line.contains(HAPPENED)
                    && !line.contains("not-logged") =>
            {
                Ok(())
            }
            _ => Err(format!("one warning with ID and type: {skipped:?}")),
        }
    });

    let caught_up = stream.catch_up(&EventFilter::default(), None, 100).await.unwrap();
    assert_eq!(ids(&caught_up), [next_id.as_str()]);
}

/// Dropping the stream stops its projection, also when the token it was started with is never cancelled.
#[tokio::test]
async fn the_stream_stops_when_it_is_dropped() {
    let database = Database::start().await;
    let token = CancellationToken::new();
    let stream = IntegrationEventStream::start(database.client(), SOURCE, vec![TEST_CONTEXT], token.clone())
        .await
        .unwrap();
    let run = stream.run().clone();
    drop(stream);
    tokio::time::timeout(Duration::from_secs(10), run.done())
        .await
        .expect("the projection stops within 10 seconds");
    assert!(!token.is_cancelled());
}
