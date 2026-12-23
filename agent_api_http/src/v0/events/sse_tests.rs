//! What a client of `GET /v0/events` receives from the server-sent events over EventSourcingDB: the fields of each
//! frame, the filters, the catch-up by `Last-Event-ID` and `limit`, and the `lagged` and `truncated` frames. The
//! assertions are those the implementation on the event bus was pinned with before the cut-over, but for the IDs,
//! which are positions in EventSourcingDB now, the times, which are those the database stored the events at
//! (read back, where the pins set them), and the end of the response after a `truncated` frame with a cursor. The
//! events are those of a context of the tests, stored in a database of each test.

use super::*;
use architecturekit::eventsourcingdb::event::EventCandidate;
use architecturekit::{CancellationToken, Revisioned as _};
use chrono::{DateTime, Utc};
use eventsourcingdb::test_database::Database;
use futures::TryStreamExt as _;
use shared_kernel::event_bus::CloudEvent;
use shared_kernel::{ContextIntegrationEvents, IntegrationEventGroupDoc, IntegrationEventVariantDoc};

/// A frame of a server-sent event stream: its `id`, `event` and `data` fields.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Frame {
    pub id: Option<String>,
    pub event: Option<String>,
    pub data: String,
}

/// The frames of `text`, a part of a server-sent event stream, without comments (keep-alives).
pub(crate) fn parse_frames(text: &str) -> Vec<Frame> {
    text.split("\n\n")
        .filter(|block| !block.trim().is_empty())
        .filter_map(|block| {
            let mut frame = Frame {
                id: None,
                event: None,
                data: String::new(),
            };
            let mut has_field = false;
            for line in block.lines() {
                if let Some(value) = line.strip_prefix("id: ") {
                    frame.id = Some(value.to_string());
                    has_field = true;
                } else if let Some(value) = line.strip_prefix("event: ") {
                    frame.event = Some(value.to_string());
                    has_field = true;
                } else if let Some(value) = line.strip_prefix("data: ") {
                    frame.data.push_str(value);
                    has_field = true;
                }
            }
            has_field.then_some(frame)
        })
        .collect()
}

/// The frames the body of `response` yields until none follows within 300 ms.
pub(crate) async fn frames_of(response: axum::response::Response) -> Vec<Frame> {
    frames_and_end_of(response).await.0
}

/// The frames the body of `response` yields until it ends or none follows within 300 ms, and whether it ended.
async fn frames_and_end_of(response: axum::response::Response) -> (Vec<Frame>, bool) {
    let mut body = response.into_body();
    let mut text = String::new();
    let ended = loop {
        match tokio::time::timeout(Duration::from_millis(300), http_body_util::BodyExt::frame(&mut body)).await {
            Ok(Some(Ok(frame))) => {
                if let Ok(bytes) = frame.into_data() {
                    text.push_str(&String::from_utf8_lossy(&bytes));
                }
            }
            Ok(None) => break true,
            Ok(Some(Err(_))) | Err(_) => break false,
        }
    };
    (parse_frames(&text), ended)
}

const SOURCE: &str = "https://unicore.test";

/// The integration event of a stored event of the tests: of type `com.impierce.unicore.<type>`, with the `source`,
/// `subject` and `data` the stored data name.
fn integration_event(event_type: &str, data: &serde_json::Value) -> Result<Option<CloudEvent>, serde_json::Error> {
    let Some(event_type) = event_type.strip_prefix("com.impierce.unicore.test-context.") else {
        return Ok(None);
    };
    let source: String = serde_json::from_value(data["source"].clone())?;
    let subject: String = serde_json::from_value(data["subject"].clone())?;
    Ok(Some(
        CloudEvent::new(format!("com.impierce.unicore.{event_type}"), source)
            .with_subject(subject)
            .with_data(data["data"].clone()),
    ))
}

pub(crate) const TEST_CONTEXT: ContextIntegrationEvents = ContextIntegrationEvents {
    docs: IntegrationEventGroupDoc {
        name: "TestIntegrationEvent",
        source: "/services/test",
        description: "",
        variants: &[IntegrationEventVariantDoc {
            variant_name: "Issued",
            event_type: "com.impierce.unicore.issuance.credential.issued",
            description: "",
            subject_field: None,
            fields: &[],
        }],
    },
    stored_event_types: &[&[
        "com.impierce.unicore.test-context.issuance.credential.offered",
        "com.impierce.unicore.test-context.issuance.credential.issued",
        "com.impierce.unicore.test-context.issuance.credential.revoked",
        "com.impierce.unicore.test-context.template.created",
        "com.impierce.unicore.test-context.template.title_updated",
    ]],
    integration_event,
};

/// A database of its own, with the stream of [`TEST_CONTEXT`] on it.
pub(crate) struct TestStream {
    pub(crate) database: Database,
    pub(crate) stream: Arc<IntegrationEventStream>,
}

impl TestStream {
    pub(crate) async fn start() -> Self {
        Self::with_capacity(bc_event_publishing::stream::FAN_OUT_CAPACITY).await
    }

    pub(crate) async fn with_capacity(capacity: usize) -> Self {
        let database = Database::start().await;
        let stream = IntegrationEventStream::start_with_capacity(
            database.client(),
            SOURCE,
            vec![TEST_CONTEXT],
            CancellationToken::new(),
            capacity,
        )
        .await
        .unwrap();
        Self {
            database,
            stream: Arc::new(stream),
        }
    }

    /// Stores an event whose integration event has `event_type` (without `com.impierce.unicore.`), `source`,
    /// `subject` and `data`, at the time the database gives it, and answers with its ID.
    pub(crate) async fn write(&self, event_type: &str, source: &str, subject: &str, data: serde_json::Value) -> String {
        let written = self
            .database
            .client()
            .write_events(
                vec![EventCandidate::builder()
                    .source(SOURCE.to_string())
                    .subject(format!("/test-context/thing/{}", subject.replace(['/', '\n'], "-")))
                    .ty(format!("com.impierce.unicore.test-context.{event_type}"))
                    .data(json!({ "source": source, "subject": subject, "data": data }))
                    .build()],
                vec![],
            )
            .await
            .unwrap();
        written[0].id().to_string()
    }

    /// Waits until the stream has fanned out the event `id`.
    pub(crate) async fn fanned_out(&self, id: &str) {
        tokio::time::timeout(
            Duration::from_secs(10),
            self.stream.progress().wait_for(id.parse().unwrap()),
        )
        .await
        .expect("the stream fans out within 10 seconds")
        .unwrap();
    }

    pub(crate) fn state(&self) -> Arc<EventsState> {
        Arc::new(Arc::clone(&self.stream).into())
    }
}

/// Four events: an offer, a template, a credential and a title update, stored in this order. Their IDs.
async fn published(test: &TestStream) -> Vec<String> {
    vec![
        test.write(
            "issuance.credential.offered",
            "/services/issuance",
            "o-1",
            json!({ "subject": "o-1" }),
        )
        .await,
        test.write(
            "template.created",
            "/services/template",
            "t-1",
            json!({ "subject": "t-1" }),
        )
        .await,
        test.write(
            "issuance.credential.issued",
            "/services/issuance",
            "c-1",
            json!({ "subject": "c-1" }),
        )
        .await,
        test.write(
            "template.title_updated",
            "/services/template",
            "t-1",
            json!({ "subject": "t-1" }),
        )
        .await,
    ]
}

async fn request(test: &TestStream, query: &str, last_event_id: Option<&str>) -> Vec<Frame> {
    let app = sse_router(test.state());
    let mut request = axum::http::Request::builder().uri(format!("/v0/events{query}"));
    if let Some(last_event_id) = last_event_id {
        request = request.header("last-event-id", last_event_id);
    }
    let response = tower::ServiceExt::oneshot(app, request.body(axum::body::Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::OK);
    assert_eq!(response.headers()["content-type"], "text/event-stream");
    frames_of(response).await
}

/// The times of the events stored in the database of `test`, in the order they were stored, as the database gives them
/// back.
async fn stored_times(test: &TestStream) -> Vec<DateTime<Utc>> {
    test.database
        .client()
        .read_events(
            "/",
            Some(architecturekit::eventsourcingdb::request_options::ReadEventsOptions {
                recursive: true,
                ..Default::default()
            }),
        )
        .await
        .unwrap()
        .map_ok(|event| *event.time())
        .try_collect()
        .await
        .unwrap()
}

/// `time` in RFC 3339 with `Z`, as a query and a CloudEvent carry it.
fn rfc3339(time: DateTime<Utc>) -> String {
    time.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true)
}

fn ids(frames: &[Frame]) -> Vec<&str> {
    frames.iter().filter_map(|frame| frame.id.as_deref()).collect()
}

/// A frame of an event has the event's ID as `id`, its type as `event` and the CloudEvent as JSON in `data`, with the
/// time the event was stored.
#[tokio::test]
async fn a_frame_carries_the_id_the_type_and_the_cloud_event() {
    let test = TestStream::start().await;
    let ids = published(&test).await;
    let times = stored_times(&test).await;
    let frames = request(&test, "?limit=1", None).await;
    let expected = CloudEvent::new("com.impierce.unicore.template.title_updated", "/services/template")
        .with_subject("t-1")
        .with_data(json!({ "subject": "t-1" }))
        .with_id(ids[3].clone())
        .with_time(times[3]);
    assert_eq!(
        frames,
        [Frame {
            id: Some(ids[3].clone()),
            event: Some("com.impierce.unicore.template.title_updated".to_string()),
            data: serde_json::to_string(&expected).unwrap(),
        }]
    );
    let data: serde_json::Value = serde_json::from_str(&frames[0].data).unwrap();
    assert_eq!(
        data,
        json!({
            "id": ids[3],
            "source": "/services/template",
            "specversion": "1.0",
            "type": "com.impierce.unicore.template.title_updated",
            "datacontenttype": "application/json",
            "subject": "t-1",
            "time": rfc3339(times[3]),
            "data": { "subject": "t-1" }
        })
    );
}

/// Without `Last-Event-ID`, the catch-up is the latest `limit` events (100 by default), oldest first; `limit=0` none.
#[tokio::test]
async fn the_catch_up_is_the_latest_events_up_to_the_limit() {
    let test = TestStream::start().await;
    let published = published(&test).await;
    assert_eq!(ids(&request(&test, "", None).await), published);
    assert_eq!(ids(&request(&test, "?limit=2", None).await), &published[2..]);
    assert!(request(&test, "?limit=0", None).await.is_empty());
}

/// The filters: types (exact, short and prefix patterns), sources (with or without `/services/`), subject, and a time
/// range, all combined.
#[tokio::test]
async fn the_filters_select_by_type_source_subject_and_time() {
    let test = TestStream::start().await;
    let published = published(&test).await;
    assert_eq!(
        ids(&request(
            &test,
            "?types=issuance.credential.issued,com.impierce.unicore.template.*",
            None
        )
        .await),
        &published[1..]
    );
    assert_eq!(
        ids(&request(&test, "?sources=issuance", None).await),
        [published[0].as_str(), published[2].as_str()]
    );
    assert_eq!(
        ids(&request(&test, "?sources=/services/template", None).await),
        [published[1].as_str(), published[3].as_str()]
    );
    assert_eq!(
        ids(&request(&test, "?subject=t-1", None).await),
        [published[1].as_str(), published[3].as_str()]
    );
    let times = stored_times(&test).await;
    assert_eq!(
        ids(&request(
            &test,
            &format!("?since={}&until={}", rfc3339(times[1]), rfc3339(times[2])),
            None
        )
        .await),
        &published[1..3]
    );
}

/// With `Last-Event-ID`, the catch-up is the matching events after it, up to `limit`; a cut is reported by a
/// `truncated` frame whose `id` is the event to resume after.
#[tokio::test]
async fn the_catch_up_resumes_after_the_last_event_id_and_reports_a_cut() {
    let test = TestStream::start().await;
    let published = published(&test).await;
    assert_eq!(ids(&request(&test, "", Some(&published[1])).await), &published[2..]);
    let frames = request(&test, "?limit=1", Some(&published[0])).await;
    assert_eq!(ids(&frames), [published[1].as_str(), published[1].as_str()]);
    assert_eq!(frames[1].event.as_deref(), Some("truncated"));
    let warning: serde_json::Value = serde_json::from_str(&frames[1].data).unwrap();
    assert_eq!(
        warning,
        json!({
            "warning": "Catch-up truncated; events between the last catch-up event and the live stream were not delivered",
            "limit": 1,
            "resume_after": published[1],
        })
    );
}

/// `limit` is 100 when left out and is clamped to 1000; `limit=0` asks for no catch-up.
#[tokio::test]
async fn the_limit_of_the_catch_up_is_clamped() {
    let test = TestStream::start().await;
    let written = test
        .database
        .client()
        .write_events(
            (0..1002)
                .map(|index| {
                    EventCandidate::builder()
                        .source(SOURCE.to_string())
                        .subject(format!("/test-context/thing/{index}"))
                        .ty("com.impierce.unicore.test-context.template.created".to_string())
                        .data(json!({ "source": "/services/template", "subject": index.to_string(), "data": {} }))
                        .build()
                })
                .collect(),
            vec![],
        )
        .await
        .unwrap();
    let first = written[0].id().to_string();
    let caught_up = |frames: &[Frame]| {
        frames
            .iter()
            .filter(|frame| frame.event.as_deref() != Some("truncated"))
            .count()
    };
    let truncated_limit = |frames: &[Frame]| {
        frames
            .iter()
            .find(|frame| frame.event.as_deref() == Some("truncated"))
            .map(|frame| serde_json::from_str::<serde_json::Value>(&frame.data).unwrap()["limit"].clone())
    };

    let frames = request(&test, "?limit=4294967295", Some(&first)).await;
    assert_eq!(caught_up(&frames), 1000);
    assert_eq!(truncated_limit(&frames), Some(json!(1000)));
    let frames = request(&test, "", Some(&first)).await;
    assert_eq!(caught_up(&frames), 100);
    assert_eq!(truncated_limit(&frames), Some(json!(100)));
    let frames = request(&test, "?limit=5", Some(&first)).await;
    assert_eq!(caught_up(&frames), 5);
    assert_eq!(truncated_limit(&frames), Some(json!(5)));
    assert_eq!(caught_up(&request(&test, "?limit=0", Some(&first)).await), 0);
}

/// A `Last-Event-ID` that is no position of the database, such as an ID of the event bus before, is reported by a
/// `lagged` frame, followed by the latest `limit` events.
#[tokio::test]
async fn an_unknown_last_event_id_is_reported_as_lagged() {
    let test = TestStream::start().await;
    let published = published(&test).await;
    for unknown in ["offer:o-1:1", "999999"] {
        let frames = request(&test, "?limit=1", Some(unknown)).await;
        assert_eq!(
            frames[0],
            Frame {
                id: None,
                event: Some("lagged".to_string()),
                data: r#"{"warning":"Last-Event-ID evicted from history"}"#.to_string(),
            }
        );
        assert_eq!(ids(&frames[1..]), [published[3].as_str()]);
    }
}

/// The live part follows the catch-up, without an event the catch-up delivered; a subscriber that falls behind the
/// fan-out gets a `lagged` frame with the number of events it missed.
#[tokio::test]
async fn a_live_subscriber_that_falls_behind_gets_a_lagged_frame() {
    let test = TestStream::with_capacity(2).await;
    let app = sse_router(test.state());
    let response = tower::ServiceExt::oneshot(
        app,
        axum::http::Request::builder()
            .uri("/v0/events?limit=0")
            .body(axum::body::Body::empty())
            .unwrap(),
    )
    .await
    .unwrap();
    let mut written = Vec::new();
    for index in 0..5 {
        written.push(
            test.write(
                "template.created",
                "/services/template",
                &format!("t-{index}"),
                json!({}),
            )
            .await,
        );
    }
    test.fanned_out(&written[4]).await;
    let frames = frames_of(response).await;
    assert_eq!(
        frames[0],
        Frame {
            id: None,
            event: Some("lagged".to_string()),
            data: r#"{"dropped":3}"#.to_string(),
        }
    );
    assert_eq!(ids(&frames[1..]), &written[3..]);
}

/// An event stored after the request was answered reaches the client live, after the catch-up, and once.
#[tokio::test]
async fn a_live_event_follows_the_catch_up_once() {
    let test = TestStream::start().await;
    let first = test
        .write("issuance.credential.issued", "/services/issuance", "c-1", json!({}))
        .await;
    test.fanned_out(&first).await;
    let app = sse_router(test.state());
    let response = tower::ServiceExt::oneshot(
        app,
        axum::http::Request::builder()
            .uri("/v0/events?sources=issuance")
            .body(axum::body::Body::empty())
            .unwrap(),
    )
    .await
    .unwrap();
    let second = test
        .write("issuance.credential.revoked", "/services/issuance", "c-1", json!({}))
        .await;
    test.fanned_out(&second).await;
    assert_eq!(ids(&frames_of(response).await), [first, second]);
}

/// An event stored before the request that the stream fans out only after the subscription, as when it lags behind
/// the database, is not sent live: it is in the range of the catch-up, delivered there or cut with it. An event stored
/// after the request follows, unless the catch-up was cut with a cursor: the response then ends at the `truncated`
/// frame.
#[tokio::test]
async fn a_live_event_in_the_range_of_the_catch_up_is_skipped() {
    let test = TestStream::start().await;
    let published = published(&test).await;
    test.fanned_out(&published[3]).await;
    let lagging = CloudEvent::new("com.impierce.unicore.issuance.credential.issued", "/services/issuance")
        .with_id(published[2].clone())
        .with_subject("c-1")
        .with_data(json!({ "subject": "c-1" }));
    for (query, last_event_id, caught_up, goes_on_live) in [
        ("", None, published.clone(), true),
        (
            "?limit=1",
            Some(published[0].as_str()),
            vec![published[1].clone(), published[1].clone()],
            false,
        ),
    ] {
        let mut request = axum::http::Request::builder().uri(format!("/v0/events{query}"));
        if let Some(last_event_id) = last_event_id {
            request = request.header("last-event-id", last_event_id);
        }
        let response = tower::ServiceExt::oneshot(
            sse_router(test.state()),
            request.body(axum::body::Body::empty()).unwrap(),
        )
        .await
        .unwrap();
        test.stream.fan_out().send(lagging.clone());
        let later = test
            .write("issuance.credential.revoked", "/services/issuance", "c-1", json!({}))
            .await;
        test.fanned_out(&later).await;
        let (frames, ended) = frames_and_end_of(response).await;
        let mut expected = caught_up;
        if goes_on_live {
            expected.push(later);
        }
        assert_eq!(ids(&frames), expected, "{query}");
        assert_eq!(ended, !goes_on_live, "{query}");
    }
}

/// The response ends after a `truncated` frame with a cursor, so the cursor is the last `id` a client holds. A client
/// that reconnects with the last `id` it received, as a browser `EventSource` does, until no `truncated` frame comes,
/// gets every event after its first `Last-Event-ID` once, in the order stored, also one stored while it caught up.
#[tokio::test]
async fn a_client_reconnecting_with_its_last_id_gets_every_event_after_a_cut() {
    let test = TestStream::start().await;
    let mut published = published(&test).await;
    test.fanned_out(&published[3]).await;
    let mut last_event_id = published[0].clone();
    let mut received = Vec::new();
    loop {
        let response = tower::ServiceExt::oneshot(
            sse_router(test.state()),
            axum::http::Request::builder()
                .uri("/v0/events?limit=1")
                .header("last-event-id", &last_event_id)
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
        if received.is_empty() {
            let later = test
                .write("issuance.credential.revoked", "/services/issuance", "c-1", json!({}))
                .await;
            test.fanned_out(&later).await;
            published.push(later);
        }
        let (frames, ended) = frames_and_end_of(response).await;
        let truncated = frames.iter().any(|frame| frame.event.as_deref() == Some("truncated"));
        assert_eq!(ended, truncated, "{frames:?}");
        received.extend(
            frames
                .iter()
                .filter(|frame| frame.event.as_deref() != Some("truncated"))
                .filter_map(|frame| frame.id.clone()),
        );
        if let Some(id) = ids(&frames).last() {
            last_event_id = (*id).to_string();
        }
        if !truncated {
            break;
        }
    }
    assert_eq!(received, &published[1..]);
}
