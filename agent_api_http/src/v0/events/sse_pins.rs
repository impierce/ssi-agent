//! Pins what a client of `GET /v0/events` receives from the implementation on the event bus, before event publishing
//! moves to EventSourcingDB: the fields of each frame, the filters, the catch-up by `Last-Event-ID` and `limit`, and
//! the `lagged` and `truncated` frames.

use super::*;
use shared_kernel::event_bus::CloudEvent;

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
    let mut body = response.into_body();
    let mut text = String::new();
    while let Ok(Some(Ok(frame))) =
        tokio::time::timeout(Duration::from_millis(300), http_body_util::BodyExt::frame(&mut body)).await
    {
        if let Ok(bytes) = frame.into_data() {
            text.push_str(&String::from_utf8_lossy(&bytes));
        }
    }
    parse_frames(&text)
}

fn event(id: &str, event_type: &str, source: &str, subject: &str, minute: u32) -> CloudEvent {
    CloudEvent::new(event_type, source)
        .with_id(id)
        .with_subject(subject)
        .with_time(
            DateTime::parse_from_rfc3339(&format!("2026-01-01T00:{minute:02}:00Z"))
                .unwrap()
                .to_utc(),
        )
        .with_data(serde_json::json!({ "subject": subject }))
}

fn published() -> (EventBusHandle, Vec<CloudEvent>) {
    let bus = EventBusHandle::new(16);
    let events = vec![
        event(
            "offer:o-1:1",
            "com.impierce.unicore.issuance.credential.offered",
            "/services/issuance",
            "o-1",
            1,
        ),
        event(
            "template:t-1:1",
            "com.impierce.unicore.template.created",
            "/services/template",
            "t-1",
            2,
        ),
        event(
            "credential:c-1:1",
            "com.impierce.unicore.issuance.credential.issued",
            "/services/issuance",
            "c-1",
            3,
        ),
        event(
            "template:t-1:2",
            "com.impierce.unicore.template.title_updated",
            "/services/template",
            "t-1",
            4,
        ),
    ];
    for event in &events {
        bus.publish(event.clone());
    }
    (bus, events)
}

async fn request(bus: &EventBusHandle, query: &str, last_event_id: Option<&str>) -> Vec<Frame> {
    let app = sse_router(Arc::new(bus.clone().into()));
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

fn ids(frames: &[Frame]) -> Vec<&str> {
    frames.iter().filter_map(|frame| frame.id.as_deref()).collect()
}

/// A frame of an event has the event's ID as `id`, its type as `event` and the CloudEvent as JSON in `data`.
#[tokio::test]
async fn a_frame_carries_the_id_the_type_and_the_cloud_event() {
    let (bus, events) = published();
    let frames = request(&bus, "?limit=1", None).await;
    assert_eq!(
        frames,
        [Frame {
            id: Some("template:t-1:2".to_string()),
            event: Some("com.impierce.unicore.template.title_updated".to_string()),
            data: serde_json::to_string(&events[3]).unwrap(),
        }]
    );
    let data: serde_json::Value = serde_json::from_str(&frames[0].data).unwrap();
    assert_eq!(
        data,
        serde_json::json!({
            "id": "template:t-1:2",
            "source": "/services/template",
            "specversion": "1.0",
            "type": "com.impierce.unicore.template.title_updated",
            "datacontenttype": "application/json",
            "subject": "t-1",
            "time": "2026-01-01T00:04:00Z",
            "data": { "subject": "t-1" }
        })
    );
}

/// Without `Last-Event-ID`, the catch-up is the latest `limit` events (100 by default), oldest first; `limit=0` none.
#[tokio::test]
async fn the_catch_up_is_the_latest_events_up_to_the_limit() {
    let (bus, _) = published();
    assert_eq!(
        ids(&request(&bus, "", None).await),
        ["offer:o-1:1", "template:t-1:1", "credential:c-1:1", "template:t-1:2"]
    );
    assert_eq!(
        ids(&request(&bus, "?limit=2", None).await),
        ["credential:c-1:1", "template:t-1:2"]
    );
    assert!(request(&bus, "?limit=0", None).await.is_empty());
}

/// The filters: types (exact, short and prefix patterns), sources (with or without `/services/`), subject, and a time
/// range, all combined.
#[tokio::test]
async fn the_filters_select_by_type_source_subject_and_time() {
    let (bus, _) = published();
    assert_eq!(
        ids(&request(
            &bus,
            "?types=issuance.credential.issued,com.impierce.unicore.template.*",
            None
        )
        .await),
        ["template:t-1:1", "credential:c-1:1", "template:t-1:2"]
    );
    assert_eq!(
        ids(&request(&bus, "?sources=issuance", None).await),
        ["offer:o-1:1", "credential:c-1:1"]
    );
    assert_eq!(
        ids(&request(&bus, "?sources=/services/template", None).await),
        ["template:t-1:1", "template:t-1:2"]
    );
    assert_eq!(
        ids(&request(&bus, "?subject=t-1", None).await),
        ["template:t-1:1", "template:t-1:2"]
    );
    assert_eq!(
        ids(&request(&bus, "?since=2026-01-01T00:02:00Z&until=2026-01-01T00:03:00Z", None).await),
        ["template:t-1:1", "credential:c-1:1"]
    );
}

/// With `Last-Event-ID`, the catch-up is the matching events after it, up to `limit`; a cut is reported by a
/// `truncated` frame whose `id` is the event to resume after.
#[tokio::test]
async fn the_catch_up_resumes_after_the_last_event_id_and_reports_a_cut() {
    let (bus, _) = published();
    assert_eq!(
        ids(&request(&bus, "", Some("template:t-1:1")).await),
        ["credential:c-1:1", "template:t-1:2"]
    );
    let frames = request(&bus, "?limit=1", Some("offer:o-1:1")).await;
    assert_eq!(ids(&frames), ["template:t-1:1", "template:t-1:1"]);
    assert_eq!(frames[1].event.as_deref(), Some("truncated"));
    let warning: serde_json::Value = serde_json::from_str(&frames[1].data).unwrap();
    assert_eq!(
        warning,
        serde_json::json!({
            "warning": "Catch-up truncated; events between the last catch-up event and the live stream were not delivered",
            "limit": 1,
            "resume_after": "template:t-1:1",
        })
    );
}

/// An unknown `Last-Event-ID` is reported by a `lagged` frame, followed by the latest `limit` events.
#[tokio::test]
async fn an_unknown_last_event_id_is_reported_as_lagged() {
    let (bus, _) = published();
    let frames = request(&bus, "?limit=1", Some("offer:unknown:1")).await;
    assert_eq!(
        frames[0],
        Frame {
            id: None,
            event: Some("lagged".to_string()),
            data: r#"{"warning":"Last-Event-ID evicted from history"}"#.to_string(),
        }
    );
    assert_eq!(ids(&frames[1..]), ["template:t-1:2"]);
}

/// The live part follows the catch-up; a subscriber that falls behind the fan-out gets a `lagged` frame with the number
/// of events it missed.
#[tokio::test]
async fn a_live_subscriber_that_falls_behind_gets_a_lagged_frame() {
    let bus = EventBusHandle::new(2);
    let app = sse_router(Arc::new(bus.clone().into()));
    let response = tower::ServiceExt::oneshot(
        app,
        axum::http::Request::builder()
            .uri("/v0/events?limit=0")
            .body(axum::body::Body::empty())
            .unwrap(),
    )
    .await
    .unwrap();
    for minute in 0..5 {
        bus.publish(event(
            &format!("template:t-2:{minute}"),
            "com.impierce.unicore.template.created",
            "/services/template",
            "t-2",
            minute,
        ));
    }
    let frames = frames_of(response).await;
    assert_eq!(
        frames[0],
        Frame {
            id: None,
            event: Some("lagged".to_string()),
            data: r#"{"dropped":3}"#.to_string(),
        }
    );
    assert_eq!(ids(&frames[1..]), ["template:t-2:3", "template:t-2:4"]);
}
