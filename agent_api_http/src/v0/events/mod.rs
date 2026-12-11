pub mod commands;
pub mod config;
pub mod error;
pub mod openapi;
pub mod queries;
#[cfg(test)]
pub(crate) mod sse_tests;

use axum::{
    extract::State,
    response::sse::{self, KeepAlive, Sse},
    routing::{get, post},
    Router,
};
use bc_event_publishing::access::Access;
use bc_event_publishing::facade::EventPublishing;
use bc_event_publishing::stream::IntegrationEventStream;
use chrono::{DateTime, Utc};
use futures::stream::{Stream, StreamExt};
use hyper::StatusCode;
use serde::Deserialize;
use serde_json::json;
use shared_kernel::{
    authorization::Caller,
    event_bus::{EventBus, EventBusError, EventFilter},
};
use std::time::Duration;

use crate::error::{type_url, IntoApiErrorExt};
use crate::extractors::{QueryParams, RequestActor};
use http_api_problem::ApiError;
use shared_kernel::authorization::{
    AllowAllAuthorizationChecker, AuthorizationChecker, AuthorizationOperation, AuthorizationRequest,
};
use std::sync::Arc;

/// What the routes of `/v0/events` and of the event publishers serve: the integration event stream, and the event
/// publishing context, without which the publisher routes answer `503`.
#[derive(Clone)]
pub struct EventsState {
    pub integration_events: Arc<IntegrationEventStream>,
    pub authorization_checker: Arc<dyn AuthorizationChecker>,
    pub event_publishing: Option<Arc<EventPublishing>>,
}

/// How the OpenAPI documents describe the `503` of an operation that changes an event publisher: the conflict of its
/// write, as [`AGGREGATE_CONFLICT_RESPONSE`](crate::error::AGGREGATE_CONFLICT_RESPONSE) describes it, or an
/// application without the event publishing context ([`EventsState::event_publishing`]).
pub(crate) const EVENT_PUBLISHER_UNAVAILABLE_RESPONSE: &str =
    "A write of the request conflicted with another write recorded at the same time \
     (`persistence#aggregate-conflict`), or the event publishing service is not configured \
     (`events#event-publishing-unavailable`)";

impl EventsState {
    #[must_use]
    pub fn new(
        integration_events: Arc<IntegrationEventStream>,
        authorization_checker: Arc<dyn AuthorizationChecker>,
    ) -> Self {
        Self {
            integration_events,
            authorization_checker,
            event_publishing: None,
        }
    }

    #[must_use]
    pub fn with_event_publishing(mut self, event_publishing: Arc<EventPublishing>) -> Self {
        self.event_publishing = Some(event_publishing);
        self
    }

    /// The caller, as the checker of the routes sees it.
    pub(crate) fn access(&self, caller: Caller) -> Access {
        Access::new(Arc::clone(&self.authorization_checker), caller)
    }

    #[allow(clippy::result_large_err)]
    pub(crate) fn event_publishing(&self) -> Result<&EventPublishing, ApiError> {
        self.event_publishing.as_deref().ok_or_else(|| {
            ApiError::builder(StatusCode::SERVICE_UNAVAILABLE)
                .title("Event Publishing Unavailable")
                .type_url(type_url("events#event-publishing-unavailable"))
                .message("The event publishing service is not configured")
                .finish()
        })
    }
}

impl From<Arc<IntegrationEventStream>> for EventsState {
    fn from(integration_events: Arc<IntegrationEventStream>) -> Self {
        Self::new(integration_events, Arc::new(AllowAllAuthorizationChecker))
    }
}

/// Number of historical catch-up events returned when the client does not ask for a `limit`.
const DEFAULT_CATCHUP_LIMIT: usize = 100;

/// Upper bound on historical catch-up events per request; a larger `limit` is clamped rather than
/// rejected. Catch-up is fully materialised before anything streams, so this bounds memory.
const MAX_CATCHUP_LIMIT: usize = 1000;

/// One Server-Sent Event of `GET /v0/events`: the SSE fields, with the CloudEvent serialized as JSON in `data`.
#[derive(utoipa::ToSchema)]
#[allow(dead_code)]
pub struct CloudEventStreamEvent {
    /// The `id` of the CloudEvent; absent on `lagged` and `error` frames.
    id: Option<String>,
    /// The `type` of the CloudEvent, or `lagged`, `truncated` or `error`.
    event: String,
    /// The CloudEvent (schema `CloudEvent`), serialized as JSON; a JSON warning or an error message on the other frames.
    data: String,
}

#[derive(Debug, Deserialize)]
pub struct EventQueryParams {
    pub types: Option<String>,
    pub sources: Option<String>,
    pub subject: Option<String>,
    pub limit: Option<usize>,
    pub since: Option<DateTime<Utc>>,
    pub until: Option<DateTime<Utc>>,
}

/// An SSE field ends at a line break, so an `id` carrying one would end the frame early (axum's encoder panics on it).
/// The IDs of integration events are decimal positions in EventSourcingDB, which carry none; `%`, CR and LF are still
/// percent-encoded in the `id` field and decoded again from `Last-Event-ID`, so that an ID of any form round-trips.
fn encode_event_id(id: &str) -> String {
    id.replace('%', "%25").replace('\r', "%0D").replace('\n', "%0A")
}

fn decode_event_id(encoded: &str) -> String {
    let mut decoded = String::with_capacity(encoded.len());
    let mut rest = encoded;
    while let Some(index) = rest.find('%') {
        decoded.push_str(&rest[..index]);
        let escape = rest.get(index..index + 3);
        match escape {
            Some("%25") => decoded.push('%'),
            Some("%0D") => decoded.push('\r'),
            Some("%0A") => decoded.push('\n'),
            _ => {
                decoded.push('%');
                rest = &rest[index + 1..];
                continue;
            }
        }
        rest = &rest[index + 3..];
    }
    decoded.push_str(rest);
    decoded
}

pub fn publishers_router(state: Arc<EventsState>) -> Router {
    Router::new().nest(
        crate::API_VERSION,
        Router::new()
            .route(
                "/create-event-publisher",
                post(commands::create_event_publisher::create_event_publisher),
            )
            .route(
                "/update-event-publisher",
                post(commands::update_event_publisher::update_event_publisher),
            )
            .route(
                "/activate-event-publisher",
                post(commands::activate_event_publisher::activate_event_publisher),
            )
            .route(
                "/deactivate-event-publisher",
                post(commands::deactivate_event_publisher::deactivate_event_publisher),
            )
            .route(
                "/delete-event-publisher",
                post(commands::delete_event_publisher::delete_event_publisher),
            )
            .route(
                "/get-event-publisher-by-id/{id}",
                get(queries::get_event_publisher_by_id::get_event_publisher_by_id),
            )
            .route(
                "/get-event-publisher-list",
                get(queries::get_event_publisher_list::get_event_publisher_list),
            )
            .with_state(state),
    )
}

pub fn sse_router(state: Arc<EventsState>) -> Router {
    Router::new()
        .nest(
            crate::API_VERSION,
            Router::new()
                .route("/events", get(events_sse_handler))
                .with_state(state),
        )
        // Merged after the trace layer so SSE payloads and connections are not logged,
        // while still rejecting NUL bytes in the request URI.
        .layer(axum::middleware::from_fn(crate::reject_null_byte_uri))
}

/// Stream integration events as CloudEvents via SSE.
///
/// Streams CloudEvents v1.0 carrying Published Language integration events (`com.impierce.unicore.*`), read from
/// EventSourcingDB: the catch-up from the events stored, then the live events. The `id` of an event is its position
/// in EventSourcingDB, a decimal number, which `Last-Event-ID` resumes after.
///
/// # Note on delivery guarantee
///
/// This is a **live feed, not a source of truth.** Catch-up is bounded, and a reconnecting subscriber could
/// miss events. Gaps are signalled where detectable (`lagged`, `truncated`), not prevented. The response ends after a
/// `truncated` frame whose `id` is a cursor; a reconnect with that `id` as `Last-Event-ID` reads on from the cut.
///
/// This endpoint is suitable for a UI activity feed and external subscribers. Projections, syncs and audit consumers must reconcile against
/// the REST endpoints. Full detail in `problem-details/events`.
#[utoipa::path(
    get,
    path = "/events",
    operation_id = "events_sse_handler",
    tag = "Events",
    params(
        ("types" = Option<String>, Query, description = "Comma-separated list of CloudEvent types to filter"),
        ("sources" = Option<String>, Query, description = "Comma-separated list of sources/aggregate types to filter"),
        ("subject" = Option<String>, Query, description = "Optional aggregate/subject ID filter"),
        ("limit" = Option<usize>, Query, description = "Optional limit on historical events; defaults to 100, clamped to 1000, set to 0 for live-only stream"),
        ("since" = Option<DateTime<Utc>>, Query, description = "Filter events after RFC 3339 timestamp"),
        ("until" = Option<DateTime<Utc>>, Query, description = "Filter events before RFC 3339 timestamp")
    ),
    responses(
        (status = 200, description = "Server-Sent Events stream of CloudEvents", body = CloudEventStreamEvent, content_type = "text/event-stream"),
        (status = 400, description = "Invalid query parameter"),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Forbidden")
    )
)]
pub async fn events_sse_handler(
    State(state): State<Arc<EventsState>>,
    RequestActor(actor): RequestActor,
    headers: axum::http::HeaderMap,
    QueryParams(params): QueryParams<EventQueryParams>,
) -> Result<Sse<impl Stream<Item = Result<sse::Event, axum::Error>>>, ApiError> {
    let caller = actor.map_or(Caller::Anonymous, Caller::Actor);
    let auth_request = AuthorizationRequest {
        caller,
        operation: AuthorizationOperation::Query {
            resource_id: None,
            operation_name: "events.stream",
        },
    };

    state
        .authorization_checker
        .is_authorized(&auth_request)
        .await
        .map_err(|error| error.into_api_error())?;

    let stream = &state.integration_events;
    let sources: Vec<String> = params
        .sources
        .map(|sources_str| {
            sources_str
                .split(',')
                .map(|item| item.trim().to_string())
                .filter(|trimmed| !trimmed.is_empty())
                .collect()
        })
        .unwrap_or_default();

    let event_types: Vec<String> = params
        .types
        .map(|types_str| {
            types_str
                .split(',')
                .map(|item| item.trim().to_string())
                .filter(|trimmed| !trimmed.is_empty())
                .collect()
        })
        .unwrap_or_default();

    let filter = EventFilter {
        event_types,
        sources,
        subject: params.subject,
        since: params.since,
        until: params.until,
    };

    let last_event_id = headers
        .get("last-event-id")
        .and_then(|header_value| header_value.to_str().ok())
        .map(decode_event_id);

    let limit = params.limit.unwrap_or(DEFAULT_CATCHUP_LIMIT).min(MAX_CATCHUP_LIMIT);

    // 1. Subscribe to the live events first, so that no event stored while the catch-up is read is missed; the live
    // events the catch-up could reach are skipped below.
    let live_subscription = stream.subscribe(filter.clone());

    // 2. Read the catch-up from EventSourcingDB. A read that fails answers `500` rather than an incomplete stream.
    let catch_up = stream
        .catch_up(&filter, last_event_id.as_deref(), limit)
        .await
        .map_err(|error| {
            // The failure of the database is logged, not answered.
            tracing::error!(error = eventsourcingdb::error_chain(&error), "Event source error");
            ApiError::builder(StatusCode::INTERNAL_SERVER_ERROR)
                .title("Event Source Error")
                .type_url(type_url("events#event-source-error"))
                .message("The event source is unavailable")
                .finish()
        })?;

    let mut catchup_items = Vec::new();
    // 3. A `Last-Event-ID` that is no position of the database is signalled as before, when the history no longer held
    // it.
    if catch_up.unknown_last_event_id {
        catchup_items.push(Ok(sse::Event::default()
            .event("lagged")
            .data(json!({ "warning": "Last-Event-ID evicted from history" }).to_string())));
    }

    // 4. The catch-up events in the order they were stored.
    for cloud_event in catch_up.events {
        catchup_items.push(Ok(frame_of(&cloud_event)));
    }

    // 4a. The catch-up stopped on the limit, or on the number of stored events it reads, so events between the last one
    // above and the live stream are in neither.
    let ends_at_the_cut = catch_up.truncated && catch_up.resume_after.is_some();
    if catch_up.truncated {
        let mut frame = sse::Event::default().event("truncated").data(
            json!({
                "warning": "Catch-up truncated; events between the last catch-up event and the live stream were not delivered",
                "limit": limit,
                "resume_after": catch_up.resume_after.as_deref().map(encode_event_id),
            })
            .to_string(),
        );

        // A browser `EventSource` takes its next `Last-Event-ID` from the last frame's `id` and never
        // from the payload, so without this a reconnect repeats the query that truncated.
        if let Some(resume_after) = catch_up.resume_after.as_deref() {
            frame = frame.id(encode_event_id(resume_after));
        }

        catchup_items.push(Ok(frame));
    }

    let catchup_stream = futures::stream::iter(catchup_items);

    // 5. The live events after the catch-up: one in the range of the catch-up, at or before the last event stored when it
    // was asked, is skipped, by comparing the IDs, which are positions in the database, also when the catch-up asked
    // for no events or was cut without a cursor.
    let up_to: Option<u64> = catch_up.up_to.as_deref().and_then(|id| id.parse().ok());
    let live_stream = live_subscription
        .filter(move |result| {
            let reached = match result {
                Ok(cloud_event) => up_to
                    .zip(cloud_event.id.parse::<u64>().ok())
                    .is_some_and(|(up_to, id)| id <= up_to),
                Err(_) => false,
            };
            async move { !reached }
        })
        .map(move |result| match result {
            Ok(cloud_event) => Ok(frame_of(&cloud_event)),
            Err(EventBusError::Lagged(dropped_count)) => Ok(sse::Event::default()
                .event("lagged")
                .data(json!({ "dropped": dropped_count }).to_string())),
            Err(err) => {
                tracing::error!(error = %err, "Integration event stream error on live SSE stream");
                Ok(sse::Event::default()
                    .event("error")
                    .data(json!({ "error": "Event bus error" }).to_string()))
            }
        });

    // 6. Chain historical catch-up stream with real-time live stream. After a `truncated` frame with a cursor the
    // response ends instead: the cursor stays the last `id` the client received, and the reconnect with it reads on
    // from the cut. A live frame would move the client's `Last-Event-ID` past the events that were cut.
    let live_stream = if ends_at_the_cut {
        futures::stream::empty().left_stream()
    } else {
        live_stream.right_stream()
    };
    let sse_stream = catchup_stream.chain(live_stream);

    Ok(Sse::new(sse_stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(15))))
}

/// The frame of `cloud_event`: its ID, its type, and the CloudEvent as JSON.
fn frame_of(cloud_event: &shared_kernel::event_bus::CloudEvent) -> sse::Event {
    match serde_json::to_string(cloud_event) {
        Ok(json_data) => sse::Event::default()
            .id(encode_event_id(&cloud_event.id))
            .event(cloud_event.event_type.clone())
            .data(json_data),
        Err(err) => sse::Event::default()
            .event("error")
            .data(format!("Serialization error: {err}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v0::events::sse_tests::TestStream;
    use bc_event_publishing::domain::event_publisher::services::KnownEventTypes;
    use bc_event_publishing::facade::Settings;

    /// The event publishing context on the database of `test`, with `known_event_types`, local network targets
    /// allowed as the build feature says, and the routes of the publishers.
    pub(crate) async fn publishers_app(test: &TestStream, known_event_types: &[&str]) -> Router {
        let context = EventPublishing::start(
            test.database.client(),
            "https://unicore.test",
            Settings::system(KnownEventTypes::with_event_types(known_event_types.iter().copied())),
        )
        .await
        .unwrap();
        let state = Arc::new(EventsState::from(Arc::clone(&test.stream)).with_event_publishing(Arc::new(context)));
        crate::with_request_logging(publishers_router(state))
    }

    #[test]
    fn event_ids_round_trip_through_the_id_field() {
        for id in [
            "offer:plain:1",
            "offer:a\nb\r:2",
            "offer:100%:3",
            "offer:%0A:4",
            "offer:%:5",
        ] {
            let encoded = encode_event_id(id);
            assert!(!encoded.contains(['\r', '\n']), "{encoded}");
            assert_eq!(decode_event_id(&encoded), id);
        }
    }

    #[tokio::test]
    async fn test_events_sse_authorization() {
        struct MockAuth;
        #[async_trait::async_trait]
        impl AuthorizationChecker for MockAuth {
            async fn is_authorized(
                &self,
                request: &AuthorizationRequest,
            ) -> Result<(), shared_kernel::authorization::AuthorizationError> {
                if matches!(request.caller, Caller::Anonymous) {
                    Err(shared_kernel::authorization::AuthorizationError::Unauthorized)
                } else {
                    Ok(())
                }
            }
        }

        let test = TestStream::start().await;
        let events_state = Arc::new(EventsState::new(Arc::clone(&test.stream), Arc::new(MockAuth)));
        let app = sse_router(events_state);

        // 1. Without actor -> 401 Unauthorized
        let req = axum::http::Request::builder()
            .uri("/v0/events")
            .body(axum::body::Body::empty())
            .unwrap();
        let response = tower::ServiceExt::oneshot(app.clone(), req).await.unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::UNAUTHORIZED);

        // 2. With actor -> 200 OK
        let mut req_with_actor = axum::http::Request::builder()
            .uri("/v0/events")
            .body(axum::body::Body::empty())
            .unwrap();
        req_with_actor
            .extensions_mut()
            .insert(shared_kernel::authorization::Actor::user("test-user"));
        let response = tower::ServiceExt::oneshot(app, req_with_actor).await.unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::OK);
    }

    /// A catch-up the database cannot answer is answered `500`, without the detail of the failure.
    #[tokio::test]
    async fn test_events_sse_database_error_returns_500_without_detail() {
        let test = TestStream::start().await;
        let app = sse_router(test.state());
        drop(test.database);

        let req = axum::http::Request::builder()
            .uri("/v0/events")
            .body(axum::body::Body::empty())
            .unwrap();
        let response = tower::ServiceExt::oneshot(app, req).await.unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::INTERNAL_SERVER_ERROR);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            body,
            serde_json::json!({
                "type": "https://beta.docs.impierce.com/unicore/problem-details/events#event-source-error",
                "status": 500,
                "title": "Event Source Error",
                "detail": "The event source is unavailable"
            })
        );
    }

    #[tokio::test]
    async fn test_events_sse_rejects_null_byte_in_query() {
        let test = TestStream::start().await;
        let app = sse_router(test.state());

        let req = axum::http::Request::builder()
            .uri("/v0/events?subject=%00")
            .body(axum::body::Body::empty())
            .unwrap();
        let response = tower::ServiceExt::oneshot(app.clone(), req).await.unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::BAD_REQUEST);

        let req = axum::http::Request::builder()
            .uri("/v0/events?subject=abc")
            .body(axum::body::Body::empty())
            .unwrap();
        let response = tower::ServiceExt::oneshot(app, req).await.unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::OK);
    }

    #[tokio::test]
    async fn test_event_publisher_http_routes_lifecycle_and_validation() {
        let test = TestStream::start().await;
        let app = publishers_app(
            &test,
            &[
                "com.impierce.unicore.issuance.credential.offered",
                "com.impierce.unicore.issuance.credential.issued",
            ],
        )
        .await;

        // 1. NUL byte in request body is rejected with 400
        let nul_req = axum::http::Request::builder()
            .method("POST")
            .uri("/v0/create-event-publisher")
            .header("content-type", "application/json")
            .body(axum::body::Body::from(r#"{"name":"bad\u0000"}"#))
            .unwrap();
        let nul_resp = tower::ServiceExt::oneshot(app.clone(), nul_req).await.unwrap();
        assert_eq!(nul_resp.status(), axum::http::StatusCode::BAD_REQUEST);

        // 1b. Client-supplied `id` on create-event-publisher is rejected with 422 (deny_unknown_fields)
        let explicit_id_req = axum::http::Request::builder()
            .method("POST")
            .uri("/v0/create-event-publisher")
            .header("content-type", "application/json")
            .body(axum::body::Body::from(
                serde_json::to_vec(&json!({
                    "id": "client-chosen-id",
                    "name": "Client ID Webhook",
                    "filter": {
                        "types": ["com.impierce.unicore.issuance.credential.issued"]
                    },
                    "config": {
                        "publisherType": "http",
                        "targetUrl": "https://subscriber.example.org/events"
                    }
                }))
                .unwrap(),
            ))
            .unwrap();
        let explicit_id_resp = tower::ServiceExt::oneshot(app.clone(), explicit_id_req).await.unwrap();
        assert_eq!(explicit_id_resp.status(), axum::http::StatusCode::UNPROCESSABLE_ENTITY);

        // 2. Invalid targetUrl, reserved HTTP header, and NATS wildcard subject are rejected with 422
        for bad_config in [
            json!({
                "publisherType": "http",
                "targetUrl": "ftp://invalid.example.org"
            }),
            json!({
                "publisherType": "http",
                "targetUrl": "https://subscriber.example.org/events",
                "headers": { "Content-Type": "text/plain" }
            }),
            json!({
                "publisherType": "http",
                "targetUrl": "http://169.254.169.254/latest/meta-data/"
            }),
            json!({
                "publisherType": "nats",
                "natsUrl": "nats://broker.internal:4222",
                "subject": "unicore.events.*"
            }),
        ] {
            let invalid_req = axum::http::Request::builder()
                .method("POST")
                .uri("/v0/create-event-publisher")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(
                    serde_json::to_vec(&json!({
                        "name": "Bad Publisher",
                        "filter": {
                            "types": ["com.impierce.unicore.issuance.credential.issued"]
                        },
                        "config": bad_config
                    }))
                    .unwrap(),
                ))
                .unwrap();
            let invalid_resp = tower::ServiceExt::oneshot(app.clone(), invalid_req).await.unwrap();
            assert_eq!(invalid_resp.status(), axum::http::StatusCode::UNPROCESSABLE_ENTITY);
        }

        #[cfg(not(feature = "allow-localhost"))]
        for local_url in ["http://127.0.0.1:8080/hook", "http://localhost:8080/hook"] {
            let local_req = axum::http::Request::builder()
                .method("POST")
                .uri("/v0/create-event-publisher")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(
                    serde_json::to_vec(&json!({
                        "name": "Local Publisher",
                        "filter": {
                            "types": ["com.impierce.unicore.issuance.credential.issued"]
                        },
                        "config": {
                            "publisherType": "http",
                            "targetUrl": local_url
                        }
                    }))
                    .unwrap(),
                ))
                .unwrap();
            let local_resp = tower::ServiceExt::oneshot(app.clone(), local_req).await.unwrap();
            assert_eq!(local_resp.status(), axum::http::StatusCode::UNPROCESSABLE_ENTITY);
        }

        // 3. Create valid HTTP publisher -> 200 OK with redacted secret header
        let create_req = axum::http::Request::builder()
            .method("POST")
            .uri("/v0/create-event-publisher")
            .header("content-type", "application/json")
            .body(axum::body::Body::from(
                serde_json::to_vec(&json!({
                    "name": "Live Webhook",
                    "description": "Initial",
                    "filter": {
                        "types": ["com.impierce.unicore.issuance.credential.issued"]
                    },
                    "config": {
                        "publisherType": "http",
                        "targetUrl": "https://subscriber.example.org/events",
                        "headers": {
                            "Authorization": "Bearer secret-123"
                        }
                    }
                }))
                .unwrap(),
            ))
            .unwrap();
        let create_resp = tower::ServiceExt::oneshot(app.clone(), create_req).await.unwrap();
        assert_eq!(create_resp.status(), axum::http::StatusCode::OK);
        let created_bytes = axum::body::to_bytes(create_resp.into_body(), usize::MAX).await.unwrap();
        let created_json: serde_json::Value = serde_json::from_slice(&created_bytes).unwrap();
        let pub_id = created_json["id"].as_str().unwrap().to_string();
        assert_eq!(created_json["enabled"], true);
        assert_eq!(created_json["publisherType"], "http");
        assert_eq!(
            created_json["filter"]["types"],
            json!(["com.impierce.unicore.issuance.credential.issued"])
        );
        assert_eq!(created_json["config"]["headers"]["authorization"], "****");

        // 4. Get by ID and List
        let get_req = axum::http::Request::builder()
            .method("GET")
            .uri(format!("/v0/get-event-publisher-by-id/{pub_id}"))
            .body(axum::body::Body::empty())
            .unwrap();
        let get_resp = tower::ServiceExt::oneshot(app.clone(), get_req).await.unwrap();
        assert_eq!(get_resp.status(), axum::http::StatusCode::OK);

        let list_req = axum::http::Request::builder()
            .method("GET")
            .uri("/v0/get-event-publisher-list")
            .body(axum::body::Body::empty())
            .unwrap();
        let list_resp = tower::ServiceExt::oneshot(app.clone(), list_req).await.unwrap();
        assert_eq!(list_resp.status(), axum::http::StatusCode::OK);
        let list_bytes = axum::body::to_bytes(list_resp.into_body(), usize::MAX).await.unwrap();
        let list_json: serde_json::Value = serde_json::from_slice(&list_bytes).unwrap();
        assert_eq!(list_json.as_array().unwrap().len(), 1);

        // 5. Update (cross-origin without explicit headers rejected; same-origin preserves headers), Deactivate, Activate, Delete
        let cross_origin_omitted_req = axum::http::Request::builder()
            .method("POST")
            .uri("/v0/update-event-publisher")
            .header("content-type", "application/json")
            .body(axum::body::Body::from(
                serde_json::to_vec(&json!({
                    "id": pub_id,
                    "config": {
                        "publisherType": "http",
                        "targetUrl": "https://other.example.org/events"
                    }
                }))
                .unwrap(),
            ))
            .unwrap();
        let cross_origin_omitted_resp = tower::ServiceExt::oneshot(app.clone(), cross_origin_omitted_req)
            .await
            .unwrap();
        assert_eq!(
            cross_origin_omitted_resp.status(),
            axum::http::StatusCode::UNPROCESSABLE_ENTITY
        );

        let update_req = axum::http::Request::builder()
            .method("POST")
            .uri("/v0/update-event-publisher")
            .header("content-type", "application/json")
            .body(axum::body::Body::from(
                serde_json::to_vec(&json!({
                    "id": pub_id,
                    "name": "Updated Webhook",
                    "description": "Updated",
                    "filter": {
                        "types": ["com.impierce.unicore.issuance.*"]
                    },
                    "config": {
                        "publisherType": "http",
                        "targetUrl": "https://subscriber.example.org/v2/events"
                    }
                }))
                .unwrap(),
            ))
            .unwrap();
        let update_resp = tower::ServiceExt::oneshot(app.clone(), update_req).await.unwrap();
        assert_eq!(update_resp.status(), axum::http::StatusCode::OK);

        for endpoint in [
            "/v0/update-event-publisher",
            "/v0/deactivate-event-publisher",
            "/v0/activate-event-publisher",
            "/v0/delete-event-publisher",
        ] {
            let empty_id_req = axum::http::Request::builder()
                .method("POST")
                .uri(endpoint)
                .header("content-type", "application/json")
                .body(axum::body::Body::from(
                    serde_json::to_vec(&json!({ "id": "" })).unwrap(),
                ))
                .unwrap();
            let empty_id_resp = tower::ServiceExt::oneshot(app.clone(), empty_id_req).await.unwrap();
            assert_eq!(
                empty_id_resp.status(),
                axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                "empty id should be rejected on {endpoint}"
            );
        }

        for endpoint in [
            "/v0/deactivate-event-publisher",
            "/v0/activate-event-publisher",
            "/v0/delete-event-publisher",
        ] {
            let req = axum::http::Request::builder()
                .method("POST")
                .uri(endpoint)
                .header("content-type", "application/json")
                .body(axum::body::Body::from(
                    serde_json::to_vec(&json!({ "id": pub_id })).unwrap(),
                ))
                .unwrap();
            let resp = tower::ServiceExt::oneshot(app.clone(), req).await.unwrap();
            assert_eq!(resp.status(), axum::http::StatusCode::OK, "failed on {endpoint}");
        }

        // 6. Get after delete returns 404
        let get_deleted_req = axum::http::Request::builder()
            .method("GET")
            .uri(format!("/v0/get-event-publisher-by-id/{pub_id}"))
            .body(axum::body::Body::empty())
            .unwrap();
        let get_deleted_resp = tower::ServiceExt::oneshot(app.clone(), get_deleted_req).await.unwrap();
        assert_eq!(get_deleted_resp.status(), axum::http::StatusCode::NOT_FOUND);

        // 7. Excessive HTTP headers (> MAX_HTTP_HEADERS) are rejected with 422
        let too_many_headers: serde_json::Map<String, serde_json::Value> = (0
            ..=bc_event_publishing::domain::event_publisher::config::MAX_HTTP_HEADERS)
            .map(|i| (format!("x-header-{i}"), json!(format!("val-{i}"))))
            .collect();
        let too_many_req = axum::http::Request::builder()
            .method("POST")
            .uri("/v0/create-event-publisher")
            .header("content-type", "application/json")
            .body(axum::body::Body::from(
                serde_json::to_vec(&json!({
                    "name": "Too Many Headers",
                    "filter": {
                        "types": ["com.impierce.unicore.issuance.credential.issued"]
                    },
                    "config": {
                        "publisherType": "http",
                        "targetUrl": "https://subscriber.example.org/events",
                        "headers": too_many_headers
                    }
                }))
                .unwrap(),
            ))
            .unwrap();
        let too_many_resp = tower::ServiceExt::oneshot(app, too_many_req).await.unwrap();
        assert_eq!(too_many_resp.status(), axum::http::StatusCode::UNPROCESSABLE_ENTITY);
    }

    #[cfg(feature = "allow-localhost")]
    mod allow_localhost_tests {
        use super::*;

        #[tokio::test]
        async fn create_event_publisher_accepts_localhost_and_still_rejects_metadata() {
            let test = TestStream::start().await;
            let app = publishers_app(&test, &["com.impierce.unicore.issuance.credential.issued"]).await;

            for allowed_url in ["http://127.0.0.1:8080/hook", "http://localhost:8080/hook"] {
                let req = axum::http::Request::builder()
                    .method("POST")
                    .uri("/v0/create-event-publisher")
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(
                        serde_json::to_vec(&json!({
                            "name": "Local Hook",
                            "enabled": false,
                            "filter": { "types": ["com.impierce.unicore.issuance.credential.issued"] },
                            "config": {
                                "publisherType": "http",
                                "targetUrl": allowed_url
                            }
                        }))
                        .unwrap(),
                    ))
                    .unwrap();
                let resp = tower::ServiceExt::oneshot(app.clone(), req).await.unwrap();
                assert_eq!(resp.status(), axum::http::StatusCode::OK, "url: {allowed_url}");
            }

            let metadata_req = axum::http::Request::builder()
                .method("POST")
                .uri("/v0/create-event-publisher")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(
                    serde_json::to_vec(&json!({
                        "name": "Metadata Hook",
                        "enabled": false,
                        "filter": { "types": ["com.impierce.unicore.issuance.credential.issued"] },
                        "config": {
                            "publisherType": "http",
                            "targetUrl": "http://169.254.169.254/latest/meta-data/"
                        }
                    }))
                    .unwrap(),
                ))
                .unwrap();
            let metadata_resp = tower::ServiceExt::oneshot(app, metadata_req).await.unwrap();
            assert_eq!(metadata_resp.status(), axum::http::StatusCode::UNPROCESSABLE_ENTITY);
        }
    }
}
