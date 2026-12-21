pub mod commands;
pub mod config;
pub mod error;
pub mod openapi;
pub mod queries;

use axum::{
    extract::State,
    response::sse::{self, KeepAlive, Sse},
    routing::{get, post},
    Router,
};
use bc_event_publishing::application::{
    command::EventPublishingCommand,
    query::{EventPublishingQuery, EventPublishingQueryError},
    service::EventPublishingContext,
    views::EventPublishingView,
};
use chrono::{DateTime, Utc};
use futures::stream::{Stream, StreamExt};
use hyper::StatusCode;
use serde::Deserialize;
use serde_json::json;
use shared_kernel::{
    application_service::ApplicationContext as _,
    authorization::Caller,
    event_bus::{
        CloudEvent, EventBus, EventBusError, EventBusHandle, EventFilter, HistoryAscendingResult, HistoryPosition,
        ResumeAfter,
    },
};
use std::time::Duration;

use crate::error::IntoApiErrorExt;
use crate::extractors::{QueryParams, RequestActor};
use http_api_problem::ApiError;
use shared_kernel::authorization::{
    AllowAllAuthorizationChecker, AuthorizationChecker, AuthorizationError, AuthorizationOperation,
    AuthorizationRequest,
};
use std::sync::Arc;

#[derive(Clone)]
pub struct EventsState {
    pub event_bus: EventBusHandle,
    pub authorization_checker: Arc<dyn AuthorizationChecker>,
    pub event_publishing: Option<Arc<EventPublishingContext>>,
}

impl EventsState {
    #[must_use]
    pub fn new(event_bus: EventBusHandle, authorization_checker: Arc<dyn AuthorizationChecker>) -> Self {
        Self {
            event_bus,
            authorization_checker,
            event_publishing: None,
        }
    }

    #[must_use]
    pub fn with_event_publishing(mut self, event_publishing: Arc<EventPublishingContext>) -> Self {
        self.event_publishing = Some(event_publishing);
        self
    }

    pub(crate) async fn dispatch_command(
        &self,
        caller: Caller,
        aggregate_id: String,
        command: EventPublishingCommand,
    ) -> Result<String, ApiError> {
        let context = self.event_publishing_context()?;
        let auth_request = AuthorizationRequest {
            caller: caller.clone(),
            operation: AuthorizationOperation::Command {
                aggregate_id: aggregate_id.clone(),
                resource_id: context.command_resource_id(&command),
                operation_name: context.command_operation_name(&command),
            },
        };
        self.authorization_checker
            .is_authorized(&auth_request)
            .await
            .map_err(IntoApiErrorExt::into_api_error)?;

        context
            .handle_command(&aggregate_id, command, &caller)
            .await
            .map_err(IntoApiErrorExt::into_api_error)
    }

    pub(crate) async fn dispatch_query(
        &self,
        caller: Caller,
        query: EventPublishingQuery,
    ) -> Result<EventPublishingView, ApiError> {
        let context = self.event_publishing_context()?;
        let auth_request = AuthorizationRequest {
            caller,
            operation: AuthorizationOperation::Query {
                resource_id: context.query_resource_id(&query),
                operation_name: context.query_operation_name(&query),
            },
        };
        self.authorization_checker
            .is_authorized(&auth_request)
            .await
            .map_err(IntoApiErrorExt::into_api_error)?;

        context
            .handle_query(query)
            .await
            .map_err(IntoApiErrorExt::into_api_error)
    }

    pub(crate) async fn query_committed_publisher(&self, id: String) -> Result<EventPublishingView, ApiError> {
        let context = self.event_publishing_context()?;
        context
            .handle_query(EventPublishingQuery::GetEventPublisherById { id })
            .await
            .map_err(|err| match err {
                EventPublishingQueryError::NotFound(_) => ApiError::builder(StatusCode::INTERNAL_SERVER_ERROR)
                    .title("Unexpected Error")
                    .type_url(crate::error::type_url("unexpected#unexpected-error"))
                    .message("Committed event publisher view could not be loaded")
                    .finish(),
                other => other.into_api_error(),
            })
    }

    #[allow(clippy::result_large_err)]
    fn event_publishing_context(&self) -> Result<&EventPublishingContext, ApiError> {
        self.event_publishing.as_deref().ok_or_else(|| {
            ApiError::builder(StatusCode::SERVICE_UNAVAILABLE)
                .title("Event Publishing Unavailable")
                .type_url(crate::error::type_url("events#event-publishing-unavailable"))
                .message("The event publishing service is not configured")
                .finish()
        })
    }
}

impl From<EventBusHandle> for EventsState {
    fn from(event_bus: EventBusHandle) -> Self {
        Self {
            event_bus,
            authorization_checker: Arc::new(AllowAllAuthorizationChecker),
            event_publishing: None,
        }
    }
}

/// Number of historical catch-up events returned when the client does not ask for a `limit`.
const DEFAULT_CATCHUP_LIMIT: usize = 100;

/// Upper bound on historical catch-up events delivered per request; a larger `limit` is clamped rather than rejected.
const MAX_CATCHUP_LIMIT: usize = 1000;

/// How many events one catch-up checks at most, whether the caller receives them or not: twice the largest `limit`, so
/// a caller who receives at least half of the matching events still gets a full catch-up. Each check reads the
/// caller's access, so this bounds what one connection costs. The `Last-Event-ID` event counts as one check, also when
/// it doesn't exist, so that an unknown event and one the caller doesn't receive leave the same checks. Catch-up is held in memory before anything streams, and
/// no read asks for more than the checks left (plus one, for the latest events), so this also bounds memory. When
/// catch-up after a resume point stops here, its `truncated` frame resumes after the last event checked.
const MAX_CATCHUP_CHECKS: usize = 2 * MAX_CATCHUP_LIMIT;

/// How often one catch-up reads the event store at most, looking up the `Last-Event-ID` event included. A read can
/// return no events when the store's own scan stops first, so [`MAX_CATCHUP_CHECKS`] alone doesn't bound the reads.
/// Twenty reads of the default `limit` check as many events as [`MAX_CATCHUP_CHECKS`] allows. When catch-up stops here,
/// its `truncated` frame resumes after the last event read.
const MAX_CATCHUP_READS: usize = 20;

/// The number of catch-up events a request asks for: [`DEFAULT_CATCHUP_LIMIT`] when it names none, at most
/// [`MAX_CATCHUP_LIMIT`].
fn catch_up_limit(requested: Option<usize>) -> usize {
    requested.unwrap_or(DEFAULT_CATCHUP_LIMIT).min(MAX_CATCHUP_LIMIT)
}

/// One Server-Sent Event of `GET /v0/events`: the SSE fields, with the CloudEvent serialized as JSON in `data`.
#[derive(utoipa::ToSchema)]
#[allow(dead_code)]
pub struct CloudEventStreamEvent {
    /// The `id` of the CloudEvent, or on a `truncated` frame the opaque position to resume after; absent on `lagged`
    /// and `error` frames.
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
/// Event IDs embed aggregate IDs, which clients choose, so `%`, CR and LF are percent-encoded in the `id` field and
/// decoded again from `Last-Event-ID`.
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
/// Streams CloudEvents v1.0 carrying Published Language integration events (`com.impierce.unicore.*`)
/// and caller provenance extensions (`callerid`, `callertype`).
///
/// # Note on delivery guarantee
///
/// This is a **live feed, not a source of truth.** Catch-up is bounded, and a reconnecting subscriber could
/// miss events. Gaps are signalled where detectable (`lagged`, `truncated`), not prevented.
///
/// Each event is delivered only if the caller may receive it: a catch-up event when the stream opens, a live event at
/// the moment it is its turn. Only such events count toward `limit`, and a `truncated` frame is sent only when such
/// events were left out, or when catch-up checked as many events as it may before it could tell. Without a resume
/// point, catch-up checks the latest matching events, and a `truncated` frame there carries no position: what it left
/// out is older. When delivery of a live event can't be decided, an `error` frame ends the stream; reconnect with
/// `Last-Event-ID` or `since`.
///
/// `Last-Event-ID` resumes after an event id, or after the position a `truncated` frame carries as its `id` and
/// `resume_after`. A position (`position.` and hex digits) is opaque: it marks where catch-up stopped in the event
/// store's order and never names an item or an event, so no frame names an event the caller doesn't receive. It may
/// reveal when events were stored and how many were stored in between. A malformed position answers `400`. An event
/// id the caller doesn't receive answers like an unknown one: with a `lagged` frame and the latest events. One whose
/// delivery can't be decided answers like an unknown one during the same outage: `503` once a catch-up event is to be
/// checked, otherwise a `lagged` frame.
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
        (status = 403, description = "Forbidden"),
        (status = 503, description = "Whether the caller may stream events, or receives a catch-up event, could not be decided: `Authorization Unavailable`")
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
        caller: caller.clone(),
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

    let event_bus = &state.event_bus;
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

    let resume = headers
        .get("last-event-id")
        .and_then(|header_value| header_value.to_str().ok())
        .map(|header_value| ResumeAfter::parse(&decode_event_id(header_value)))
        .transpose()
        .map_err(IntoApiErrorExt::into_api_error)?;

    let limit = catch_up_limit(params.limit);

    // 1. Subscribe to live events FIRST to avoid missing published events in a race condition.
    // Any events published between this subscription and the completion of history catch-up
    // will be queued in the broadcast receiver channel.
    let live_subscription = event_bus.subscribe(filter.clone());

    // 2. Query historical catch-up events the caller receives.
    // If the storage reader fails, propagate an error immediately (fail-closed) so the client
    // receives an HTTP 500 rather than an incomplete stream with missing events.
    let catchup_result = CatchUp::new(&state, &caller, &filter)
        .after(resume.as_ref(), limit)
        .await?;

    // 3. Catch-up events in chronological order, deduplicated against the live stream by their ids.
    let mut seen_ids = std::collections::HashSet::new();
    let catchup_stream = futures::stream::iter(catch_up_frames(catchup_result, limit, &mut seen_ids));

    // 4. Seamlessly transition to live stream, deduplicating any events that arrived during catch-up.
    let live_stream = live_subscription
        .filter(move |result| {
            let is_duplicate = match result {
                Ok(cloud_event) => seen_ids.contains(&cloud_event.id),
                Err(_) => false,
            };
            async move { !is_duplicate }
        })
        .map(live_frame);

    // 5. Chain historical catch-up stream with real-time live stream, delivering each live event only if the caller may
    // receive it at that moment. Catch-up events were decided above.
    let sse_stream = delivered(
        catchup_stream.chain(live_stream),
        state.authorization_checker.clone(),
        caller,
    );

    Ok(Sse::new(sse_stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(15))))
}

/// One catch-up for one caller: the matching events after a resume point that the caller receives, at most `limit`
/// of them. Only events the caller receives count toward `limit`, and `truncated` is set only when such events were
/// left out, or when [`MAX_CATCHUP_CHECKS`] or [`MAX_CATCHUP_READS`] stopped the catch-up before it could tell. So
/// withheld events never show, not even in a count or a `truncated` frame.
struct CatchUp<'a> {
    state: &'a EventsState,
    caller: &'a Caller,
    filter: &'a EventFilter,
    reads: usize,
    checks: usize,
    /// The failure of the resume event's check, answered at the first catch-up check instead, where an unknown
    /// resume event would meet the same failure.
    pending_failure: Option<AuthorizationError>,
}

impl<'a> CatchUp<'a> {
    fn new(state: &'a EventsState, caller: &'a Caller, filter: &'a EventFilter) -> Self {
        Self {
            state,
            caller,
            filter,
            reads: 0,
            checks: 0,
            pending_failure: None,
        }
    }

    /// The catch-up after `resume`, or the latest events without it. A resume event the caller may not receive answers
    /// exactly like an unknown one, with the latest events and a gap, so a guessed `Last-Event-ID` can't tell whether a
    /// withheld event exists. Fails if delivery can't be decided.
    async fn after(mut self, resume: Option<&ResumeAfter>, limit: usize) -> Result<HistoryAscendingResult, ApiError> {
        let resume = match resume {
            None => return self.latest(limit, false).await,
            Some(ResumeAfter::Event(event_id)) => match self.position_of(event_id).await? {
                Some(position) => ResumeAfter::Position(position),
                None => return self.latest(limit, true).await,
            },
            Some(ResumeAfter::Position(position)) => ResumeAfter::Position(position.clone()),
        };
        if limit == 0 {
            // Live only: nothing to decide, but a resume point no longer in history is still reported as a gap.
            return self.read(Some(&resume), 0).await;
        }

        let page_size = self.page_size(limit);
        let mut page = self.read(Some(&resume), page_size).await?;
        if page.gap_detected {
            return self.latest(limit, true).await;
        }
        let mut events = Vec::new();
        loop {
            for event in page.events {
                if self.receives(&event).await? {
                    events.push(event);
                }
            }
            if !page.truncated {
                return Ok(HistoryAscendingResult {
                    events,
                    ..HistoryAscendingResult::default()
                });
            }
            let Some(position) = page.resume_after else {
                return Ok(truncated(events, None));
            };
            // Each read asks for no more events than are still missing, so once `limit` is reached, the page's last
            // event is the last one delivered, and `position` is right after it.
            if events.len() == limit {
                return Ok(match self.receivable_after(position).await? {
                    Some(resume_after) => truncated(events, Some(resume_after)),
                    None => HistoryAscendingResult {
                        events,
                        ..HistoryAscendingResult::default()
                    },
                });
            }
            if self.exhausted() {
                return Ok(truncated(events, Some(position)));
            }
            let page_size = self.page_size(limit - events.len());
            page = self
                .read(Some(&ResumeAfter::Position(position.clone())), page_size)
                .await?;
            if page.gap_detected {
                return Ok(truncated(events, Some(position)));
            }
        }
    }

    /// The latest `limit` matching events the caller receives, among as many of the latest matching events as the
    /// checks left allow, with `gap_detected` as given. Truncated when another visible event exists or the
    /// scan stops before that can be decided. The events left out are older than those delivered, so no
    /// position is given: resuming after one would skip forward, not back to them.
    async fn latest(&mut self, limit: usize, gap_detected: bool) -> Result<HistoryAscendingResult, ApiError> {
        if limit == 0 {
            return Ok(HistoryAscendingResult {
                gap_detected,
                ..HistoryAscendingResult::default()
            });
        }
        let checks_left = MAX_CATCHUP_CHECKS - self.checks;
        // One more than may be checked, to tell whether older matching events are left unchecked.
        let window = self.read(None, checks_left + 1).await?;
        let mut truncated = window.truncated || window.events.len() > checks_left;
        let mut events = Vec::new();
        // Newest first, so that no more events are checked than needed.
        for event in window.events.into_iter().rev().take(checks_left) {
            if self.receives(&event).await? {
                if events.len() == limit {
                    truncated = true;
                    break;
                }
                events.push(event);
            }
        }
        events.reverse();
        Ok(HistoryAscendingResult {
            events,
            gap_detected,
            truncated,
            resume_after: None,
        })
    }

    /// The position of the event `event_id`, if the caller receives it. Costs one read and one check whether the event
    /// exists or not, so an unknown event and one the caller doesn't receive leave the same budget and answer alike.
    /// An existing event whose delivery can't be decided answers like an unknown one too, logged with its ID, so an
    /// authorization outage doesn't reveal that a withheld event exists: its failure is kept and answered by the first
    /// catch-up check instead, which an unknown event's catch-up would meet too. A failing event store still fails.
    async fn position_of(&mut self, event_id: &str) -> Result<Option<HistoryPosition>, ApiError> {
        self.reads += 1;
        self.checks += 1;
        let stored = self
            .state
            .event_bus
            .event(event_id)
            .await
            .map_err(|error| error.into_api_error())?;
        let Some(stored) = stored else {
            return Ok(None);
        };
        match self
            .state
            .authorization_checker
            .may_receive_event(self.caller, &stored.event)
            .await
        {
            Ok(true) => Ok(Some(stored.position)),
            Ok(false) => Ok(None),
            Err(AuthorizationError::Unavailable) => {
                tracing::error!(
                    event_id,
                    "Answering a Last-Event-ID event like an unknown one: delivery could not be decided"
                );
                self.pending_failure = Some(AuthorizationError::Unavailable);
                Ok(None)
            }
            // Refusing the caller says nothing about the event, and the stream check already refused such callers.
            Err(error) => Err(error.into_api_error()),
        }
    }

    /// Look ahead one event per read because only the end of a page has a cursor. This lets a reconnect skip
    /// every withheld event while still receiving the first visible one. Stop at either catch-up bound.
    async fn receivable_after(&mut self, mut position: HistoryPosition) -> Result<Option<HistoryPosition>, ApiError> {
        loop {
            if self.exhausted() {
                return Ok(Some(position));
            }
            let page = self.read(Some(&ResumeAfter::Position(position.clone())), 1).await?;
            if page.gap_detected {
                return Ok(Some(position));
            }
            for event in &page.events {
                if self.receives(event).await? {
                    return Ok(Some(position));
                }
            }
            if !page.truncated {
                return Ok(None);
            }
            let Some(next) = page.resume_after else {
                return Ok(Some(position));
            };
            position = next;
        }
    }

    /// Whether this catch-up has read or checked as much as it may.
    fn exhausted(&self) -> bool {
        self.reads >= MAX_CATCHUP_READS || self.checks >= MAX_CATCHUP_CHECKS
    }

    /// How many events the next read may ask for when `wanted` are missing: no more than the checks left, so that
    /// checking the whole page never exceeds [`MAX_CATCHUP_CHECKS`].
    fn page_size(&self, wanted: usize) -> usize {
        wanted.min(MAX_CATCHUP_CHECKS - self.checks)
    }

    async fn read(&mut self, resume: Option<&ResumeAfter>, limit: usize) -> Result<HistoryAscendingResult, ApiError> {
        self.reads += 1;
        self.state
            .event_bus
            .history_ascending(self.filter, resume, Some(limit))
            .await
            .map_err(|error| error.into_api_error())
    }

    /// Whether the caller receives `event`. The first call answers a pending failure of the resume event's check
    /// instead, without asking the checker.
    async fn receives(&mut self, event: &CloudEvent) -> Result<bool, ApiError> {
        self.checks += 1;
        if let Some(failure) = self.pending_failure.take() {
            return Err(failure.into_api_error());
        }
        self.state
            .authorization_checker
            .may_receive_event(self.caller, event)
            .await
            .map_err(|error| error.into_api_error())
    }
}

/// A catch-up of `events` that left out events the caller receives, resuming at `resume_after`.
fn truncated(events: Vec<CloudEvent>, resume_after: Option<HistoryPosition>) -> HistoryAscendingResult {
    HistoryAscendingResult {
        events,
        gap_detected: false,
        truncated: true,
        resume_after,
    }
}

/// One frame of `GET /v0/events` before delivery.
enum Frame {
    /// A live integration event, delivered only if the caller may receive it when it is its turn.
    Event(Box<CloudEvent>),
    /// A frame delivered as it is: a catch-up event, which [`CatchUp`] decided before the stream opened, or a `lagged`,
    /// `truncated` or `error` frame.
    Decided(sse::Event),
}

/// What the `error` frame says when the event bus fails on the live stream. Driver errors carry hostnames, ports and
/// auth detail, so they are only logged.
const EVENT_BUS_ERROR: &str = "Event bus error";

/// What the `error` frame says when an event can't be serialized; the reason is only logged.
const SERIALIZATION_ERROR: &str = "Event could not be serialized";

/// The `error` frame saying `message`.
fn error_frame(message: &str) -> sse::Event {
    sse::Event::default()
        .event("error")
        .data(json!({ "error": message }).to_string())
}

/// The frames of a catch-up, all decided already: a `lagged` frame if its resume point was no longer in history, its
/// events not yet in `seen_ids` (which records them), and a `truncated` frame if it stopped on `limit`.
fn catch_up_frames(
    catch_up: HistoryAscendingResult,
    limit: usize,
    seen_ids: &mut std::collections::HashSet<String>,
) -> Vec<Frame> {
    let mut frames = Vec::new();
    if catch_up.gap_detected {
        frames.push(Frame::Decided(
            sse::Event::default()
                .event("lagged")
                .data(json!({ "warning": "Last-Event-ID evicted from history" }).to_string()),
        ));
    }

    frames.extend(
        catch_up
            .events
            .into_iter()
            .filter(|cloud_event| seen_ids.insert(cloud_event.id.clone()))
            .map(|cloud_event| Frame::Decided(event_frame(&cloud_event))),
    );

    if catch_up.truncated {
        let resume_after = catch_up.resume_after.as_ref().map(ToString::to_string);
        let mut frame = sse::Event::default().event("truncated").data(
            json!({
                "warning": if resume_after.is_some() { "Catch-up truncated; events between the last catch-up event and the live stream were not delivered" } else { "Catch-up truncated; some matching events may have been omitted" },
                "limit": limit,
                "resume_after": resume_after,
            })
            .to_string(),
        );

        // A browser `EventSource` takes its next `Last-Event-ID` from the frame's `id` and never from the payload, so
        // without this a reconnect repeats the query that truncated. A position, never an event id: the event there
        // may be one the caller doesn't receive.
        if let Some(resume_after) = resume_after {
            frame = frame.id(resume_after);
        }
        frames.push(Frame::Decided(frame));
    }
    frames
}

/// The frame for one item of the live stream: its event, a `lagged` frame counting the events dropped, or an
/// `error` frame.
fn live_frame(result: Result<CloudEvent, EventBusError>) -> Frame {
    match result {
        Ok(cloud_event) => Frame::Event(Box::new(cloud_event)),
        Err(EventBusError::Lagged(dropped_count)) => Frame::Decided(
            sse::Event::default()
                .event("lagged")
                .data(json!({ "dropped": dropped_count }).to_string()),
        ),
        Err(error) => {
            tracing::error!(%error, "Event bus error on live SSE stream");
            Frame::Decided(error_frame(EVENT_BUS_ERROR))
        }
    }
}

/// `frames` as `caller` receives them: each live event is delivered only if the authorization checker lets the caller
/// receive it when it is its turn, and every other frame as it is. If a live event can't be decided, an `error` frame
/// ends the stream rather than skip the event; the client reconnects with `since` or `Last-Event-ID`.
fn delivered(
    frames: impl Stream<Item = Frame> + Send + 'static,
    authorization_checker: Arc<dyn AuthorizationChecker>,
    caller: Caller,
) -> impl Stream<Item = Result<sse::Event, axum::Error>> {
    let frames = Box::pin(frames);
    futures::stream::unfold(Some(frames), move |frames| {
        let authorization_checker = authorization_checker.clone();
        let caller = caller.clone();
        async move {
            let mut frames = frames?;
            loop {
                let cloud_event = match frames.next().await? {
                    Frame::Decided(frame) => return Some((Ok(frame), Some(frames))),
                    Frame::Event(cloud_event) => cloud_event,
                };
                match authorization_checker.may_receive_event(&caller, &cloud_event).await {
                    Ok(true) => return Some((Ok(event_frame(&cloud_event)), Some(frames))),
                    Ok(false) => continue,
                    Err(error) => {
                        tracing::warn!(%error, event_id = %cloud_event.id, "Closing an event stream: delivery could not be decided");
                        return Some((Ok(error_frame(&error.to_string())), None));
                    }
                }
            }
        }
    })
}

/// The SSE frame carrying `cloud_event`, or an `error` frame if it can't be serialized.
fn event_frame(cloud_event: &CloudEvent) -> sse::Event {
    match serde_json::to_string(cloud_event) {
        Ok(json_data) => sse::Event::default()
            .id(encode_event_id(&cloud_event.id))
            .event(cloud_event.event_type.clone())
            .data(json_data),
        Err(error) => {
            tracing::error!(%error, event_id = %cloud_event.id, "Could not serialize an event for an event stream");
            error_frame(SERIALIZATION_ERROR)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shared_kernel::event_bus::StoredEvent;

    #[tokio::test]
    async fn test_events_sse_route() {
        let bus_handle = EventBusHandle::new(16);
        let cred_event = shared_kernel::event_bus::CloudEvent::new(
            "com.impierce.unicore.issuance.credential.issued",
            "/services/credential",
        )
        .with_id("credential:cred-1:1")
        .with_subject("cred-1")
        .with_data(serde_json::json!({"id": "cred-1"}));
        let other_event =
            shared_kernel::event_bus::CloudEvent::new("com.impierce.unicore.other.created", "/services/other")
                .with_id("other:other-1:1")
                .with_subject("other-1")
                .with_data(serde_json::json!({"id": "other-1"}));
        bus_handle.publish(cred_event.clone());
        bus_handle.publish(other_event.clone());

        let app = sse_router(Arc::new(bus_handle.clone().into()));

        let req = axum::http::Request::builder()
            .uri("/v0/events?sources=credential")
            .body(axum::body::Body::empty())
            .unwrap();

        let response = tower::ServiceExt::oneshot(app, req).await.unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        assert_eq!(response.headers().get("content-type").unwrap(), "text/event-stream");

        let mut body = response.into_body();
        let frame = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            http_body_util::BodyExt::frame(&mut body),
        )
        .await
        .ok()
        .flatten()
        .and_then(|frame_res| frame_res.ok())
        .and_then(|frame| frame.into_data().ok());

        let body_str = frame
            .map(|bytes| String::from_utf8(bytes.to_vec()).unwrap())
            .unwrap_or_default();

        assert!(body_str.contains(&cred_event.id));
        assert!(!body_str.contains(&other_event.id));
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
    async fn events_with_line_breaks_in_their_id_stream_and_resume() {
        let bus_handle = EventBusHandle::new(16);
        // Event ids embed the aggregate id, here an offer id with a line break.
        let event = |event_type: &str, sequence: u64| {
            shared_kernel::event_bus::CloudEvent::new(event_type, "/services/offer")
                .with_id(format!("offer:a\nb:{sequence}"))
                .with_subject("a\nb")
                .with_data(serde_json::json!({}))
        };
        let event1 = event("com.impierce.unicore.issuance.offer.created", 1);
        let event2 = event("com.impierce.unicore.issuance.offer.sent", 2);
        bus_handle.publish(event1.clone());
        bus_handle.publish(event2.clone());

        for (last_event_id, expected) in [
            (None, encode_event_id(&event1.id)),
            (Some(encode_event_id(&event1.id)), encode_event_id(&event2.id)),
        ] {
            let app = sse_router(Arc::new(bus_handle.clone().into()));
            let mut req = axum::http::Request::builder().uri("/v0/events?sources=offer");
            if let Some(last_event_id) = &last_event_id {
                req = req.header("last-event-id", last_event_id);
            }
            let response = tower::ServiceExt::oneshot(app, req.body(axum::body::Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), axum::http::StatusCode::OK);

            let mut body = response.into_body();
            let frame = tokio::time::timeout(
                std::time::Duration::from_millis(200),
                http_body_util::BodyExt::frame(&mut body),
            )
            .await
            .ok()
            .flatten()
            .and_then(|frame_res| frame_res.ok())
            .and_then(|frame| frame.into_data().ok())
            .map(|bytes| String::from_utf8(bytes.to_vec()).unwrap())
            .unwrap_or_default();

            assert!(frame.contains(&format!("id: {expected}\n")), "{frame}");
        }
    }

    #[tokio::test]
    async fn test_events_sse_catchup_route() {
        let bus_handle = EventBusHandle::new(16);
        let event1 = shared_kernel::event_bus::CloudEvent::new(
            "com.impierce.unicore.issuance.credential.issued",
            "/services/credential",
        )
        .with_id("credential:cred-1:1")
        .with_subject("cred-1")
        .with_data(serde_json::json!({}));
        let event2 = shared_kernel::event_bus::CloudEvent::new(
            "com.impierce.unicore.issuance.credential.revoked",
            "/services/credential",
        )
        .with_id("credential:cred-1:2")
        .with_subject("cred-1")
        .with_data(serde_json::json!({}));
        bus_handle.publish(event1.clone());
        bus_handle.publish(event2.clone());

        let app = sse_router(Arc::new(bus_handle.clone().into()));

        let req = axum::http::Request::builder()
            .uri("/v0/events?sources=credential")
            .header("last-event-id", &event1.id)
            .body(axum::body::Body::empty())
            .unwrap();

        let response = tower::ServiceExt::oneshot(app, req).await.unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::OK);

        let mut body = response.into_body();
        let frame = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            http_body_util::BodyExt::frame(&mut body),
        )
        .await
        .ok()
        .flatten()
        .and_then(|frame_res| frame_res.ok())
        .and_then(|frame| frame.into_data().ok());

        let body_str = frame
            .map(|bytes| String::from_utf8(bytes.to_vec()).unwrap())
            .unwrap_or_default();

        assert!(body_str.contains(&event2.id));
        assert!(!body_str.contains(&event1.id));
    }

    #[tokio::test]
    async fn test_events_sse_timestamp_filter() {
        let bus_handle = EventBusHandle::new(16);
        let now = Utc::now();

        let event = shared_kernel::event_bus::CloudEvent::new(
            "com.impierce.unicore.issuance.credential.issued",
            "/services/credential",
        )
        .with_id("credential:cred-1:1")
        .with_subject("cred-1")
        .with_time(now)
        .with_data(serde_json::json!({}));
        bus_handle.publish(event.clone());

        let app = sse_router(Arc::new(bus_handle.clone().into()));

        let past_time = (now - chrono::Duration::hours(1)).to_rfc3339();
        let uri = format!(
            "/v0/events?sources=credential&since={}",
            urlencoding::encode(&past_time)
        );

        let req = axum::http::Request::builder()
            .uri(&uri)
            .body(axum::body::Body::empty())
            .unwrap();

        let response = tower::ServiceExt::oneshot(app, req).await.unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::OK);

        let mut body = response.into_body();
        let frame = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            http_body_util::BodyExt::frame(&mut body),
        )
        .await
        .ok()
        .flatten()
        .and_then(|frame_res| frame_res.ok())
        .and_then(|frame| frame.into_data().ok());

        let body_str = frame
            .map(|bytes| String::from_utf8(bytes.to_vec()).unwrap())
            .unwrap_or_default();

        assert!(body_str.contains(&event.id));
    }

    #[tokio::test]
    async fn test_events_sse_deduplication_between_catchup_and_live() {
        let bus_handle = EventBusHandle::new(16);
        let event1 = shared_kernel::event_bus::CloudEvent::new(
            "com.impierce.unicore.issuance.credential.issued",
            "/services/credential",
        )
        .with_id("credential:cred-1:1")
        .with_subject("cred-1")
        .with_data(serde_json::json!({}));
        bus_handle.publish(event1.clone());

        let app = sse_router(Arc::new(bus_handle.clone().into()));
        let req = axum::http::Request::builder()
            .uri("/v0/events?sources=credential")
            .body(axum::body::Body::empty())
            .unwrap();

        let response = tower::ServiceExt::oneshot(app, req).await.unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::OK);

        let event2 = shared_kernel::event_bus::CloudEvent::new(
            "com.impierce.unicore.issuance.credential.revoked",
            "/services/credential",
        )
        .with_id("credential:cred-1:2")
        .with_subject("cred-1")
        .with_data(serde_json::json!({}));
        bus_handle.publish(event2.clone());

        let mut body = response.into_body();

        let frame1 = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            http_body_util::BodyExt::frame(&mut body),
        )
        .await
        .ok()
        .flatten()
        .and_then(|frame_res| frame_res.ok())
        .and_then(|frame| frame.into_data().ok());

        let body1 = frame1
            .map(|bytes| String::from_utf8(bytes.to_vec()).unwrap())
            .unwrap_or_default();
        assert!(body1.contains(&event1.id));

        let frame2 = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            http_body_util::BodyExt::frame(&mut body),
        )
        .await
        .ok()
        .flatten()
        .and_then(|frame_res| frame_res.ok())
        .and_then(|frame| frame.into_data().ok());

        let body2 = frame2
            .map(|bytes| String::from_utf8(bytes.to_vec()).unwrap())
            .unwrap_or_default();
        assert!(body2.contains(&event2.id));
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

        let bus_handle = EventBusHandle::new(16);
        let events_state = Arc::new(EventsState::new(bus_handle, Arc::new(MockAuth)));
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

    #[tokio::test]
    async fn test_events_sse_history_reader_error_returns_500() {
        struct FailingReader;
        #[async_trait::async_trait]
        impl shared_kernel::event_bus::EventHistoryReader for FailingReader {
            async fn history_ascending(
                &self,
                _filter: &EventFilter,
                _resume: Option<&ResumeAfter>,
                _limit: Option<usize>,
            ) -> Result<shared_kernel::event_bus::HistoryAscendingResult, EventBusError> {
                Err(EventBusError::Source("MongoDB failure".to_string()))
            }

            async fn event(&self, _event_id: &str) -> Result<Option<StoredEvent>, EventBusError> {
                unreachable!("this test looks up no event")
            }
        }

        let bus_handle = EventBusHandle::new(16);
        bus_handle.set_history_reader(Arc::new(FailingReader));

        let app = sse_router(Arc::new(bus_handle.into()));

        let req = axum::http::Request::builder()
            .uri("/v0/events")
            .body(axum::body::Body::empty())
            .unwrap();

        let response = tower::ServiceExt::oneshot(app, req).await.unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::INTERNAL_SERVER_ERROR);
    }

    /// Answers every catch-up with no events, stopped as `truncated` at `resume_after`.
    struct TruncatingReader {
        resume_after: Option<shared_kernel::event_bus::HistoryPosition>,
    }

    #[async_trait::async_trait]
    impl shared_kernel::event_bus::EventHistoryReader for TruncatingReader {
        async fn history_ascending(
            &self,
            _filter: &EventFilter,
            _resume: Option<&ResumeAfter>,
            _limit: Option<usize>,
        ) -> Result<shared_kernel::event_bus::HistoryAscendingResult, EventBusError> {
            Ok(shared_kernel::event_bus::HistoryAscendingResult {
                events: Vec::new(),
                gap_detected: false,
                truncated: true,
                resume_after: self.resume_after.clone(),
            })
        }

        async fn event(&self, _event_id: &str) -> Result<Option<StoredEvent>, EventBusError> {
            unreachable!("this test looks up no event")
        }
    }

    #[test]
    fn test_events_sse_clamps_limit() {
        assert_eq!(
            [None, Some(5), Some(0), Some(4_294_967_295)].map(catch_up_limit),
            [DEFAULT_CATCHUP_LIMIT, 5, 0, MAX_CATCHUP_LIMIT]
        );
    }

    #[tokio::test]
    async fn test_events_sse_emits_truncated_frame() {
        let bus_handle = EventBusHandle::new(16);
        bus_handle.set_history_reader(Arc::new(TruncatingReader {
            resume_after: Some(shared_kernel::event_bus::HistoryPosition::new(vec![0x2a])),
        }));

        let app = sse_router(Arc::new(bus_handle.into()));
        let req = axum::http::Request::builder()
            .uri("/v0/events")
            .header("last-event-id", "position.01")
            .body(axum::body::Body::empty())
            .unwrap();
        let response = tower::ServiceExt::oneshot(app, req).await.unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::OK);

        let mut body = response.into_body();
        let frame = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            http_body_util::BodyExt::frame(&mut body),
        )
        .await
        .ok()
        .flatten()
        .and_then(|frame_res| frame_res.ok())
        .and_then(|frame| frame.into_data().ok());

        let body_str = frame
            .map(|bytes| String::from_utf8(bytes.to_vec()).unwrap())
            .unwrap_or_default();

        assert!(body_str.contains("event: truncated"), "unexpected frame: {body_str}");
        assert!(
            body_str.contains("id: position.2a"),
            "truncated frame carries no resume cursor: {body_str}"
        );
        assert!(body_str.contains("\"resume_after\":\"position.2a\""));
    }

    #[tokio::test]
    async fn test_events_sse_history_reader_error_does_not_leak_driver_detail() {
        struct LeakyReader;
        #[async_trait::async_trait]
        impl shared_kernel::event_bus::EventHistoryReader for LeakyReader {
            async fn history_ascending(
                &self,
                _filter: &EventFilter,
                _resume: Option<&ResumeAfter>,
                _limit: Option<usize>,
            ) -> Result<shared_kernel::event_bus::HistoryAscendingResult, EventBusError> {
                Err(EventBusError::Source(
                    "server selection error: mongodb-0.internal:27017 auth failed".to_string(),
                ))
            }

            async fn event(&self, _event_id: &str) -> Result<Option<StoredEvent>, EventBusError> {
                unreachable!("this test looks up no event")
            }
        }

        let bus_handle = EventBusHandle::new(16);
        bus_handle.set_history_reader(Arc::new(LeakyReader));

        let app = sse_router(Arc::new(bus_handle.into()));
        let req = axum::http::Request::builder()
            .uri("/v0/events")
            .body(axum::body::Body::empty())
            .unwrap();

        let response = tower::ServiceExt::oneshot(app, req).await.unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::INTERNAL_SERVER_ERROR);

        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let body_str = String::from_utf8(body.to_vec()).unwrap();
        assert!(!body_str.contains("mongodb-0.internal"), "leaked host: {body_str}");
        assert!(!body_str.contains("27017"), "leaked port: {body_str}");
        assert!(!body_str.contains("auth failed"), "leaked auth detail: {body_str}");
    }

    #[tokio::test]
    async fn test_events_sse_rejects_null_byte_in_query() {
        let bus_handle = EventBusHandle::new(16);
        let app = sse_router(Arc::new(bus_handle.into()));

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
        use bc_event_publishing::{
            application::{builder::EventPublishingContextBuilder, views::EventPublisherViewRepositories},
            domain::event_publisher::services::KnownEventTypes,
        };
        use shared_kernel::test_utils::in_memory::InMemoryStore;

        let bus_handle = EventBusHandle::new(64);
        let views = EventPublisherViewRepositories::from_factory(&InMemoryStore);
        let known_events = KnownEventTypes::with_event_types([
            "com.impierce.unicore.issuance.credential.offered",
            "com.impierce.unicore.issuance.credential.issued",
        ]);
        let context = EventPublishingContextBuilder::new()
            .with_views(views)
            .with_event_bus(bus_handle.clone())
            .with_known_event_types(known_events)
            .build(&InMemoryStore)
            .await
            .unwrap();

        let state = Arc::new(EventsState::from(bus_handle).with_event_publishing(Arc::new(context)));
        let app = crate::with_request_logging(publishers_router(state));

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

    #[tokio::test]
    async fn test_committed_create_and_update_return_500_when_view_projection_fails() {
        use bc_event_publishing::{
            application::{
                builder::EventPublishingContextBuilder,
                views::{
                    event_publisher::EventPublisherView, event_publisher_list::EventPublisherListView,
                    EventPublisherViewRepositories,
                },
            },
            domain::event_publisher::{aggregate::EventPublisher, services::KnownEventTypes},
        };
        use shared_kernel::{
            cqrs_es::persist::{PersistenceError, ViewContext, ViewRepository},
            test_utils::in_memory::{InMemoryStore, MemViewRepository},
            view_repository::BoxedViewRepository,
        };

        struct FailingWritePublisherViewRepo;

        impl ViewRepository<EventPublisherView, EventPublisher> for FailingWritePublisherViewRepo {
            fn load(
                &self,
                _view_id: &str,
            ) -> impl std::future::Future<Output = Result<Option<EventPublisherView>, PersistenceError>> {
                std::future::ready(Ok(None))
            }

            fn load_with_context(
                &self,
                _view_id: &str,
            ) -> impl std::future::Future<Output = Result<Option<(EventPublisherView, ViewContext)>, PersistenceError>>
            {
                std::future::ready(Ok(None))
            }

            fn update_view(
                &self,
                _view: EventPublisherView,
                _context: ViewContext,
            ) -> impl std::future::Future<Output = Result<(), PersistenceError>> {
                std::future::ready(Err(PersistenceError::ConnectionError("view write failed".into())))
            }
        }

        let pub_repo = Arc::new(BoxedViewRepository::new(Box::new(FailingWritePublisherViewRepo)));
        let list_repo = Arc::new(BoxedViewRepository::new(Box::new(MemViewRepository::<
            EventPublisherListView,
            EventPublisher,
        >::default())));
        let views = EventPublisherViewRepositories::new(pub_repo, list_repo);
        let bus_handle = EventBusHandle::new(32);
        let known_events = KnownEventTypes::with_event_types(["com.impierce.unicore.issuance.credential.issued"]);

        let context = EventPublishingContextBuilder::new()
            .with_views(views)
            .with_event_bus(bus_handle.clone())
            .with_known_event_types(known_events)
            .build(&InMemoryStore)
            .await
            .unwrap();

        let state = Arc::new(EventsState::from(bus_handle).with_event_publishing(Arc::new(context)));
        let app = publishers_router(state);

        // 1. Committed create whose GenericQuery view write fails must return 500, never 404.
        let create_req = axum::http::Request::builder()
            .method("POST")
            .uri("/v0/create-event-publisher")
            .header("content-type", "application/json")
            .body(axum::body::Body::from(
                serde_json::to_vec(&json!({
                    "name": "Committed Publisher",
                    "enabled": false,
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
        let create_resp = tower::ServiceExt::oneshot(app.clone(), create_req).await.unwrap();
        assert_eq!(create_resp.status(), axum::http::StatusCode::INTERNAL_SERVER_ERROR);
        let create_problem = crate::error::tests::into_json_value(create_resp).await;
        assert_eq!(create_problem["title"], "Unexpected Error");
        assert!(create_problem["type"]
            .as_str()
            .is_some_and(|t| t.ends_with("problem-details/unexpected#unexpected-error")));

        // The event committed and the list projection succeeded, exposing the committed publisher ID.
        let list_resp = tower::ServiceExt::oneshot(
            app.clone(),
            axum::http::Request::builder()
                .method("GET")
                .uri("/v0/get-event-publisher-list")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(list_resp.status(), axum::http::StatusCode::OK);
        let list_bytes = axum::body::to_bytes(list_resp.into_body(), usize::MAX).await.unwrap();
        let list_json: serde_json::Value = serde_json::from_slice(&list_bytes).unwrap();
        let committed_id = list_json[0]["id"].as_str().expect("committed publisher id").to_string();

        // 2. Committed update whose per-publisher view is missing must also return 500, never 404.
        let update_req = axum::http::Request::builder()
            .method("POST")
            .uri("/v0/update-event-publisher")
            .header("content-type", "application/json")
            .body(axum::body::Body::from(
                serde_json::to_vec(&json!({
                    "id": committed_id,
                    "name": "Updated Name"
                }))
                .unwrap(),
            ))
            .unwrap();
        let update_resp = tower::ServiceExt::oneshot(app.clone(), update_req).await.unwrap();
        assert_eq!(update_resp.status(), axum::http::StatusCode::INTERNAL_SERVER_ERROR);
        let update_problem = crate::error::tests::into_json_value(update_resp).await;
        assert_eq!(update_problem["title"], "Unexpected Error");
        assert!(update_problem["type"]
            .as_str()
            .is_some_and(|t| t.ends_with("problem-details/unexpected#unexpected-error")));

        // 3. Updating a genuinely non-existent publisher still returns 404 from the aggregate.
        let missing_update_req = axum::http::Request::builder()
            .method("POST")
            .uri("/v0/update-event-publisher")
            .header("content-type", "application/json")
            .body(axum::body::Body::from(
                serde_json::to_vec(&json!({
                    "id": "does-not-exist",
                    "name": "Missing"
                }))
                .unwrap(),
            ))
            .unwrap();
        let missing_update_resp = tower::ServiceExt::oneshot(app.clone(), missing_update_req)
            .await
            .unwrap();
        assert_eq!(missing_update_resp.status(), axum::http::StatusCode::NOT_FOUND);

        // 4. Direct GET by ID still returns 404 when the view does not exist.
        let get_resp = tower::ServiceExt::oneshot(
            app,
            axum::http::Request::builder()
                .method("GET")
                .uri(format!("/v0/get-event-publisher-by-id/{committed_id}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(get_resp.status(), axum::http::StatusCode::NOT_FOUND);
    }

    #[cfg(feature = "allow-localhost")]
    mod allow_localhost_tests {
        use super::*;
        use bc_event_publishing::{
            application::{builder::EventPublishingContextBuilder, views::EventPublisherViewRepositories},
            domain::event_publisher::services::KnownEventTypes,
        };
        use shared_kernel::test_utils::in_memory::InMemoryStore;

        #[tokio::test]
        async fn create_event_publisher_accepts_localhost_and_still_rejects_metadata() {
            let bus_handle = EventBusHandle::new(16);
            let views = EventPublisherViewRepositories::from_factory(&InMemoryStore);
            let known_events = KnownEventTypes::with_event_types(["com.impierce.unicore.issuance.credential.issued"]);
            let context = EventPublishingContextBuilder::new()
                .with_views(views)
                .with_event_bus(bus_handle.clone())
                .with_known_event_types(known_events)
                .build(&InMemoryStore)
                .await
                .unwrap();

            let state = Arc::new(EventsState::from(bus_handle).with_event_publishing(Arc::new(context)));
            let app = publishers_router(state);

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

    /// Decides each event by its subject: one starting with `hidden` is withheld, `undecidable` can't be decided,
    /// `refused` refuses the caller, others are received.
    struct SubjectChecker;

    #[async_trait::async_trait]
    impl AuthorizationChecker for SubjectChecker {
        async fn is_authorized(
            &self,
            _request: &AuthorizationRequest,
        ) -> Result<(), shared_kernel::authorization::AuthorizationError> {
            Ok(())
        }

        async fn may_receive_event(
            &self,
            _caller: &Caller,
            event: &CloudEvent,
        ) -> Result<bool, shared_kernel::authorization::AuthorizationError> {
            match event.subject.as_deref() {
                Some(subject) if subject.starts_with("hidden") => Ok(false),
                Some("undecidable") => Err(shared_kernel::authorization::AuthorizationError::Unavailable),
                Some("refused") => Err(shared_kernel::authorization::AuthorizationError::Forbidden),
                _ => Ok(true),
            }
        }
    }

    /// An event about `subject`, with id `{subject}` and no data.
    fn event_about(subject: &str) -> CloudEvent {
        let mut event = CloudEvent::new("com.impierce.unicore.test.changed", "/services/test")
            .with_id(subject)
            .with_subject(subject);
        event.time = None;
        event.datacontenttype = None;
        event
    }

    /// The body a caller receives of the finite `frames`, delivered by `authorization_checker`.
    async fn body(authorization_checker: Arc<dyn AuthorizationChecker>, frames: Vec<Frame>) -> String {
        let caller = Caller::Actor(shared_kernel::authorization::Actor::user("test-user"));
        let stream = delivered(futures::stream::iter(frames), authorization_checker, caller);
        let response = axum::response::IntoResponse::into_response(Sse::new(stream));
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    fn events(subjects: &[&str]) -> Vec<Frame> {
        subjects
            .iter()
            .map(|subject| Frame::Event(Box::new(event_about(subject))))
            .collect()
    }

    /// The SSE frame of `event_about(subject)`.
    fn event_frame_text(subject: &str) -> String {
        format!(
            "id: {subject}\nevent: com.impierce.unicore.test.changed\ndata: {{\"id\":\"{subject}\",\"source\":\"/services/test\",\"specversion\":\"1.0\",\"type\":\"com.impierce.unicore.test.changed\",\"subject\":\"{subject}\"}}\n\n"
        )
    }

    #[tokio::test]
    async fn an_event_the_caller_may_not_receive_is_skipped() {
        let received = body(Arc::new(SubjectChecker), events(&["hidden", "shown"])).await;

        assert_eq!(received, event_frame_text("shown"));
    }

    #[tokio::test]
    async fn an_event_whose_delivery_cannot_be_decided_ends_the_stream() {
        let received = body(Arc::new(SubjectChecker), events(&["undecidable", "shown"])).await;

        assert_eq!(
            received,
            "event: error\ndata: {\"error\":\"Authorization unavailable\"}\n\n"
        );
    }

    #[tokio::test]
    async fn a_live_event_whose_delivery_cannot_be_decided_ends_the_stream() {
        let frames = vec![
            live_frame(Ok(event_about("shown"))),
            live_frame(Ok(event_about("undecidable"))),
            live_frame(Ok(event_about("shown-later"))),
        ];

        let received = body(Arc::new(SubjectChecker), frames).await;

        assert_eq!(
            received,
            format!(
                "{}event: error\ndata: {{\"error\":\"Authorization unavailable\"}}\n\n",
                event_frame_text("shown")
            )
        );
    }

    #[tokio::test]
    async fn a_live_event_bus_failure_is_reported_without_its_detail() {
        let frames = vec![live_frame(Err(EventBusError::Source(
            "mongodb://admin@db:27017".to_string(),
        )))];

        let received = body(Arc::new(AllowAllAuthorizationChecker), frames).await;

        assert_eq!(received, "event: error\ndata: {\"error\":\"Event bus error\"}\n\n");
    }

    #[tokio::test]
    async fn a_catch_up_event_is_not_decided_again_on_delivery() {
        let catch_up = HistoryAscendingResult {
            events: vec![event_about("undecidable")],
            ..HistoryAscendingResult::default()
        };
        let frames = catch_up_frames(catch_up, 1, &mut std::collections::HashSet::new());

        let received = body(Arc::new(SubjectChecker), frames).await;

        assert_eq!(received, event_frame_text("undecidable"));
    }

    #[tokio::test]
    async fn a_truncated_frame_names_a_position_not_an_event() {
        let catch_up = HistoryAscendingResult {
            events: Vec::new(),
            gap_detected: false,
            truncated: true,
            resume_after: Some(shared_kernel::event_bus::HistoryPosition::new(vec![0x01, 0x02])),
        };
        let frames = catch_up_frames(catch_up, 1, &mut std::collections::HashSet::new());

        let received = body(Arc::new(SubjectChecker), frames).await;

        assert_eq!(
            received,
            "event: truncated\ndata: {\"warning\":\"Catch-up truncated; events between the last catch-up event and the live stream were not delivered\",\"limit\":1,\"resume_after\":\"position.0102\"}\nid: position.0102\n\n"
        );
    }

    /// An event with id `id` about `subject`, with no data.
    fn event_with_id(id: &str, subject: &str) -> CloudEvent {
        event_about(subject).with_id(id)
    }

    /// The catch-up of at most `limit` events after `resume` for a caller [`SubjectChecker`] decides, matching
    /// `filter`, from in-memory history holding `history`.
    async fn catch_up_of(
        history: Vec<CloudEvent>,
        filter: EventFilter,
        resume: Option<ResumeAfter>,
        limit: usize,
    ) -> Result<HistoryAscendingResult, ApiError> {
        let event_bus = EventBusHandle::new(16);
        for event in history {
            event_bus.publish(event);
        }
        let state = EventsState::new(event_bus, Arc::new(SubjectChecker));
        let caller = Caller::Actor(shared_kernel::authorization::Actor::user("test-user"));

        CatchUp::new(&state, &caller, &filter)
            .after(resume.as_ref(), limit)
            .await
    }

    /// The events about `subjects`, each with its subject as its id.
    fn history(subjects: &[&str]) -> Vec<CloudEvent> {
        subjects.iter().map(|subject| event_about(subject)).collect()
    }

    /// The catch-up of at most `limit` events after the event `event_id`, from `subjects`' events, unfiltered.
    async fn catch_up_after(
        subjects: &[&str],
        event_id: &str,
        limit: usize,
    ) -> Result<HistoryAscendingResult, ApiError> {
        catch_up_of(
            history(subjects),
            EventFilter::default(),
            Some(ResumeAfter::Event(event_id.to_string())),
            limit,
        )
        .await
    }

    /// Two events after `first` reach the caller, each followed by one that doesn't.
    const MIXED: [&str; 5] = ["first", "hidden-1", "second", "hidden-2", "third"];

    #[tokio::test]
    async fn only_events_the_caller_receives_count_toward_the_limit() {
        let catch_up = catch_up_after(&MIXED, "first", 2).await.unwrap();

        assert_eq!(
            catch_up,
            HistoryAscendingResult {
                events: vec![event_about("second"), event_about("third")],
                ..HistoryAscendingResult::default()
            }
        );
    }

    #[tokio::test]
    async fn a_catch_up_that_leaves_out_events_the_caller_receives_is_truncated() {
        let catch_up = catch_up_after(&MIXED, "first", 1).await.unwrap();

        assert_eq!(
            (catch_up.events, catch_up.truncated),
            (vec![event_about("second")], true)
        );
    }

    #[tokio::test]
    async fn a_truncated_catch_up_resumes_right_after_its_last_event() {
        let truncated = catch_up_after(&MIXED, "first", 1).await.unwrap();
        let position = ResumeAfter::Position(truncated.resume_after.unwrap());

        let resumed = catch_up_of(history(&MIXED), EventFilter::default(), Some(position), 1).await;

        assert_eq!(resumed.unwrap().events, [event_about("third")]);
    }

    #[tokio::test]
    async fn a_catch_up_followed_only_by_withheld_events_is_not_truncated() {
        let catch_up = catch_up_after(&["first", "second", "hidden-1", "hidden-2"], "first", 1)
            .await
            .unwrap();

        assert_eq!(
            catch_up,
            HistoryAscendingResult {
                events: vec![event_about("second")],
                ..HistoryAscendingResult::default()
            }
        );
    }

    #[tokio::test]
    async fn a_withheld_subject_catches_up_like_a_missing_one() {
        let history = vec![
            event_about("first"),
            event_with_id("hidden-event-1", "hidden"),
            event_with_id("hidden-event-2", "hidden"),
        ];
        let about = |subject: &str| EventFilter {
            subject: Some(subject.to_string()),
            ..EventFilter::default()
        };
        let resume = || Some(ResumeAfter::Event("first".to_string()));

        let withheld = catch_up_of(history.clone(), about("hidden"), resume(), 1)
            .await
            .unwrap();

        let missing = catch_up_of(history, about("missing"), resume(), 1).await.unwrap();
        assert_eq!(withheld, missing);
    }

    #[tokio::test]
    async fn a_catch_up_that_reads_too_often_stops_truncated() {
        let mut subjects = vec!["first".to_string()];
        subjects.extend((0..=MAX_CATCHUP_READS).map(|index| format!("hidden-{index}")));
        subjects.push("shown".to_string());
        let subjects: Vec<&str> = subjects.iter().map(String::as_str).collect();

        let catch_up = catch_up_after(&subjects, "first", 1).await.unwrap();

        assert_eq!((catch_up.events, catch_up.truncated), (Vec::new(), true));
    }

    #[tokio::test]
    async fn latest_events_signal_only_visible_overflow() {
        for (older, truncated) in [("hidden-1", false), ("older", true)] {
            let result = catch_up_of(history(&[older, "newest"]), EventFilter::default(), None, 1)
                .await
                .unwrap();
            assert_eq!(result.events, [event_about("newest")]);
            assert_eq!((result.truncated, result.resume_after), (truncated, None));
        }
    }

    #[tokio::test]
    async fn latest_events_count_only_events_the_caller_receives() {
        let catch_up = catch_up_of(
            history(&["first", "second", "hidden-1", "hidden-2"]),
            EventFilter::default(),
            None,
            2,
        )
        .await
        .unwrap();

        assert_eq!(catch_up.events, [event_about("first"), event_about("second")]);
    }

    /// History holding `events` in order, each at the position of its index, read in pages as the event store reads
    /// them: up to `limit` events after the resume point, truncated at the last one returned when more follow, or the
    /// latest `limit` events without a resume point. Counts its reads, looking up an event included.
    struct PagedHistory {
        events: Vec<CloudEvent>,
        reads: std::sync::atomic::AtomicUsize,
    }

    /// Paged history of the events about `subjects`.
    fn paged(subjects: &[String]) -> Arc<PagedHistory> {
        Arc::new(PagedHistory {
            events: subjects.iter().map(|subject| event_about(subject)).collect(),
            reads: std::sync::atomic::AtomicUsize::new(0),
        })
    }

    fn position(index: usize) -> HistoryPosition {
        HistoryPosition::new(u32::try_from(index).unwrap().to_be_bytes().to_vec())
    }

    #[async_trait::async_trait]
    impl shared_kernel::event_bus::EventHistoryReader for PagedHistory {
        async fn history_ascending(
            &self,
            _filter: &EventFilter,
            resume: Option<&ResumeAfter>,
            limit: Option<usize>,
        ) -> Result<HistoryAscendingResult, EventBusError> {
            self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let limit = limit.expect("catch-up always reads with a limit");
            let start = match resume {
                None => {
                    let events = self.events[self.events.len().saturating_sub(limit)..].to_vec();
                    return Ok(HistoryAscendingResult {
                        events,
                        ..HistoryAscendingResult::default()
                    });
                }
                Some(ResumeAfter::Position(position)) => {
                    usize::try_from(u32::from_be_bytes(position.as_bytes().try_into().unwrap())).unwrap() + 1
                }
                Some(ResumeAfter::Event(_)) => unreachable!("catch-up resumes after the position its lookup found"),
            };
            let end = (start + limit).min(self.events.len());
            let truncated = end < self.events.len();
            Ok(HistoryAscendingResult {
                events: self.events[start..end].to_vec(),
                gap_detected: false,
                truncated,
                resume_after: truncated.then(|| position(end - 1)),
            })
        }

        async fn event(&self, event_id: &str) -> Result<Option<StoredEvent>, EventBusError> {
            self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(self
                .events
                .iter()
                .position(|event| event.id == event_id)
                .map(|index| StoredEvent {
                    event: self.events[index].clone(),
                    position: position(index),
                }))
        }
    }

    /// Decides as [`SubjectChecker`] and counts the events it decides.
    #[derive(Default)]
    struct CountingChecker {
        checks: std::sync::atomic::AtomicUsize,
    }

    #[async_trait::async_trait]
    impl AuthorizationChecker for CountingChecker {
        async fn is_authorized(
            &self,
            _request: &AuthorizationRequest,
        ) -> Result<(), shared_kernel::authorization::AuthorizationError> {
            Ok(())
        }

        async fn may_receive_event(
            &self,
            caller: &Caller,
            event: &CloudEvent,
        ) -> Result<bool, shared_kernel::authorization::AuthorizationError> {
            self.checks.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            SubjectChecker.may_receive_event(caller, event).await
        }
    }

    /// The catch-up of at most `limit` events after `resume`, decided by `checker`, from `history`.
    async fn paged_catch_up(
        history: Arc<PagedHistory>,
        checker: Arc<CountingChecker>,
        resume: Option<ResumeAfter>,
        limit: usize,
    ) -> HistoryAscendingResult {
        let event_bus = EventBusHandle::new(16);
        event_bus.set_history_reader(history);
        let state = EventsState::new(event_bus, checker);
        let caller = Caller::Actor(shared_kernel::authorization::Actor::user("test-user"));

        CatchUp::new(&state, &caller, &EventFilter::default())
            .after(resume.as_ref(), limit)
            .await
            .unwrap()
    }

    /// `leading` followed by `hidden_count` events the caller doesn't receive.
    fn followed_by_hidden(leading: &[&str], hidden_count: usize) -> Vec<String> {
        let mut subjects: Vec<String> = leading.iter().map(ToString::to_string).collect();
        subjects.extend((0..hidden_count).map(|index| format!("hidden-{index}")));
        subjects
    }

    #[tokio::test]
    async fn a_catch_up_checks_no_more_events_than_it_may() {
        // Two delivered on the first page leave 998 missing, which doesn't divide the checks left.
        let subjects = followed_by_hidden(&["first", "shown-1", "shown-2"], 2 * MAX_CATCHUP_CHECKS);
        let checker = Arc::new(CountingChecker::default());

        let catch_up = paged_catch_up(
            paged(&subjects),
            checker.clone(),
            Some(ResumeAfter::Event("first".to_string())),
            MAX_CATCHUP_LIMIT,
        )
        .await;

        assert_eq!(
            (
                checker.checks.load(std::sync::atomic::Ordering::SeqCst),
                catch_up.truncated
            ),
            (MAX_CATCHUP_CHECKS, true)
        );
    }

    #[tokio::test]
    async fn a_truncated_catch_up_resumes_after_the_withheld_events_it_checked() {
        let subjects = ["first", "shown-1", "shown-2", "hidden-1", "shown-3"].map(String::from);

        let catch_up = paged_catch_up(
            paged(&subjects),
            Arc::new(CountingChecker::default()),
            Some(ResumeAfter::Event("first".to_string())),
            2,
        )
        .await;

        // Position 3 is the withheld event between the delivered page and the next visible event.
        assert_eq!(catch_up.resume_after, Some(position(3)));
    }

    #[tokio::test]
    async fn latest_events_that_leave_older_ones_unchecked_are_truncated_without_a_position() {
        let subjects = followed_by_hidden(&["shown"], MAX_CATCHUP_CHECKS);

        let catch_up = paged_catch_up(paged(&subjects), Arc::new(CountingChecker::default()), None, 1).await;

        assert_eq!(
            catch_up,
            HistoryAscendingResult {
                truncated: true,
                ..HistoryAscendingResult::default()
            }
        );
    }

    #[tokio::test]
    async fn a_catch_up_reads_no_more_often_than_it_may_looking_up_the_resume_event_included() {
        let history = paged(&followed_by_hidden(&["first", "shown"], 2 * MAX_CATCHUP_READS));

        paged_catch_up(
            history.clone(),
            Arc::new(CountingChecker::default()),
            Some(ResumeAfter::Event("first".to_string())),
            1,
        )
        .await;

        assert_eq!(
            history.reads.load(std::sync::atomic::Ordering::SeqCst),
            MAX_CATCHUP_READS
        );
    }

    #[tokio::test]
    async fn a_withheld_resume_event_answers_like_an_unknown_one_at_the_check_limit() {
        // Every check of the latest events is needed: one fewer left would leave the oldest unchecked.
        let subjects = followed_by_hidden(&[], MAX_CATCHUP_CHECKS);
        let resume = |event_id: &str| Some(ResumeAfter::Event(event_id.to_string()));
        let checker = || Arc::new(CountingChecker::default());

        let withheld = paged_catch_up(paged(&subjects), checker(), resume("hidden-0"), 1).await;

        let unknown = paged_catch_up(paged(&subjects), checker(), resume("missing"), 1).await;
        assert_eq!(withheld, unknown);
    }

    #[tokio::test]
    async fn a_catch_up_event_whose_delivery_cannot_be_decided_is_refused() {
        let error = catch_up_after(&["first", "undecidable"], "first", 1).await.unwrap_err();

        assert_eq!(
            (error.status(), error.title()),
            (StatusCode::SERVICE_UNAVAILABLE, Some("Authorization Unavailable"))
        );
    }

    #[tokio::test]
    async fn a_resume_event_the_caller_may_not_receive_answers_like_an_unknown_one() {
        let withheld = catch_up_after(&MIXED, "hidden-1", 2).await.unwrap();

        let unknown = catch_up_after(&MIXED, "missing", 2).await.unwrap();
        assert_eq!(withheld, unknown);
    }

    #[tokio::test]
    async fn an_unknown_resume_event_answers_with_the_latest_events_and_a_gap() {
        let catch_up = catch_up_after(&MIXED, "missing", 2).await.unwrap();

        assert_eq!(
            catch_up,
            HistoryAscendingResult {
                events: vec![event_about("second"), event_about("third")],
                gap_detected: true,
                truncated: true,
                ..HistoryAscendingResult::default()
            }
        );
    }

    #[tokio::test]
    async fn a_live_only_stream_answers_a_withheld_resume_event_like_an_unknown_one() {
        let withheld = catch_up_after(&MIXED, "hidden-1", 0).await.unwrap();

        let unknown = catch_up_after(&MIXED, "missing", 0).await.unwrap();
        assert_eq!(withheld, unknown);
    }

    #[tokio::test]
    async fn a_resume_event_whose_delivery_cannot_be_decided_answers_like_an_unknown_one() {
        // Live only, so that no catch-up event is checked.
        let undecidable = catch_up_after(&["undecidable", "shown"], "undecidable", 0)
            .await
            .unwrap();

        let unknown = catch_up_after(&["undecidable", "shown"], "missing", 0).await.unwrap();
        assert_eq!(undecidable, unknown);
    }

    /// Answers each check with the next scripted outcome, then receives every event.
    struct ScriptedChecker {
        outcomes: std::sync::Mutex<std::collections::VecDeque<Result<bool, AuthorizationError>>>,
    }

    fn scripted(outcomes: impl IntoIterator<Item = Result<bool, AuthorizationError>>) -> Arc<ScriptedChecker> {
        Arc::new(ScriptedChecker {
            outcomes: std::sync::Mutex::new(outcomes.into_iter().collect()),
        })
    }

    #[async_trait::async_trait]
    impl AuthorizationChecker for ScriptedChecker {
        async fn is_authorized(&self, _request: &AuthorizationRequest) -> Result<(), AuthorizationError> {
            Ok(())
        }

        async fn may_receive_event(&self, _caller: &Caller, _event: &CloudEvent) -> Result<bool, AuthorizationError> {
            self.outcomes.lock().unwrap().pop_front().unwrap_or(Ok(true))
        }
    }

    /// The status and title of the catch-up of at most `limit` events after the event `event_id`, from `subjects`'
    /// events, decided by `checker`, or the catch-up itself.
    async fn scripted_catch_up_after(
        subjects: &[&str],
        event_id: &str,
        limit: usize,
        checker: Arc<ScriptedChecker>,
    ) -> Result<HistoryAscendingResult, (StatusCode, Option<String>)> {
        let event_bus = EventBusHandle::new(16);
        for event in history(subjects) {
            event_bus.publish(event);
        }
        let state = EventsState::new(event_bus, checker);
        let caller = Caller::Actor(shared_kernel::authorization::Actor::user("test-user"));

        CatchUp::new(&state, &caller, &EventFilter::default())
            .after(Some(&ResumeAfter::Event(event_id.to_string())), limit)
            .await
            .map_err(|error| (error.status(), error.title().map(String::from)))
    }

    #[tokio::test]
    async fn a_one_off_failure_of_the_resume_event_check_answers_like_one_after_an_unknown_event() {
        let one_off_failure = || scripted([Err(AuthorizationError::Unavailable)]);

        let existing = scripted_catch_up_after(&["first", "shown"], "first", 1, one_off_failure()).await;

        let unknown = scripted_catch_up_after(&["first", "shown"], "missing", 1, one_off_failure()).await;
        assert_eq!(existing, unknown);
    }

    #[tokio::test]
    async fn a_resume_event_check_that_refuses_the_caller_is_refused() {
        let error = catch_up_after(&["refused", "shown"], "refused", 0).await.unwrap_err();

        assert_eq!(
            (error.status(), error.title()),
            (StatusCode::FORBIDDEN, Some("Forbidden"))
        );
    }

    #[tokio::test]
    async fn a_last_event_id_that_starts_like_a_position_but_is_not_one_is_refused() {
        let app = sse_router(Arc::new(EventBusHandle::default().into()));
        let request = axum::http::Request::builder()
            .uri("/v0/events")
            .header("last-event-id", "position.not-hex")
            .body(axum::body::Body::empty())
            .unwrap();

        let response = tower::ServiceExt::oneshot(app, request).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let problem: serde_json::Value = serde_json::from_slice(&bytes).unwrap();

        assert_eq!(
            (status, &problem["title"]),
            (
                axum::http::StatusCode::BAD_REQUEST,
                &serde_json::json!("Unsupported Position")
            )
        );
    }
}
