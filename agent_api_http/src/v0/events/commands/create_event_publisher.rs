use crate::{
    error::IntoApiErrorExt,
    extractors::{JsonBody, RequestActor},
    v0::events::{config::EventPublisherConfigDto, queries::get_event_publisher_by_id::EventPublisherDto, EventsState},
};
use axum::{extract::State, http::StatusCode, Json};
use bc_event_publishing::domain::event_publisher::config::EventPublisherFilter;
use bc_event_publishing::facade::NewPublisher;
use http_api_problem::ApiError;
use serde::{Deserialize, Serialize};
use serde_with::skip_serializing_none;
use shared_kernel::authorization::Caller;
use std::sync::Arc;
use utoipa::ToSchema;

const fn default_enabled() -> bool {
    true
}

/// Request payload for creating a runtime event publisher.
#[skip_serializing_none]
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = CreateEventPublisher)]
pub struct CreateEventPublisherRequest {
    /// Human-readable display name for this event publisher.
    #[schema(min_length = 1)]
    pub name: String,
    /// Optional operator description.
    #[serde(default)]
    pub description: Option<String>,
    /// Whether the event publisher should start dispatching events immediately (defaults to `true`).
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    /// Event subscription filter matching `/v0/events` query parameters (`types`).
    pub filter: EventPublisherFilter,
    /// Transport-specific publisher configuration (`http` or `nats`).
    pub config: EventPublisherConfigDto,
}

/// Create an Event Publisher
///
/// Registers a new runtime event publisher (HTTP webhook or NATS publisher). When `enabled` is
/// `true` (the default), the publisher starts receiving and forwarding matching CloudEvents immediately.
#[utoipa::path(
    post,
    path = "/create-event-publisher",
    operation_id = "create_event_publisher",
    tag = "Events",
    request_body(
        content = CreateEventPublisherRequest,
        example = json!({
            "name": "Production Issuance Webhook",
            "description": "Forwards issuance CloudEvents to the billing service",
            "enabled": true,
            "filter": {
                "types": [
                    "com.impierce.unicore.issuance.credential.offered",
                    "com.impierce.unicore.issuance.credential.issued"
                ]
            },
            "config": {
                "publisherType": "http",
                "targetUrl": "https://billing.example.org/webhooks/unicore",
                "headers": {
                    "Authorization": "Bearer secret-webhook-token"
                }
            }
        })
    ),
    responses(
        (status = 200, description = "Event publisher created successfully", body = EventPublisherDto),
        (status = 400, description = "Malformed JSON request body"),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Forbidden"),
        (status = 413, description = "Request body larger than `max_request_body_bytes` (2 MiB by default), or the event publisher is too large to be kept, such as with many or long header values: an event of it would exceed 64 KiB"),
        (status = 422, description = "Request body does not match the expected schema, or invalid event publisher configuration or event types"),
        (status = 503, description = crate::v0::events::EVENT_PUBLISHER_UNAVAILABLE_RESPONSE),
    )
)]
pub async fn create_event_publisher(
    State(state): State<Arc<EventsState>>,
    RequestActor(actor): RequestActor,
    JsonBody(payload): JsonBody<CreateEventPublisherRequest>,
) -> Result<(StatusCode, Json<EventPublisherDto>), ApiError> {
    let access = state.access(actor.map_or(Caller::Anonymous, Caller::Actor));
    let created = state
        .event_publishing()?
        .create_event_publisher(
            &access,
            NewPublisher {
                name: payload.name,
                description: payload.description,
                enabled: payload.enabled,
                filter: payload.filter,
                config: payload.config.into(),
            },
        )
        .await
        .map_err(IntoApiErrorExt::into_api_error)?;

    Ok((StatusCode::OK, Json(EventPublisherDto::try_from(created)?)))
}
