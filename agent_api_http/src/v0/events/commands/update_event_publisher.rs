use crate::{
    error::IntoApiErrorExt,
    extractors::{JsonBody, RequestActor},
    v0::events::{config::EventPublisherConfigDto, queries::get_event_publisher_by_id::EventPublisherDto, EventsState},
};
use axum::{extract::State, http::StatusCode, Json};
use bc_event_publishing::domain::event_publisher::config::EventPublisherFilter;
use bc_event_publishing::facade::PublisherChanges;
use http_api_problem::ApiError;
use serde::{Deserialize, Serialize};
use serde_with::skip_serializing_none;
use shared_kernel::authorization::Caller;
use std::sync::Arc;
use utoipa::ToSchema;

/// Request payload for updating an existing runtime event publisher.
#[skip_serializing_none]
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = UpdateEventPublisher)]
pub struct UpdateEventPublisherRequest {
    #[serde(deserialize_with = "super::deserialize_non_empty_id")]
    #[schema(pattern = r"^[^\x00]+$")]
    pub id: String,
    #[serde(default)]
    #[schema(min_length = 1)]
    pub name: Option<String>,
    #[serde(default, with = "::serde_with::rust::double_option")]
    #[schema(value_type = Option<String>)]
    pub description: Option<Option<String>>,
    #[serde(default)]
    pub filter: Option<EventPublisherFilter>,
    #[serde(default)]
    pub config: Option<EventPublisherConfigDto>,
}

/// Update an Event Publisher
///
/// Updates the name, description, event subscription filter, or transport configuration of an existing
/// event publisher. If the publisher is currently active and its filter or transport configuration
/// changes, its background worker is replaced immediately.
#[utoipa::path(
    post,
    path = "/update-event-publisher",
    operation_id = "update_event_publisher",
    tag = "Events",
    request_body(
        content = UpdateEventPublisherRequest,
        example = json!({
            "id": "f2202574-9a5b-5ecd-a1a3-df5ca8e87354",
            "name": "Production Issuance Webhook",
            "description": "Updated target URL and event filter",
            "filter": {
                "types": [
                    "com.impierce.unicore.issuance.*"
                ]
            },
            "config": {
                "publisherType": "http",
                "targetUrl": "https://billing.example.org/v2/webhooks/unicore",
                "headers": {
                    "Authorization": "****"
                }
            }
        })
    ),
    responses(
        (status = 200, description = "Event publisher updated successfully", body = EventPublisherDto),
        (status = 400, description = "Malformed JSON request body"),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "Event publisher not found"),
        (status = 413, description = "Request body larger than `max_request_body_bytes` (2 MiB by default), or the event publisher is too large to be kept, such as with many or long header values: an event of it would exceed 64 KiB"),
        (status = 422, description = "Request body does not match the expected schema, or invalid event publisher configuration or event types"),
        (status = 503, description = crate::v0::events::EVENT_PUBLISHER_UNAVAILABLE_RESPONSE),
    )
)]
pub async fn update_event_publisher(
    State(state): State<Arc<EventsState>>,
    RequestActor(actor): RequestActor,
    JsonBody(payload): JsonBody<UpdateEventPublisherRequest>,
) -> Result<(StatusCode, Json<EventPublisherDto>), ApiError> {
    let access = state.access(actor.map_or(Caller::Anonymous, Caller::Actor));
    let updated = state
        .event_publishing()?
        .update_event_publisher(
            &access,
            &payload.id,
            PublisherChanges {
                name: payload.name,
                description: payload.description,
                filter: payload.filter,
                config: payload.config.map(Into::into),
            },
        )
        .await
        .map_err(IntoApiErrorExt::into_api_error)?;

    Ok((StatusCode::OK, Json(EventPublisherDto::try_from(updated)?)))
}
