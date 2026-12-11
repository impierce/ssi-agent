use crate::{
    error::IntoApiErrorExt,
    extractors::{JsonBody, RequestActor},
    v0::events::EventsState,
};
use axum::{extract::State, http::StatusCode};
use http_api_problem::ApiError;
use serde::{Deserialize, Serialize};
use shared_kernel::authorization::Caller;
use std::sync::Arc;
use utoipa::ToSchema;

/// Request payload for deactivating (pausing) an event publisher.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DeactivateEventPublisher)]
pub struct DeactivateEventPublisherRequest {
    #[serde(deserialize_with = "super::deserialize_non_empty_id")]
    #[schema(pattern = r"^[^\x00]+$")]
    pub id: String,
}

/// Deactivate an Event Publisher
///
/// Temporarily pauses an event publisher and stops its background worker immediately without deleting its configuration.
#[utoipa::path(
    post,
    path = "/deactivate-event-publisher",
    operation_id = "deactivate_event_publisher",
    tag = "Events",
    request_body(
        content = DeactivateEventPublisherRequest,
        example = json!({ "id": "f2202574-9a5b-5ecd-a1a3-df5ca8e87354" })
    ),
    responses(
        (status = 200, description = "Event publisher deactivated", body = String),
        (status = 400, description = "Malformed JSON request body"),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "Event publisher not found"),
        (status = 422, description = "Request body does not match the expected schema"),
        (status = 503, description = crate::v0::events::EVENT_PUBLISHER_UNAVAILABLE_RESPONSE),
    )
)]
pub async fn deactivate_event_publisher(
    State(state): State<Arc<EventsState>>,
    RequestActor(actor): RequestActor,
    JsonBody(payload): JsonBody<DeactivateEventPublisherRequest>,
) -> Result<(StatusCode, String), ApiError> {
    let caller = actor.map_or(Caller::Anonymous, Caller::Actor);

    let id = state
        .event_publishing()?
        .deactivate_event_publisher(&state.access(caller), &payload.id)
        .await
        .map_err(IntoApiErrorExt::into_api_error)?;

    Ok((StatusCode::OK, id))
}
