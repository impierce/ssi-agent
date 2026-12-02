use crate::{
    extractors::RequestActor,
    v0::events::{queries::get_event_publisher_by_id::EventPublisherDto, EventsState},
};
use axum::{extract::State, Json};
use http_api_problem::ApiError;
use serde::{Deserialize, Serialize};
use shared_kernel::authorization::Caller;
use std::sync::Arc;
use utoipa::ToSchema;

/// List of configured event publishers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[schema(as = EventPublisherList)]
pub struct EventPublisherListDto(pub Vec<EventPublisherDto>);

/// List all Event Publishers
///
/// Retrieves all configured event publishers, with HTTP header values redacted.
#[utoipa::path(
    get,
    path = "/get-event-publisher-list",
    operation_id = "get_event_publisher_list",
    tag = "Events",
    responses(
        (status = 200, description = "Event publisher list retrieved successfully", body = EventPublisherListDto),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Forbidden")
    )
)]
pub async fn get_event_publisher_list(
    State(state): State<Arc<EventsState>>,
    RequestActor(actor): RequestActor,
) -> Result<Json<EventPublisherListDto>, ApiError> {
    let access = state.access(actor.map_or(Caller::Anonymous, Caller::Actor));
    let items = state
        .event_publishing()?
        .event_publishers(&access)
        .await
        .map_err(crate::error::IntoApiErrorExt::into_api_error)?;

    Ok(Json(EventPublisherListDto(
        items
            .into_iter()
            .map(EventPublisherDto::try_from)
            .collect::<Result<_, _>>()?,
    )))
}
