pub mod presentation_signed;

use crate::extractors::{JsonBody, PathParams, RequestActor};
use crate::v0::holder::{access, into_api_error};
use axum::{
    extract::State,
    response::{IntoResponse, Response},
    Json,
};
use bc_holder::{state::HolderState, views::Presentation};
use http_api_problem::ApiError;
use hyper::StatusCode;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// List all credential presentations
///
/// Retrieves all credential presentations held by your organisation.
#[utoipa::path(
    get,
    path = "/holder/presentations",
    operation_id = "get_all_holder_presentations",
    tags = ["Identity", "Holder"],
    responses(
        (status = 200, description = "All presentations retrieved successfully", body = [Presentation]),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn get_presentations(
    State(state): State<Arc<HolderState>>,
    RequestActor(actor): RequestActor,
) -> Result<Response, ApiError> {
    let all_presentations = state
        .holder
        .presentations(&access(&state, actor))
        .await
        .map_err(into_api_error)?;

    Ok((StatusCode::OK, Json(all_presentations)).into_response())
}

/// Get credential presentation by ID
///
/// Retrieves a single credential presentation held by your organisation by its ID.
#[utoipa::path(
    get,
    path = "/holder/presentations/{presentation_id}",
    operation_id = "get_holder_presentation_by_id",
    params(("presentation_id" = String, Path, description = "Presentation ID")),
    tags = ["Identity", "Holder"],
    responses(
        (status = 200, description = "Presentation retrieved successfully", body = Presentation),
        (status = 400, description = "Invalid path parameter"),
        (status = 404, description = "Presentation not found"),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn presentation(
    State(state): State<Arc<HolderState>>,
    RequestActor(actor): RequestActor,
    PathParams(presentation_id): PathParams<String>,
) -> Result<Response, ApiError> {
    state
        .holder
        .presentation(&access(&state, actor), &presentation_id)
        .await
        .map_err(into_api_error)?
        .map(|presentation_view| (StatusCode::OK, Json(presentation_view)).into_response())
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND))
}

#[derive(Deserialize, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PresentationsEndpointRequest {
    pub credential_ids: Vec<String>,
}

/// Create a new credential presentation
///
/// Creates and signs a new credential presentation containing the given credentials held by your organisation:
/// credential JWTs in a VCDM 1.1 presentation, `vc+sd-jwt` credentials in a VCDM 2.0 presentation (`vp+jwt`),
/// each with every disclosure it carries.
#[utoipa::path(
    post,
    path = "/holder/presentations",
    operation_id = "create_holder_presentation",
    tags = ["Identity", "Holder"],
    request_body = PresentationsEndpointRequest,
    responses(
        (status = 201, description = "Presentation created successfully", body = Presentation),
        (status = 400, description = "Malformed JSON request body"),
        (status = 404, description = "Credential not found"),
        (status = 422, description = "Request body does not match the expected schema, the credentials mix credential JWTs and `vc+sd-jwt` credentials, or, with the holder on EventSourcingDB, the credentials are too large together to be kept"),
        (status = 503, description = crate::error::AGGREGATE_CONFLICT_RESPONSE),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn post_presentations(
    State(state): State<Arc<HolderState>>,
    RequestActor(actor): RequestActor,
    JsonBody(PresentationsEndpointRequest { credential_ids }): JsonBody<PresentationsEndpointRequest>,
) -> Result<Response, ApiError> {
    let presentation = state
        .holder
        .create_presentation(&access(&state, actor), credential_ids)
        .await
        .map_err(into_api_error)?;

    Ok((StatusCode::CREATED, Json(presentation)).into_response())
}
