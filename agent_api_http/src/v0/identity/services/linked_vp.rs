use crate::extractors::JsonBody;
use crate::extractors::PathParams;
use crate::handlers::caller;
use crate::v0::identity::services::linked_domains::no_content;
use crate::v0::identity::IdentityState;
use crate::{error::IntoApiErrorExt, extractors::RequestActor, v0::openapi::PROTOCOL_TAG};
use axum::{
    extract::State,
    response::{IntoResponse, Response},
};
use http_api_problem::ApiError;
use hyper::{header, StatusCode};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

#[derive(Deserialize, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct LinkedVerifiablePresentationsRequest {
    /// Presentation IDs to publish or withdraw.
    #[schema(min_items = 1)]
    pub presentation_ids: Vec<String>,
}

/// Add linked verifiable presentations
///
/// Publishes the given presentations after the presentations, signatures, holders and credential
/// subjects have been validated. Existing IDs and duplicates are no-ops; new IDs retain request
/// order after presentations that were already published.
#[utoipa::path(
    post,
    path = "/add-linked-verifiable-presentations",
    operation_id = "add_linked_verifiable_presentations",
    tags = ["Identity"],
    request_body = LinkedVerifiablePresentationsRequest,
    responses(
        (status = 204, description = "Presentations published"),
        (status = 400, description = "Malformed JSON request body"),
        (status = 401, description = "Authentication required"),
        (status = 403, description = "Operation forbidden"),
        (status = 413, description = "Request body larger than `max_request_body_bytes` (2 MiB by default), or the published presentations, or a DID document with their service entry, are too large to be kept: an event of them would exceed 64 KiB"),
        (status = 422, description = "Empty list, missing presentation, or invalid presentation"),
        (status = 500, description = "The presentations were published, but the DID documents could not be brought in line with them"),
        (status = 503, description = crate::error::AGGREGATE_CONFLICT_RESPONSE),
    )
)]
pub(crate) async fn add_linked_verifiable_presentations(
    State(state): State<Arc<IdentityState>>,
    RequestActor(actor): RequestActor,
    JsonBody(LinkedVerifiablePresentationsRequest { presentation_ids }): JsonBody<LinkedVerifiablePresentationsRequest>,
) -> Result<StatusCode, ApiError> {
    let change = state
        .identity
        .add_linked_verifiable_presentations(&state.access(caller(actor)), presentation_ids)
        .await
        .map_err(IntoApiErrorExt::into_api_error)?;
    no_content(change)
}

/// Remove linked verifiable presentations
///
/// Withdraws the given presentations while preserving all others in their existing order. Unknown
/// IDs and duplicates are no-ops; removing a holder's last presentation removes its DID service.
#[utoipa::path(
    post,
    path = "/remove-linked-verifiable-presentations",
    operation_id = "remove_linked_verifiable_presentations",
    tags = ["Identity"],
    request_body = LinkedVerifiablePresentationsRequest,
    responses(
        (status = 204, description = "Presentations withdrawn"),
        (status = 400, description = "Malformed JSON request body"),
        (status = 401, description = "Authentication required"),
        (status = 403, description = "Operation forbidden"),
        (status = 422, description = "Empty presentation ID list"),
        (status = 500, description = "The presentations were withdrawn, but the DID documents could not be brought in line with them"),
        (status = 503, description = crate::error::AGGREGATE_CONFLICT_RESPONSE),
    )
)]
pub(crate) async fn remove_linked_verifiable_presentations(
    State(state): State<Arc<IdentityState>>,
    RequestActor(actor): RequestActor,
    JsonBody(LinkedVerifiablePresentationsRequest { presentation_ids }): JsonBody<LinkedVerifiablePresentationsRequest>,
) -> Result<StatusCode, ApiError> {
    let change = state
        .identity
        .remove_linked_verifiable_presentations(&state.access(caller(actor)), presentation_ids)
        .await
        .map_err(IntoApiErrorExt::into_api_error)?;
    no_content(change)
}

/// Get a linked verifiable presentation
///
/// Serves a published presentation to anyone resolving its holder's DID document, without
/// authentication, as defined by [Linked Verifiable Presentation](https://identity.foundation/linked-vp/).
/// Presentations that are not published answer `404`.
#[utoipa::path(
    get,
    path = "/linked-verifiable-presentations/{presentation_id}",
    operation_id = "get_linked_verifiable_presentation_by_id",
    tags = ["DID", PROTOCOL_TAG],
    params(
        ("presentation_id" = String, Path, description = "Credential presentation ID"),
    ),
    responses(
        (status = 200, description = "Signed credential presentation", body = String, content_type = "application/jwt"),
        (status = 400, description = "Invalid path parameter"),
        (status = 404, description = "The presentation is not published"),
    )
)]
pub(crate) async fn get_linked_verifiable_presentation_by_id(
    State(state): State<Arc<IdentityState>>,
    PathParams(presentation_id): PathParams<String>,
) -> Result<Response, ApiError> {
    match state
        .identity
        .published_linked_verifiable_presentation(&presentation_id)
        .await
        .map_err(IntoApiErrorExt::into_api_error)?
    {
        Some(presentation) => Ok((
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/jwt")],
            presentation.as_str().to_owned(),
        )
            .into_response()),
        None => Err(ApiError::new(StatusCode::NOT_FOUND)),
    }
}
