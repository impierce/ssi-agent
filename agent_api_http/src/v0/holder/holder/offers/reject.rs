use crate::extractors::PathParams;
use crate::extractors::RequestActor;
use crate::v0::holder::{access, into_api_error};
use axum::{
    extract::State,
    response::{IntoResponse, Response},
};
use bc_holder::state::HolderState;
use http_api_problem::ApiError;
use hyper::StatusCode;
use std::sync::Arc;

/// Rejects a credential offer
///
/// Rejects a credential offered to your organization by its ID.
#[utoipa::path(
    post,
    path = "/holder/offers/{offer_id}/reject",
    operation_id = "reject_credential_offer",
    params(("offer_id" = String, Path, description = "Received offer ID")),
    tags = ["Identity", "Holder"],
    responses(
        (status = 204, description = "Credential offer rejected successfully"),
        (status = 400, description = "Invalid path parameter"),
        (status = 404, description = "Credential offer not found"),
        (status = 409, description = "The credential offer has already been accepted or rejected"),
        (status = 503, description = crate::error::AGGREGATE_CONFLICT_RESPONSE),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn reject(
    State(state): State<Arc<HolderState>>,
    RequestActor(actor): RequestActor,
    PathParams(received_offer_id): PathParams<String>,
) -> Result<Response, ApiError> {
    state
        .holder
        .reject_credential_offer(&access(&state, actor), &received_offer_id)
        .await
        .map_err(into_api_error)?;

    Ok(StatusCode::NO_CONTENT.into_response())
}
