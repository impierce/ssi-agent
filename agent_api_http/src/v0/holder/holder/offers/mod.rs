pub mod accept;
pub mod reject;

use crate::extractors::PathParams;
use crate::extractors::RequestActor;
use crate::v0::holder::{access, into_api_error};
use agent_holder::{offer::aggregate::Offer, state::HolderState};
use axum::{
    extract::State,
    response::{IntoResponse, Response},
    Json,
};
use http_api_problem::ApiError;
use hyper::StatusCode;
use std::sync::Arc;

/// List all offers
///
/// Retrieves all offers received by your organisation.
#[utoipa::path(
    get,
    path = "/holder/offers",
    operation_id = "get_all_holder_credential_offers",
    tags = ["Identity", "Holder"],
    responses(
        (status = 200, description = "All offers retrieved successfully", body = [Offer]),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn offers(
    State(state): State<Arc<HolderState>>,
    RequestActor(actor): RequestActor,
) -> Result<Response, ApiError> {
    let all_received_offers = state
        .holder
        .received_offers(&access(&state, actor))
        .await
        .map_err(into_api_error)?;

    Ok((StatusCode::OK, Json(all_received_offers)).into_response())
}

/// Get offer by ID
///
/// Retrieves an offer received by your organisation by its ID.
#[utoipa::path(
    get,
    path = "/holder/offers/{offer_id}",
    operation_id = "get_holder_offer_by_id",
    params(("offer_id" = String, Path, description = "Received offer ID")),
    tags = ["Identity", "Holder"],
    responses(
        (status = 200, description = "Offer retrieved successfully", body = Offer),
        (status = 400, description = "Invalid path parameter"),
        (status = 404, description = "Offer not found"),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn offer(
    State(state): State<Arc<HolderState>>,
    RequestActor(actor): RequestActor,
    PathParams(received_offer_id): PathParams<String>,
) -> Result<Response, ApiError> {
    state
        .holder
        .received_offer(&access(&state, actor), &received_offer_id)
        .await
        .map_err(into_api_error)?
        .map(|received_offer_view| (StatusCode::OK, Json(received_offer_view)).into_response())
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND))
}
