use crate::extractors::PathParams;
use crate::extractors::RequestActor;
use crate::v0::holder::{access, into_api_error};
use axum::{
    extract::State,
    response::{IntoResponse, Response},
    Json,
};
use bc_holder::{state::HolderState, views::Offer};
use http_api_problem::ApiError;
use hyper::StatusCode;
use std::sync::Arc;

/// Accept a credential offer
///
/// Accepts a credential offered to your organization by its ID.
#[utoipa::path(
    post,
    path = "/holder/offers/{offer_id}/accept",
    operation_id = "accept_credential_offer",
    params(("offer_id" = String, Path, description = "Received offer ID")),
    tags = ["Identity", "Holder"],
    responses(
        (status = 201, description = "Credential offer accepted successfully", body = Offer),
        (status = 400, description = "Invalid path parameter"),
        (status = 404, description = "Credential offer not found"),
        (status = 409, description = "The credential offer is not in a state that allows accepting it"),
        (status = 422, description = "The credential offer cannot be processed, e.g. it carries no pre-authorized code"),
        (status = 501, description = "The credential issuer requires a flow UniCore does not support yet, or sent a credential format other than a credential JWT or `vc+sd-jwt`"),
        (status = 502, description = "The credential issuer or its authorization server could not be reached, the `vc+sd-jwt` credential it sent does not verify, or, with the holder on EventSourcingDB, the credential it sent is too large to be kept"),
        (status = 503, description = crate::error::AGGREGATE_CONFLICT_RESPONSE),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn accept(
    State(state): State<Arc<HolderState>>,
    RequestActor(actor): RequestActor,
    PathParams(received_offer_id): PathParams<String>,
) -> Result<Response, ApiError> {
    let received_offer = state
        .holder
        .accept_credential_offer(&access(&state, actor), &received_offer_id)
        .await
        .map_err(into_api_error)?;

    Ok((StatusCode::CREATED, Json(received_offer)).into_response())
}
