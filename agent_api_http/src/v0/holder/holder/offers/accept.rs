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
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn accept(
    State(state): State<Arc<HolderState>>,
    RequestActor(actor): RequestActor,
    PathParams(received_offer_id): PathParams<String>,
) -> Result<Response, ApiError> {
    // TODO: General note that also applies to other endpoints: currently we are using Application Layer logic in the
    // REST API. This is not ideal and should be changed. The REST API should only be responsible for handling HTTP
    // Requests and Responses.
    // Furthermore, the Application Layer (not implemented yet) should be kept very thin as well. See: https://github.com/impierce/ssi-agent/issues/114

    let received_offer = state
        .holder
        .accept_credential_offer(&access(&state, actor), &received_offer_id)
        .await
        .map_err(into_api_error)?;

    Ok((StatusCode::CREATED, Json(received_offer)).into_response())
}
