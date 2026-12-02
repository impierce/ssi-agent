use crate::error::IntoApiErrorExt;
use crate::v0::issuance::state::IssuanceState;
use crate::v0::openapi::PROTOCOL_TAG;
use axum::{
    extract::{Path, State},
    response::{IntoResponse as _, Response},
    Json,
};
use http_api_problem::ApiError;
use hyper::StatusCode;
use oid4vci::credential_offer::CredentialOfferParameters;
use std::sync::Arc;

/// Get a credential offer
///
/// Returns the credential offer referenced by a `credential_offer_uri`, as defined by
/// [OpenID4VCI](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#name-sending-credential-offer-by-).
#[utoipa::path(
    get,
    path = "/openid4vci/credential-offer/{offer_id}",
    operation_id = "openid4vci_credential_offer",
    tags = ["OpenID4VCI", PROTOCOL_TAG],
    params(
        ("offer_id" = String, Path, description = "Credential offer ID"),
    ),
    responses(
        (status = 200, description = "Credential offer", body = CredentialOfferParameters),
        (status = 404, description = "The credential offer does not exist or cannot be resolved"),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn credential_offer_uri(
    State(state): State<Arc<IssuanceState>>,
    Path(offer_id): Path<String>,
) -> Result<Response, ApiError> {
    state
        .issuance
        .credential_offer(&offer_id)
        .await
        .map_err(IntoApiErrorExt::into_api_error)?
        .map(|credential_offer_parameters| (StatusCode::OK, Json(credential_offer_parameters)).into_response())
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND))
}
