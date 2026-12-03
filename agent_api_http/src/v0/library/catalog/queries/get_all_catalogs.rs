use crate::error::IntoApiErrorExt;
use crate::extractors::RequestActor;
use crate::handlers::caller;
use crate::v0::library::catalog::CatalogDto;
use agent_library::queries::list_catalogs;
use agent_library::state::LibraryState;
use axum::{
    extract::State,
    response::{IntoResponse, Response},
    Json,
};
use http::StatusCode;
use http_api_problem::ApiError;
use std::sync::Arc;

/// List all Catalogs
///
/// List all available Catalogs.
#[utoipa::path(
    get,
    path = "/get-all-catalogs",
    operation_id = "get_all_catalogs",
    tags = ["Library", "Catalog"],
    responses(
        (status = 200, description = "All catalogs retrieved successfully", body = [CatalogDto]),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn get_all_catalogs(
    State(state): State<Arc<LibraryState>>,
    RequestActor(actor): RequestActor,
) -> Result<Response, ApiError> {
    let catalogs = list_catalogs(&state, caller(actor))
        .await
        .map_err(IntoApiErrorExt::into_api_error)?;
    let filtered_catalogs: Vec<CatalogDto> = crate::utils::newest_first(catalogs).map(CatalogDto::from).collect();

    Ok((StatusCode::OK, Json(filtered_catalogs)).into_response())
}
