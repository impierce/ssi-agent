use crate::extractors::JsonBody;
use crate::handlers::caller;
use crate::v0::identity::{error::documents_not_synchronized, IdentityState};
use crate::{error::IntoApiErrorExt, extractors::RequestActor};
use axum::{extract::State, Json};
use bc_identity::facade::ServiceChange;
use bc_identity::verification::LinkedDomainsVerification;
use bc_identity::web::normalize_origin;
use http_api_problem::ApiError;
use hyper::StatusCode;
use serde::Deserialize;
use std::sync::Arc;
use url::Url;

/// The origins to link or unlink, each either a bare host (`example.org`) or a full origin
/// (`https://example.org`). Independent of the deployment's own DID.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct LinkedDomainsRequest {
    #[schema(example = json!(["example.org", "https://foo.example.org"]))]
    pub origins: Vec<String>,
}

impl LinkedDomainsRequest {
    /// Normalizes and validates every origin, rejecting the whole request if any one of them is not
    /// a usable origin. An empty list is left to the aggregate, which rejects it for both endpoints.
    #[allow(clippy::result_large_err)]
    fn origins(&self) -> Result<Vec<Url>, ApiError> {
        self.origins
            .iter()
            .map(|origin| normalize_origin(origin).map_err(IntoApiErrorExt::into_api_error))
            .collect()
    }
}

/// Link domains
///
/// Publishes a Domain Linkage Credential for each given origin, in addition to any already linked.
/// Linking an origin that is already linked is a no-op.
#[utoipa::path(
    post,
    path = "/add-linked-domains",
    operation_id = "add_linked_domains",
    tags = ["Identity"],
    request_body(content = inline(LinkedDomainsRequest), content_type = "application/json"),
    responses(
        (status = 204, description = "Domains linked"),
        (status = 400, description = "No eligible signing DID, or an invalid origin"),
        (status = 401, description = "Authentication required"),
        (status = 403, description = "Operation forbidden"),
        (status = 413, description = "Request body larger than `max_request_body_bytes` (2 MiB by default), or the Domain Linkage Credentials of the linked domains, or a DID document with their service entry, are too large to be kept: an event of them would exceed 64 KiB"),
        (status = 422, description = "Request body does not match the expected schema"),
        (status = 500, description = "The domains were linked, but the DID documents could not be brought in line with them"),
        (status = 503, description = crate::error::AGGREGATE_CONFLICT_RESPONSE),
    )
)]
pub(crate) async fn add_linked_domains(
    State(state): State<Arc<IdentityState>>,
    RequestActor(actor): RequestActor,
    JsonBody(request): JsonBody<LinkedDomainsRequest>,
) -> Result<StatusCode, ApiError> {
    let origins = request.origins()?;

    let change = state
        .identity
        .add_linked_domains(&state.access(caller(actor)), origins)
        .await
        .map_err(IntoApiErrorExt::into_api_error)?;
    no_content(change)
}

/// Unlink domains
///
/// Withdraws the Domain Linkage Credentials for each given origin. Unlinking an origin that is not
/// linked is a no-op, and unlinking the last remaining origin removes the service entirely.
#[utoipa::path(
    post,
    path = "/remove-linked-domains",
    operation_id = "remove_linked_domains",
    tags = ["Identity"],
    request_body(content = inline(LinkedDomainsRequest), content_type = "application/json"),
    responses(
        (status = 204, description = "Domains unlinked"),
        (status = 400, description = "An invalid origin"),
        (status = 401, description = "Authentication required"),
        (status = 403, description = "Operation forbidden"),
        (status = 413, description = "Request body larger than `max_request_body_bytes` (2 MiB by default)"),
        (status = 422, description = "Request body does not match the expected schema"),
        (status = 500, description = "The domains were unlinked, but the DID documents could not be brought in line with them"),
        (status = 503, description = crate::error::AGGREGATE_CONFLICT_RESPONSE),
    )
)]
pub(crate) async fn remove_linked_domains(
    State(state): State<Arc<IdentityState>>,
    RequestActor(actor): RequestActor,
    JsonBody(request): JsonBody<LinkedDomainsRequest>,
) -> Result<StatusCode, ApiError> {
    let origins = request.origins()?;

    let change = state
        .identity
        .remove_linked_domains(&state.access(caller(actor)), origins)
        .await
        .map_err(IntoApiErrorExt::into_api_error)?;
    no_content(change)
}

/// Verify linked domains
///
/// Checks every linked domain the way an external verifier would: resolves each origin's published
/// DID configuration over the network and validates it, alongside a freshly resolved `CNAME` lookup
/// showing whether the domain points at this deployment.
#[utoipa::path(
    get,
    path = "/verify-linked-domains",
    operation_id = "verify_linked_domains",
    tags = ["Identity"],
    responses(
        (status = 200, description = "Verification result per linked domain", body = LinkedDomainsVerification),
        (status = 401, description = "Authentication required"),
        (status = 403, description = "Operation forbidden"),
    )
)]
pub(crate) async fn verify_linked_domains(
    State(state): State<Arc<IdentityState>>,
    RequestActor(actor): RequestActor,
) -> Result<Json<LinkedDomainsVerification>, ApiError> {
    state
        .identity
        .verify_linked_domains(&state.access(caller(actor)))
        .await
        .map(Json)
        .map_err(IntoApiErrorExt::into_api_error)
}

/// `204`, or the answer to a change whose documents could not be brought in line with it.
#[allow(clippy::result_large_err)]
pub(crate) fn no_content(change: ServiceChange) -> Result<StatusCode, ApiError> {
    match change.documents_not_synchronized {
        None => Ok(StatusCode::NO_CONTENT),
        Some(error) => Err(documents_not_synchronized(error)),
    }
}
