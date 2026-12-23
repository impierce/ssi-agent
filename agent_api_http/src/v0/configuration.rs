use crate::extractors::QueryParams;
use agent_shared::config::config;
use axum::{
    response::{IntoResponse, Response},
    Json,
};
use serde::Deserialize;
use tracing::debug;
use utoipa::OpenApi;

/// Controls whether the response includes all configuration values or only values explicitly provisioned at startup.
#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ConfigurationQuery {
    pub provisioned: Option<bool>,
}

/// Get application configuration
///
/// Returns the current application configuration. Set `provisioned=true` to return only values
/// explicitly configured at startup; defaults are omitted from that response. Secrets are shown as
/// `<REDACTED>`, and the username, the password and the query values of a URL as `REDACTED`.
// TODO: Replace the generic object schema with a public schema for the application configuration.
#[utoipa::path(
    get,
    path = "/configuration",
    operation_id = "get_application_configuration",
    tags = ["Configuration"],
    params(ConfigurationQuery),
    responses(
        (status = 200, description = "Application configuration", body = Object),
        (status = 400, description = "Invalid query parameter"),
    )
)]
pub async fn configuration(
    QueryParams(ConfigurationQuery { provisioned }): QueryParams<ConfigurationQuery>,
) -> Response {
    debug!(provisioned, "Configuration query");

    if provisioned.unwrap_or(false) {
        Json(config().redacted_provisioned()).into_response()
    } else {
        Json(config().redacted()).into_response()
    }
}

#[derive(OpenApi)]
#[openapi(
    paths(configuration),
    tags(
        (name = "Configuration", description = "Inspect UniCore application configuration."),
    )
)]
pub struct ConfigurationApi;
