use std::sync::Arc;

use crate::error::IntoApiErrorExt;
use crate::extractors::{JsonBody, PathParams, QueryParams, RequestActor};
use crate::handlers::caller;
use crate::v0::identity::IdentityState;
use crate::API_VERSION;
use axum::{
    extract::State,
    response::{IntoResponse, Response},
    Json,
};
use bc_identity::responses::ConnectionDto;
use bc_identity::values::connection::{ConnectionDisplayProperties, PendingChanges, Validation};
use chrono::{DateTime, Utc};
use http_api_problem::ApiError;
use hyper::{header, StatusCode};
use identity_kit::did::Did;
use serde::{Deserialize, Serialize};
use url::Url;

pub mod openapi;

#[derive(Deserialize, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AddConnectionEndpointRequest {
    pub url: String,
}

/// Add a Connection
///
/// Adds a new connection based on the provided url.
#[utoipa::path(
    post,
    path = "/connections",
    request_body = AddConnectionEndpointRequest,
    operation_id = "add_connection",
    tags = ["Connections"],
    responses(
        (status = 201, description = "Connection added successfully", body = ConnectionResponse,
            headers(
                ("Location" = String, description = "URI of the newly created connection")
            )
        ),
        (status = 400, description = "Malformed JSON request body"),
        (status = 413, description = "Request body larger than `max_request_body_bytes` (2 MiB by default), or the connection is too large to be kept, with what the issuer's DIDs link: an event of it would exceed 64 KiB"),
        (status = 502, description = "The credential issuer metadata of the URL could not be fetched"),
        (status = 503, description = crate::error::AGGREGATE_CONFLICT_RESPONSE),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn post_connection(
    State(state): State<Arc<IdentityState>>,
    RequestActor(actor): RequestActor,
    JsonBody(AddConnectionEndpointRequest { url }): JsonBody<AddConnectionEndpointRequest>,
) -> Result<Response, ApiError> {
    let connection_id = bc_identity::Id::generate();

    let url = parse_url(&url)?;
    let connection = state
        .identity
        .add_connection(&state.access(caller(actor)), connection_id.clone(), url)
        .await
        .map_err(IntoApiErrorExt::into_api_error)?;

    Ok((
        StatusCode::CREATED,
        [(header::LOCATION, &format!("{API_VERSION}/connections/{connection_id}"))],
        Json(ConnectionResponse::from(connection)),
    )
        .into_response())
}

/// Filters of `GET /v0/connections`, read from the query string.
#[derive(Deserialize, Serialize, utoipa::IntoParams)]
#[serde(rename_all = "camelCase")]
#[into_params(parameter_in = Query)]
pub struct GetConnectionsEndpointRequest {
    /// Only connections with this URL.
    #[serde(default)]
    #[param(value_type = Option<String>, format = Uri)]
    pub url: Option<Url>,
    /// Only connections that include this DID.
    #[serde(default)]
    #[param(value_type = Option<String>)]
    pub did: Option<Did>,
}

/// List all connections
///
/// List all available connections.
#[utoipa::path(
    get,
    path = "/connections",
    operation_id = "get_all_connections",
    tags = ["Connections"],
    params(GetConnectionsEndpointRequest),
    responses(
        (status = 200, description = "All connections retrieved successfully", body = [ConnectionResponse]),
        (status = 400, description = "Invalid query parameter"),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn get_connections(
    State(state): State<Arc<IdentityState>>,
    RequestActor(actor): RequestActor,
    QueryParams(GetConnectionsEndpointRequest { url, did }): QueryParams<GetConnectionsEndpointRequest>,
) -> Result<Response, ApiError> {
    let connections: Vec<ConnectionResponse> = state
        .identity
        .connections(&state.access(caller(actor)), url.as_ref(), did.as_ref())
        .await
        .map_err(IntoApiErrorExt::into_api_error)?
        .into_iter()
        .map(ConnectionResponse::from)
        .collect();

    Ok((StatusCode::OK, Json(connections)).into_response())
}

/// Get connection by ID
///
/// Retrieve a specific connection by its unique identifier.
#[utoipa::path(
    get,
    path = "/connections/{connection_id}",
    operation_id = "get_connection_by_id",
    params(("connection_id" = String, Path, description = "Connection ID")),
    tags = ["Connections"],
    responses(
        (status = 200, description = "Connection retrieved successfully", body = ConnectionResponse),
        (status = 400, description = "Invalid path parameter"),
        (status = 404, description = "Connection not found"),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn get_connection(
    State(state): State<Arc<IdentityState>>,
    RequestActor(actor): RequestActor,
    PathParams(id): PathParams<String>,
) -> Result<Response, ApiError> {
    state
        .identity
        .connection(&state.access(caller(actor)), &id)
        .await
        .map_err(IntoApiErrorExt::into_api_error)?
        .map(|connection| (StatusCode::OK, Json(ConnectionResponse::from(connection))).into_response())
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND))
}

#[derive(Deserialize, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SyncConnectionRequest {
    id: String,
}

/// Sync connection by ID
///
/// Sync the latest version of a connection by its unique identifier.
#[utoipa::path(
    post,
    path = "/connections/sync-connection",
    request_body = SyncConnectionRequest,
    operation_id = "sync_connection_by_id",
    tags = ["Connections"],
    responses(
        (status = 200, description = "Connection synced"),
        (status = 400, description = "Malformed JSON request body"),
        (status = 404, description = "Connection not found"),
        (status = 413, description = "Request body larger than `max_request_body_bytes` (2 MiB by default), or the connection is too large to be kept, with what the issuer's DIDs link: an event of it would exceed 64 KiB"),
        (status = 502, description = "The credential issuer metadata of the connection could not be fetched"),
        (status = 503, description = crate::error::AGGREGATE_CONFLICT_RESPONSE),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn sync_connection(
    State(state): State<Arc<IdentityState>>,
    RequestActor(actor): RequestActor,
    JsonBody(SyncConnectionRequest { id }): JsonBody<SyncConnectionRequest>,
) -> Result<Response, ApiError> {
    state
        .identity
        .sync_connection(&state.access(caller(actor)), &id)
        .await
        .map_err(IntoApiErrorExt::into_api_error)?;
    Ok(StatusCode::OK.into_response())
}

#[derive(Deserialize, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AcceptConnectionChangesRequest {
    id: String,
}

/// Accept Pending Changes
///
/// Accept pending changes to a connection.
#[utoipa::path(
    post,
    path = "/connections/accept-pending-changes",
    request_body = AcceptConnectionChangesRequest,
    operation_id = "accept_connection_changes",
    tags = ["Connections"],
    responses(
        (status = 200, description = "Pending changes accepted"),
        (status = 400, description = "Malformed JSON request body"),
        (status = 404, description = "Connection not found"),
        (status = 422, description = "Request body does not match the expected schema"),
        (status = 503, description = crate::error::AGGREGATE_CONFLICT_RESPONSE),
    )
)]
pub(crate) async fn accept_connection_changes(
    State(state): State<Arc<IdentityState>>,
    RequestActor(actor): RequestActor,
    JsonBody(AcceptConnectionChangesRequest { id }): JsonBody<AcceptConnectionChangesRequest>,
) -> Result<Response, ApiError> {
    state
        .identity
        .accept_connection_changes(&state.access(caller(actor)), &id)
        .await
        .map_err(IntoApiErrorExt::into_api_error)?;
    Ok(StatusCode::OK.into_response())
}

#[derive(Deserialize, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RemoveConnectionRequest {
    id: String,
}

/// Remove Connection
///
/// Removes a connection by its ID.
#[utoipa::path(
    post,
    path = "/connections/remove-connection",
    request_body = RemoveConnectionRequest,
    operation_id = "remove_connection",
    tags = ["Connections"],
    responses(
        (status = 200, description = "Connection removed"),
        (status = 400, description = "Malformed JSON request body"),
        (status = 404, description = "Connection not found"),
        (status = 422, description = "Request body does not match the expected schema"),
        (status = 503, description = crate::error::AGGREGATE_CONFLICT_RESPONSE),
    )
)]
pub(crate) async fn remove_connection(
    State(state): State<Arc<IdentityState>>,
    RequestActor(actor): RequestActor,
    JsonBody(RemoveConnectionRequest { id }): JsonBody<RemoveConnectionRequest>,
) -> Result<Response, ApiError> {
    state
        .identity
        .remove_connection(&state.access(caller(actor)), &id)
        .await
        .map_err(IntoApiErrorExt::into_api_error)?;
    Ok(StatusCode::OK.into_response())
}

// A connection, as the routes of connections answer it.
#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
#[schema(as = Connection)]
pub struct ConnectionResponse {
    #[serde(rename = "id")]
    pub connection_id: String,
    #[schema(value_type = url::Url)]
    pub url: String,
    #[schema(value_type = Vec<String>)]
    pub dids: Vec<Did>,
    pub validations: Vec<Validation>,
    pub display: Option<ConnectionDisplayProperties>,
    pub pending_changes: Option<PendingChanges>,
    pub first_interacted_at: Option<DateTime<Utc>>,
    pub last_interacted_at: Option<DateTime<Utc>>,
}

impl From<ConnectionDto> for ConnectionResponse {
    fn from(connection: ConnectionDto) -> Self {
        Self {
            connection_id: connection.id,
            url: connection.url,
            dids: connection.dids,
            validations: connection.validations,
            display: connection.display,
            pending_changes: connection.pending_changes,
            first_interacted_at: connection.first_interacted_at,
            last_interacted_at: connection.last_interacted_at,
        }
    }
}

// HELPERS
#[allow(clippy::result_large_err)]
pub fn parse_url(input: &str) -> Result<Url, ApiError> {
    let input = input.trim();
    let with_scheme = match input.strip_prefix("http://") {
        #[cfg(not(feature = "allow-localhost"))]
        Some(rest) => format!("https://{rest}"),
        #[cfg(feature = "allow-localhost")]
        Some(_rest) => input.to_string(),
        None if input.starts_with("https://") => input.to_string(),
        #[cfg(feature = "allow-localhost")]
        None if input.starts_with("localhost") => format!("http://{input}"),
        None => format!("https://{input}"),
    };

    let url = Url::parse(&with_scheme).map_err(|e| {
        ApiError::builder(StatusCode::BAD_REQUEST)
            .message(format!("Invalid issuer URL: {e}"))
            .finish()
    })?;

    #[cfg(not(feature = "allow-localhost"))]
    {
        let host = url.host_str().ok_or_else(|| {
            ApiError::builder(StatusCode::BAD_REQUEST)
                .message("Url missing host".to_string())
                .finish()
        })?;

        if !host.contains('.') {
            return Err(ApiError::builder(StatusCode::BAD_REQUEST)
                .message("Url must contain a top-level domain (e.g. .com, .nl, .eu).".to_string())
                .finish());
        }
    }

    Ok(url)
}

#[cfg(test)]
pub mod tests {
    use super::*;

    use crate::v0::identity::test_identity::TestIdentity;
    use bc_identity::services::IdentityServices;

    #[test]
    #[cfg(not(feature = "allow-localhost"))]
    fn test_parsing_with_http_prefix_upgrades_to_https() {
        let input_string = "http://a-via-lactea.example.com/";
        let parsed = parse_url(input_string).unwrap();

        assert_eq!(parsed, Url::parse("https://a-via-lactea.example.com/").unwrap());
    }

    #[test]
    fn test_parsing_with_no_prefix() {
        let input_string = "a-via-lactea.example.com/";
        let parsed = parse_url(input_string).unwrap();

        assert_eq!(parsed, Url::parse("https://a-via-lactea.example.com/").unwrap());
    }

    #[test]
    fn test_parsing_www() {
        let input_string = "www.a-via-lactea.example.com/";
        let parsed = parse_url(input_string).unwrap();

        assert_eq!(parsed, Url::parse("https://www.a-via-lactea.example.com/").unwrap());
    }

    #[test]
    fn test_parsing_already_https() {
        let input_string = "https://a-via-lactea.example.com/";
        let parsed = parse_url(input_string).unwrap();

        assert_eq!(parsed, Url::parse("https://a-via-lactea.example.com/").unwrap());
    }

    mod endpoints {
        use super::*;
        use axum::{
            body::{to_bytes, Body},
            extract::Request,
            Router,
        };
        use bc_identity::access::Access;
        use serde_json::{json, Value};
        use tower::ServiceExt;
        use wiremock::{
            matchers::{method, path},
            Mock, MockServer, ResponseTemplate,
        };

        const CONNECTION_ID: &str = "connection-1";

        async fn mock_issuer(name: &str) -> MockServer {
            let mock_server = MockServer::start().await;
            mount_metadata(&mock_server, name).await;
            mock_server
        }

        async fn mount_metadata(mock_server: &MockServer, name: &str) {
            mock_server.reset().await;
            Mock::given(method("GET"))
                .and(path("/.well-known/openid-credential-issuer"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "credential_issuer": mock_server.uri(),
                    "credential_endpoint": format!("{}/credentials", mock_server.uri()),
                    "display": [{ "name": name, "locale": "en" }],
                    "credential_configurations_supported": {}
                })))
                .mount(mock_server)
                .await;
        }

        /// Adds a connection through the facade, since `parse_url` only accepts the mock issuer's `http://127.0.0.1`
        /// address with the `allow-localhost` feature. The identity context runs as long as the returned value.
        async fn setup(mock_server: &MockServer) -> (TestIdentity, Router) {
            let identity = TestIdentity::start(IdentityServices::default()).await;
            identity
                .identity
                .add_connection(
                    &Access::internal(),
                    bc_identity::Id::new(CONNECTION_ID).unwrap(),
                    mock_server.uri().parse().unwrap(),
                )
                .await
                .unwrap();

            let app = crate::v0::identity::router(Arc::new(identity.state()));
            (identity, app)
        }

        async fn get(app: &Router, uri: &str) -> (StatusCode, Value) {
            let response = app
                .clone()
                .oneshot(Request::get(uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            let status = response.status();
            let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();

            (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
        }

        async fn post(app: &Router, uri: &str, body: Value) -> StatusCode {
            app.clone()
                .oneshot(
                    Request::post(uri)
                        .header(http::header::CONTENT_TYPE, "application/json")
                        .body(Body::from(body.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status()
        }

        #[tokio::test]
        async fn connections_can_be_listed_and_filtered() {
            let mock_server = mock_issuer("Issuer").await;
            let (_identity, app) = setup(&mock_server).await;
            let url = format!("{}/", mock_server.uri());

            let (status, connections) = get(&app, "/v0/connections").await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(connections.as_array().unwrap().len(), 1);
            assert_eq!(connections[0]["id"], CONNECTION_ID);
            assert_eq!(connections[0]["url"], url.as_str());
            assert_eq!(connections[0]["display"]["name"], "Issuer");

            let query = serde_urlencoded::to_string([("url", &url)]).unwrap();
            let (_, connections) = get(&app, &format!("/v0/connections?{query}")).await;
            assert_eq!(connections.as_array().unwrap().len(), 1);

            let (_, connections) = get(&app, "/v0/connections?url=https%3A%2F%2Fother.example.com%2F").await;
            assert_eq!(connections, json!([]));

            let (_, connections) = get(
                &app,
                "/v0/connections?did=did%3Akey%3Az6MkoTHsgNNrby8JzCNQ1iRLyW5QQ6R8Xuu6AA8igGrMVPUM",
            )
            .await;
            assert_eq!(connections, json!([]));

            let (status, _) = get(&app, "/v0/connections?did=not-a-did").await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
        }

        #[tokio::test]
        async fn a_connection_can_be_retrieved_by_id() {
            let mock_server = mock_issuer("Issuer").await;
            let (_identity, app) = setup(&mock_server).await;

            let (status, connection) = get(&app, &format!("/v0/connections/{CONNECTION_ID}")).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(connection["id"], CONNECTION_ID);

            let (status, _) = get(&app, "/v0/connections/unknown-connection").await;
            assert_eq!(status, StatusCode::NOT_FOUND);
        }

        #[tokio::test]
        async fn synced_changes_are_pending_until_accepted() {
            let mock_server = mock_issuer("Issuer").await;
            let (_identity, app) = setup(&mock_server).await;
            let connection_uri = format!("/v0/connections/{CONNECTION_ID}");

            mount_metadata(&mock_server, "Renamed Issuer").await;
            let status = post(&app, "/v0/connections/sync-connection", json!({ "id": CONNECTION_ID })).await;
            assert_eq!(status, StatusCode::OK);

            let (_, connection) = get(&app, &connection_uri).await;
            assert_eq!(connection["display"]["name"], "Issuer");
            assert_eq!(connection["pending_changes"]["display"]["name"], "Renamed Issuer");

            let status = post(
                &app,
                "/v0/connections/accept-pending-changes",
                json!({ "id": CONNECTION_ID }),
            )
            .await;
            assert_eq!(status, StatusCode::OK);

            let (_, connection) = get(&app, &connection_uri).await;
            assert_eq!(connection["display"]["name"], "Renamed Issuer");
            assert!(connection["pending_changes"].is_null());

            // Without pending changes, accepting is a no-op.
            let status = post(
                &app,
                "/v0/connections/accept-pending-changes",
                json!({ "id": CONNECTION_ID }),
            )
            .await;
            assert_eq!(status, StatusCode::OK);
        }

        #[tokio::test]
        async fn a_removed_connection_is_no_longer_listed() {
            let mock_server = mock_issuer("Issuer").await;
            let (_identity, app) = setup(&mock_server).await;

            let status = post(
                &app,
                "/v0/connections/remove-connection",
                json!({ "id": CONNECTION_ID }),
            )
            .await;
            assert_eq!(status, StatusCode::OK);

            let (status, _) = get(&app, &format!("/v0/connections/{CONNECTION_ID}")).await;
            assert_eq!(status, StatusCode::NOT_FOUND);

            let (_, connections) = get(&app, "/v0/connections").await;
            assert_eq!(connections, json!([]));

            let status = post(
                &app,
                "/v0/connections/remove-connection",
                json!({ "id": CONNECTION_ID }),
            )
            .await;
            assert_eq!(status, StatusCode::NOT_FOUND);
        }

        #[tokio::test]
        async fn commands_on_unknown_connections_return_not_found() {
            let mock_server = mock_issuer("Issuer").await;
            let (_identity, app) = setup(&mock_server).await;

            for uri in [
                "/v0/connections/sync-connection",
                "/v0/connections/accept-pending-changes",
                "/v0/connections/remove-connection",
            ] {
                let status = post(&app, uri, json!({ "id": "unknown-connection" })).await;
                assert_eq!(status, StatusCode::NOT_FOUND, "{uri}");
            }
        }

        #[tokio::test]
        #[cfg(not(feature = "allow-localhost"))]
        async fn adding_a_connection_without_a_top_level_domain_is_rejected() {
            let mock_server = mock_issuer("Issuer").await;
            let (_identity, app) = setup(&mock_server).await;

            let status = post(&app, "/v0/connections", json!({ "url": "a-via-lactea" })).await;

            assert_eq!(status, StatusCode::BAD_REQUEST);
        }

        #[tokio::test]
        #[cfg(feature = "allow-localhost")]
        async fn a_connection_can_be_added() {
            let mock_server = mock_issuer("Issuer").await;
            let (_identity, app) = setup(&mock_server).await;

            let response = app
                .clone()
                .oneshot(
                    Request::post("/v0/connections")
                        .header(http::header::CONTENT_TYPE, "application/json")
                        .body(Body::from(json!({ "url": mock_server.uri() }).to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::CREATED);

            let location = response.headers()[header::LOCATION].to_str().unwrap().to_string();
            let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
            let connection: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(
                location,
                format!("/v0/connections/{}", connection["id"].as_str().unwrap())
            );
            assert_eq!(connection["display"]["name"], "Issuer");

            let (_, connections) = get(&app, "/v0/connections").await;
            assert_eq!(connections.as_array().unwrap().len(), 2);
        }
    }

    #[test]
    #[cfg(not(feature = "allow-localhost"))]
    fn invalid_input_no_tld_fails() {
        let input_string = "a-via-lactea";
        assert!(parse_url(input_string).is_err());
    }

    #[cfg(feature = "allow-localhost")]
    pub mod allow_localhost_tests {
        use super::*;

        #[test]
        fn test_parsing_with_http_prefix_preserves_http() {
            let input_string = "http://a-via-lactea.example.com/";
            let parsed = parse_url(input_string).unwrap();

            assert_eq!(parsed, Url::parse("http://a-via-lactea.example.com/").unwrap());
        }

        #[test]
        fn test_parsing_localhost_defaults_to_http() {
            let input_string = "localhost:8080";
            let parsed = parse_url(input_string).unwrap();
            assert_eq!(parsed, Url::parse("http://localhost:8080/").unwrap());
        }
    }
}
