use crate::error::IntoApiErrorExt;
use crate::extractors::{JsonBody, PathParams, RequestActor};
use crate::v0::verification::VerificationState;
use crate::API_VERSION;
use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use bc_verification::generic_oid4vc::GenericAuthorizationRequest;
use bc_verification::projections::AuthorizationRequestItem;
use http_api_problem::ApiError;
use hyper::header;
use oid4vp::{dcql::dcql_query::DcqlQuery, token::vp_token_validator::DecodedVpToken};
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

#[derive(Serialize, utoipa::ToSchema)]
struct AuthorizationRequestResponse {
    /// TODO: Replace this generic object schema with schemas for the supported OpenID authorization request types.
    #[schema(value_type = Option<Object>)]
    authorization_request: Option<GenericAuthorizationRequest>,
    form_url_encoded_authorization_request: Option<String>,
    signed_authorization_request_object: Option<String>,
    id_token: Option<String>,
    /// TODO: Replace this generic object schema with a schema for `DecodedVpToken`.
    #[schema(value_type = Option<Object>)]
    vp_token: Option<DecodedVpToken>,
    state: Option<String>,
    validated: bool,
}

impl From<AuthorizationRequestItem> for AuthorizationRequestResponse {
    fn from(authorization_request: AuthorizationRequestItem) -> Self {
        Self {
            authorization_request: authorization_request.authorization_request,
            form_url_encoded_authorization_request: authorization_request.form_url_encoded_authorization_request,
            signed_authorization_request_object: authorization_request.signed_authorization_request_object,
            id_token: authorization_request.id_token,
            vp_token: authorization_request.vp_token,
            state: authorization_request.state,
            validated: authorization_request.validated,
        }
    }
}

/// List authorization requests
#[utoipa::path(
    get,
    path = "/authorization_requests",
    operation_id = "list_authorization_requests",
    tags = ["Authorization Requests"],
    responses(
        (status = 200, description = "Authorization requests", body = [AuthorizationRequestResponse]),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn all_authorization_requests(
    State(state): State<Arc<VerificationState>>,
    RequestActor(actor): RequestActor,
) -> Result<Response, ApiError> {
    let all_authorization_requests = state
        .verification
        .authorization_requests(&state.access(actor))
        .await
        .map_err(IntoApiErrorExt::into_api_error)?
        .into_iter()
        .map(AuthorizationRequestResponse::from)
        .collect::<Vec<_>>();

    Ok((StatusCode::OK, Json(all_authorization_requests)).into_response())
}

/// Get an authorization request
#[utoipa::path(
    get,
    path = "/authorization_requests/{authorization_request_id}",
    operation_id = "get_authorization_request",
    tags = ["Authorization Requests"],
    params(
        ("authorization_request_id" = String, Path, description = "Authorization request ID"),
    ),
    responses(
        (status = 200, description = "Authorization request", body = AuthorizationRequestResponse),
        (status = 400, description = "Invalid path parameter"),
        (status = 404, description = "Authorization request not found"),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn authorization_request(
    State(state): State<Arc<VerificationState>>,
    RequestActor(actor): RequestActor,
    PathParams(authorization_request_id): PathParams<String>,
) -> Result<Response, ApiError> {
    state
        .verification
        .authorization_request(&state.access(actor), &authorization_request_id)
        .await
        .map_err(IntoApiErrorExt::into_api_error)?
        .map(|item| (StatusCode::OK, Json(AuthorizationRequestResponse::from(item))).into_response())
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND))
}

#[derive(Deserialize, Serialize, utoipa::ToSchema)]
pub struct AuthorizationRequestsEndpointRequest {
    /// Optional caller-provided identifier for the authorization request. A random value is generated when omitted.
    pub state: Option<String>,
    /// TODO: Replace this generic object schema with a schema for `DcqlQuery`.
    #[schema(value_type = Option<Object>)]
    pub dcql_query: Option<DcqlQuery>,
}

/// Create an authorization request
///
/// Creates and signs an OpenID authorization request. The returned form-encoded deep link can be opened by a wallet.
#[utoipa::path(
    post,
    path = "/authorization_requests",
    operation_id = "create_authorization_request",
    tags = ["Authorization Requests"],
    request_body = AuthorizationRequestsEndpointRequest,
    responses(
        (
            status = 201,
            description = "Authorization request created",
            headers(("Location", description = "Path of the created authorization request")),
            body = String,
            content_type = "application/x-www-form-urlencoded"
        ),
        (status = 400, description = "Malformed JSON request body"),
        (status = 413, description = "Request body larger than `max_request_body_bytes` (2 MiB by default), or the authorization request or its request object is too large to be kept: an event of it would exceed 64 KiB"),
        (status = 422, description = "Request body does not match the expected schema"),
        (status = 503, description = "A response to the request, or another creation of it, was recorded at the same time; try again"),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn authorization_requests(
    State(verification_state): State<Arc<VerificationState>>,
    RequestActor(actor): RequestActor,
    JsonBody(AuthorizationRequestsEndpointRequest { state, dcql_query }): JsonBody<
        AuthorizationRequestsEndpointRequest,
    >,
) -> Result<Response, ApiError> {
    // Creates the authorization request, signs its request object and answers with the request by reference.
    let created = verification_state
        .verification
        .create_authorization_request(&verification_state.access(actor), state, dcql_query)
        .await
        .map_err(IntoApiErrorExt::into_api_error)?;

    Ok((
        StatusCode::CREATED,
        [
            (
                header::LOCATION,
                // `state` is caller-supplied and lands in a header here. Left raw, a control
                // character in it makes the header value unparsable and axum answers 500.
                format!(
                    "{API_VERSION}/authorization_requests/{}",
                    utf8_percent_encode(&created.state, NON_ALPHANUMERIC)
                )
                .as_str(),
            ),
            (header::CONTENT_TYPE, "application/x-www-form-urlencoded"),
        ],
        created.form_url_encoded_authorization_request,
    )
        .into_response())
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::v0::verification::router;
    use agent_secret_manager::service::Service;
    use axum::{
        body::Body,
        http::{self, Request},
        Router,
    };
    use bc_verification::facade::{Settings, Verification};
    use bc_verification::relying_party::ServicesRelyingParty;
    use bc_verification::services::VerificationServices;
    use bc_verification::test_database::Database;
    use lazy_static::lazy_static;
    use serde_json::json;
    use tower::Service as _;

    /// The verification context on `database`, with the relying party of the test subject, as the application starts
    /// it.
    pub async fn verification(database: &Database) -> Arc<Verification> {
        Arc::new(
            Verification::start(
                database.client(),
                "https://my-domain.example.org",
                Settings {
                    relying_party: Arc::new(ServicesRelyingParty(VerificationServices::default().await)),
                },
            )
            .await
            .unwrap(),
        )
    }

    /// The routes of the verification context on `database`.
    pub async fn verification_app(database: &Database) -> Router {
        router(Arc::new(VerificationState::new(verification(database).await)))
    }

    lazy_static! {
        pub static ref DCQL_QUERY: DcqlQuery = serde_json::from_value(json!({
            "credentials": [
                {
                    "id": "my_credential",
                    "format": "jwt_vc_json",
                    "meta": {
                        "type_values": [[ "https://www.w3.org/2018/credentials/examples/v1#PersonalInformation" ]]
                    },
                    "claims": [
                        {"path": ["credentialSubject", "familyName"]},
                        {"path": ["credentialSubject", "givenName"]},
                        {"path": ["credentialSubject", "email"]},
                        {"path": ["credentialSubject", "birthdate"]},
                    ]
                }
            ]
        }))
        .unwrap();
    }

    pub async fn authorization_requests(app: &mut Router) -> String {
        let request_body = AuthorizationRequestsEndpointRequest {
            state: None,
            dcql_query: Some(DCQL_QUERY.clone()),
        };

        let response = app
            .call(
                Request::builder()
                    .method(http::Method::POST)
                    .uri(format!("{API_VERSION}/authorization_requests"))
                    .header(http::header::CONTENT_TYPE, mime::APPLICATION_JSON.as_ref())
                    .body(Body::from(serde_json::to_vec(&request_body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::CREATED);
        assert_eq!(
            response.headers().get("Content-Type").unwrap(),
            "application/x-www-form-urlencoded"
        );

        let get_request_endpoint = response
            .headers()
            .get(http::header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();

        let state = get_request_endpoint.split('/').next_back().unwrap().to_string();

        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let form_url_encoded_authorization_request: String = String::from_utf8(body.to_vec()).unwrap();
        assert_eq!(form_url_encoded_authorization_request, format!("openid://?client_id=decentralized_identifier%3Adid%3Akey%3Az6MkgE84NCMpMeAx9jK9cf5W4G8gcZ9xuwJvG1e7wNk8KCgt&request_uri=https%3A%2F%2Fmy-domain.example.org%2Frequest%2F{state}"));
        let response = app
            .call(
                Request::builder()
                    .method(http::Method::GET)
                    .uri(get_request_endpoint)
                    .header(http::header::CONTENT_TYPE, mime::APPLICATION_JSON.as_ref())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);

        form_url_encoded_authorization_request
    }

    #[tracing_test::traced_test]
    #[tokio::test]
    async fn test_authorization_requests_endpoint() {
        let database = Database::start().await;
        let mut app = verification_app(&database).await;

        let result = authorization_requests(&mut app).await;
        assert!(!result.is_empty());
    }

    #[tokio::test]
    async fn test_all_authorization_requests_endpoint() {
        let database = Database::start().await;
        let mut app = verification_app(&database).await;

        async fn all_authorization_requests(app: &mut Router) -> Vec<serde_json::Value> {
            let response = app
                .call(
                    Request::builder()
                        .method(http::Method::GET)
                        .uri(format!("{API_VERSION}/authorization_requests"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
            serde_json::from_slice(&body).unwrap()
        }

        assert!(all_authorization_requests(&mut app).await.is_empty());

        let form_url_encoded_authorization_request = authorization_requests(&mut app).await;

        let all = all_authorization_requests(&mut app).await;
        assert_eq!(all.len(), 1);
        assert_eq!(
            all[0]["form_url_encoded_authorization_request"],
            form_url_encoded_authorization_request
        );
        assert_eq!(all[0]["validated"], false);
        assert!(all[0]["vp_token"].is_null());
    }
}
