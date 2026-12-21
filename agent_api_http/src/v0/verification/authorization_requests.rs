use crate::error::IntoApiErrorExt;
use crate::extractors::{JsonBody, PathParams, RequestActor};
use crate::{
    handlers::{caller, command_handler, internal_command_handler, internal_query_handler, query_handler},
    API_VERSION,
};
use agent_shared::{generate_random_string, handlers::public_query_handler};
use agent_verification::{
    authorization_request::{
        aggregate::AuthorizationRequest, command::AuthorizationRequestCommand, views::AuthorizationRequestView,
    },
    generic_oid4vc::GenericAuthorizationRequest,
    state::VerificationState,
};
use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use http_api_problem::ApiError;
use hyper::header;
use oid4vp::{dcql::dcql_query::DcqlQuery, token::vp_token_validator::DecodedVpToken};
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use serde::{Deserialize, Serialize};
use shared_kernel::authorization::{FilteredRead, QueryOperation, ReadDecision, ReadRequest};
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

impl From<AuthorizationRequest> for AuthorizationRequestResponse {
    fn from(authorization_request: AuthorizationRequest) -> Self {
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
///
/// Lists only the authorization requests the caller may get one by one.
#[utoipa::path(
    get,
    path = "/authorization_requests",
    operation_id = "list_authorization_requests",
    tags = ["Authorization Requests"],
    responses(
        (status = 200, description = "Authorization requests", body = [AuthorizationRequestResponse]),
        (status = 503, description = "Which authorization requests the caller may get could not be decided: `Authorization Unavailable`"),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn all_authorization_requests(
    State(state): State<Arc<VerificationState>>,
    RequestActor(actor): RequestActor,
) -> Result<Response, ApiError> {
    let Some(all_authorization_requests_view) = query_handler(
        state.authorization_checker.clone(),
        actor.clone(),
        "all_authorization_requests",
        None,
        &state.query.all_authorization_requests,
    )
    .await?
    else {
        return Ok((StatusCode::OK, Json(Vec::<AuthorizationRequestResponse>::new())).into_response());
    };

    // Keyed by the request's ID, which is also its `state`.
    let authorization_requests: Vec<(String, AuthorizationRequestView)> = all_authorization_requests_view
        .authorization_requests
        .into_iter()
        .rev()
        .collect();
    let mut reads: Vec<FilteredRead> = authorization_requests
        .iter()
        .map(|(authorization_request_id, _)| FilteredRead::new(authorization_request_read(authorization_request_id)))
        .collect();
    state
        .authorization_checker
        .filter_reads(&caller(actor), &mut reads)
        .await
        .map_err(IntoApiErrorExt::into_api_error)?;
    let decisions: Vec<ReadDecision> = reads.into_iter().map(|read| read.decision).collect();
    let readable: Vec<AuthorizationRequestResponse> = authorization_requests
        .into_iter()
        .zip(decisions)
        .filter(|(_, decision)| matches!(decision, ReadDecision::Allowed(_)))
        .map(|((_, authorization_request), _)| AuthorizationRequestResponse::from(authorization_request))
        .collect();

    Ok((StatusCode::OK, Json(readable)).into_response())
}

/// Getting the authorization request with the ID `authorization_request_id`.
fn authorization_request_read(authorization_request_id: &str) -> ReadRequest<'_> {
    ReadRequest {
        operation_name: AuthorizationRequestView::OPERATION_NAME,
        resource_id: authorization_request_id,
    }
}

/// Get an authorization request
///
/// An authorization request hidden from the caller answers exactly like one that does not exist.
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
        (status = 503, description = "Whether the caller may get the authorization request could not be decided: `Authorization Unavailable`"),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn authorization_request(
    State(state): State<Arc<VerificationState>>,
    RequestActor(actor): RequestActor,
    PathParams(authorization_request_id): PathParams<String>,
) -> Result<Response, ApiError> {
    // Decided before loading, so a caller who may not get authorization requests can't tell missing ones from others.
    let decision = state
        .authorization_checker
        .authorize_read(&caller(actor), authorization_request_read(&authorization_request_id))
        .await
        .map_err(IntoApiErrorExt::into_api_error)?;
    let ReadDecision::Allowed(_) = decision else {
        return Err(ApiError::new(StatusCode::NOT_FOUND));
    };

    public_query_handler(&authorization_request_id, &state.query.authorization_request)
        .await
        .map_err(IntoApiErrorExt::into_api_error)?
        .map(|authorization_request_view| {
            (
                StatusCode::OK,
                Json(AuthorizationRequestResponse::from(authorization_request_view)),
            )
                .into_response()
        })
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
        (status = 422, description = "Request body does not match the expected schema"),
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
    let state = state.unwrap_or(generate_random_string());
    let nonce = generate_random_string();

    let command = AuthorizationRequestCommand::CreateAuthorizationRequest {
        nonce: nonce.clone(),
        state: state.clone(),
        dcql_query: dcql_query.clone(),
        alternative_response_mode: None,
    };

    // Create the authorization request.
    command_handler(
        verification_state.authorization_checker.clone(),
        actor.clone(),
        &state,
        &verification_state.command.authorization_request,
        command,
    )
    .await?;

    // Sign the authorization request object.
    internal_command_handler(
        verification_state.authorization_checker.clone(),
        &state,
        &verification_state.command.authorization_request,
        AuthorizationRequestCommand::SignAuthorizationRequestObject,
    )
    .await?;

    // Return the authorization_request.
    internal_query_handler(
        verification_state.authorization_checker.clone(),
        &state,
        Some(&state),
        &verification_state.query.authorization_request,
    )
    .await?
    .and_then(|authorization_request_view| authorization_request_view.form_url_encoded_authorization_request)
    .map(|form_url_encoded_authorization_request| {
        (
            StatusCode::CREATED,
            [
                (
                    header::LOCATION,
                    // `state` is caller-supplied and lands in a header here. Left raw, a control
                    // character in it makes the header value unparsable and axum answers 500.
                    format!(
                        "{API_VERSION}/authorization_requests/{}",
                        utf8_percent_encode(&state, NON_ALPHANUMERIC)
                    )
                    .as_str(),
                ),
                (header::CONTENT_TYPE, "application/x-www-form-urlencoded"),
            ],
            form_url_encoded_authorization_request,
        )
            .into_response()
    })
    .ok_or_else(|| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR))
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::v0::verification::router;
    use agent_secret_manager::service::Service;
    use agent_store::in_memory::InMemory;
    use agent_verification::services::VerificationServices;
    use agent_verification::verification_state;
    use axum::{
        body::Body,
        http::{self, Request},
        Router,
    };
    use lazy_static::lazy_static;
    use serde_json::json;
    use shared_kernel::{
        async_trait,
        authorization::{AuthorizationChecker, AuthorizationError, AuthorizationRequest as AccessRequest, Caller},
    };
    use tower::Service as _;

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
        let verification_state =
            Arc::new(verification_state(&InMemory, VerificationServices::default().await, &Default::default()).await);
        let mut app = router(verification_state);

        let result = authorization_requests(&mut app).await;
        assert!(!result.is_empty());
    }

    #[tokio::test]
    async fn test_all_authorization_requests_endpoint() {
        let verification_state =
            Arc::new(verification_state(&InMemory, VerificationServices::default().await, &Default::default()).await);
        let mut app = router(verification_state);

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

    const HIDDEN_STATE: &str = "hidden-state";
    const VISIBLE_STATE: &str = "visible-state";

    /// Allows every request and hides the authorization request [`HIDDEN_STATE`], as an extension may.
    struct HidingOne;

    #[async_trait]
    impl AuthorizationChecker for HidingOne {
        async fn is_authorized(&self, _request: &AccessRequest) -> Result<(), AuthorizationError> {
            Ok(())
        }

        async fn authorize_read(
            &self,
            _caller: &Caller,
            read: ReadRequest<'_>,
        ) -> Result<ReadDecision, AuthorizationError> {
            Ok(if read.resource_id == HIDDEN_STATE {
                ReadDecision::Hidden
            } else {
                ReadDecision::Allowed(None)
            })
        }

        async fn filter_reads(
            &self,
            _caller: &Caller,
            reads: &mut [FilteredRead<'_>],
        ) -> Result<(), AuthorizationError> {
            for read in reads.iter_mut().filter(|read| read.read.resource_id == HIDDEN_STATE) {
                read.decision = ReadDecision::Hidden;
            }
            Ok(())
        }
    }

    /// The router over authorization requests [`HIDDEN_STATE`] and [`VISIBLE_STATE`], read through [`HidingOne`].
    async fn app_with_a_hidden_request() -> Router {
        let mut verification_state =
            verification_state(&InMemory, VerificationServices::default().await, &Default::default()).await;
        verification_state.authorization_checker = Arc::new(HidingOne);
        let mut app = router(Arc::new(verification_state));
        for state in [HIDDEN_STATE, VISIBLE_STATE] {
            let request_body = AuthorizationRequestsEndpointRequest {
                state: Some(state.to_string()),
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
        }
        app
    }

    async fn get(app: &mut Router, uri: String) -> (StatusCode, Vec<u8>) {
        let response = app
            .call(
                Request::builder()
                    .method(http::Method::GET)
                    .uri(uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (status, body.to_vec())
    }

    #[tokio::test]
    async fn a_hidden_authorization_request_answers_like_a_missing_one() {
        let mut app = app_with_a_hidden_request().await;

        let hidden = get(&mut app, format!("{API_VERSION}/authorization_requests/{HIDDEN_STATE}")).await;

        let missing = get(&mut app, format!("{API_VERSION}/authorization_requests/missing-state")).await;
        assert_eq!(hidden, missing);
    }

    #[tokio::test]
    async fn the_list_holds_only_authorization_requests_the_caller_may_get() {
        let mut app = app_with_a_hidden_request().await;

        let (_, body) = get(&mut app, format!("{API_VERSION}/authorization_requests")).await;

        let deep_links: Vec<serde_json::Value> = serde_json::from_slice::<Vec<serde_json::Value>>(&body)
            .unwrap()
            .into_iter()
            .map(|authorization_request| authorization_request["form_url_encoded_authorization_request"].clone())
            .collect();
        assert_eq!(
            deep_links,
            [json!(format!("openid://?client_id=decentralized_identifier%3Adid%3Akey%3Az6MkgE84NCMpMeAx9jK9cf5W4G8gcZ9xuwJvG1e7wNk8KCgt&request_uri=https%3A%2F%2Fmy-domain.example.org%2Frequest%2F{VISIBLE_STATE}"))]
        );
    }
}
