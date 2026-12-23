use crate::error::{type_url, IntoApiErrorExt};
use crate::extractors::{JsonBody, PathParams, RequestActor};
use crate::v0::issuance::state::IssuanceState;
use axum::{
    extract::{Json, State},
    response::{IntoResponse, Response},
};
use bc_issuance::credential::CredentialExpiry;
use bc_issuance::flows::{IssueError, ReissueRequest};
use bc_issuance::queries::ReissuanceItem;
use http_api_problem::ApiError;
use hyper::StatusCode;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

#[derive(Debug, Deserialize, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateCredentialReissuanceRequest {
    pub original_credential_id: String,
    pub credential_configuration_id: String,
    pub credential: serde_json::Value,
    #[serde(default)]
    pub expires_at: Option<CredentialExpiry>,
    pub reason: Option<String>,
    // TODO stronger types
    pub trigger_type: Option<String>,
    pub triggered_by: Option<String>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CreateCredentialReissuanceResponse {
    pub id: String,
    pub original_credential_id: String,
    pub new_credential_id: String,
    pub offer_id: String,
    pub credential_configuration_id: String,
    pub credential_offer: Option<String>,
}

#[utoipa::path(
    post,
    path = "/reissue-credential",
    request_body = CreateCredentialReissuanceRequest,
    operation_id = "reissue_credential",
    tags = ["Issuance"],
    responses(
        (status = 201, description = "Credential reissuance prepared successfully", body = CreateCredentialReissuanceResponse),
        (status = 400, description = "Malformed JSON request body, the original credential has not been issued, or the credential payload or configuration does not fit the original credential"),
        (status = 403, description = "The reissuance policy does not allow this reissuance"),
        (status = 404, description = "Original credential or credential configuration not found"),
        (status = 409, description = "A reissuance of the original credential already exists"),
        (status = 413, description = "Request body larger than `max_request_body_bytes` (2 MiB by default), or the reissuance, the new credential or its offer is too large to be kept: an event of it would exceed 64 KiB (`issuance#reissuance-too-large`, `issuance#credential-too-large`, `issuance#offer-too-large`)"),
        (status = 422, description = "Request body does not match the expected schema"),
        (status = 503, description = crate::error::AGGREGATE_CONFLICT_RESPONSE),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn credential_reissuances(
    State(state): State<Arc<IssuanceState>>,
    RequestActor(actor): RequestActor,
    JsonBody(CreateCredentialReissuanceRequest {
        original_credential_id,
        credential_configuration_id,
        credential,
        expires_at,
        reason,
        trigger_type,
        triggered_by,
    }): JsonBody<CreateCredentialReissuanceRequest>,
) -> Result<Response, ApiError> {
    let response = state
        .issuance
        .reissue_credential(
            &state.access(actor),
            ReissueRequest {
                original_credential_id: original_credential_id.clone(),
                credential_configuration_id,
                credential,
                expires_at,
                reason,
                trigger_type,
                triggered_by,
            },
        )
        .await
        .map_err(|error| match error {
            IssueError::NotFound => ApiError::builder(StatusCode::NOT_FOUND)
                .title("Original Credential Not Found")
                .type_url(type_url("issuance#original-credential-not-found"))
                .message(format!("Original credential `{original_credential_id}` was not found."))
                .finish(),
            IssueError::NoCredentialConfiguration(configuration_id) => ApiError::builder(StatusCode::NOT_FOUND)
                .title("Credential Configuration Not Found")
                .type_url(type_url("issuance#no-credential-configuration-found"))
                .message(format!("Credential configuration `{configuration_id}` was not found."))
                .finish(),
            other => other.into_api_error(),
        })?;

    Ok((
        StatusCode::CREATED,
        Json(CreateCredentialReissuanceResponse {
            id: response.reissuance_id,
            original_credential_id: response.original_credential_id,
            new_credential_id: response.new_credential_id,
            offer_id: response.offer_id,
            credential_configuration_id: response.credential_configuration_id,
            credential_offer: response.credential_offer,
        }),
    )
        .into_response())
}

#[utoipa::path(
    get,
    path = "/list-all-credential-reissuances",
    operation_id = "list_all_credential_reissuances",
    tags = ["Issuance"],
    responses(
        (status = 200, description = "All credential reissuance relations retrieved successfully", body = [ReissuanceItem])
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn all_credential_reissuances(
    State(state): State<Arc<IssuanceState>>,
    RequestActor(actor): RequestActor,
) -> Result<Response, ApiError> {
    let reissuances = state
        .issuance
        .list_reissuances(&state.access(actor))
        .await
        .map_err(IntoApiErrorExt::into_api_error)?;

    Ok((StatusCode::OK, Json(reissuances)).into_response())
}

#[utoipa::path(
    get,
    path = "/get-credential-reissuance/{id}",
    operation_id = "get_credential_reissuance",
    params(("id" = String, Path, description = "Reissuance ID")),
    tags = ["Issuance"],
    responses(
        (status = 200, description = "Credential reissuance relation retrieved successfully", body = ReissuanceItem),
        (status = 404, description = "Credential reissuance relation not found")
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn credential_reissuance(
    State(state): State<Arc<IssuanceState>>,
    RequestActor(actor): RequestActor,
    PathParams(reissuance_id): PathParams<String>,
) -> Result<Response, ApiError> {
    state
        .issuance
        .reissuance(&state.access(actor), &reissuance_id)
        .await
        .map_err(|failure| IssueError::from(failure).into_api_error())?
        .map(|reissuance| (StatusCode::OK, Json(reissuance)).into_response())
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v0::issuance::test_utils::{generate_nonce, initialize, issuance_state_with, TestIssuance};
    use crate::{
        tests::{holder_did, key_proof},
        v0::{
            authorization,
            authorization::authorization_server::token::tests::token,
            issuance::{router, IssuanceState},
        },
        API_VERSION,
    };
    use agent_shared::config::CredentialConfiguration;
    use axum::{
        body::{self, Body},
        http::{self, header, Method, Request},
    };
    use bc_issuance::access::Access;
    use bc_issuance::credential::Status as CredentialStatus;
    use bc_issuance::flows::NewCredential;
    use bc_issuance::templates::SigningAtCreationPolicy;
    use oid4vci::credential_offer::AuthorizationCode;
    use serde_json::{json, Value};
    use serial_test::serial;
    use tower::ServiceExt;

    /// Signs every credential at creation, so that the original credential is issued.
    struct SignsAtCreation;

    #[async_trait::async_trait]
    impl SigningAtCreationPolicy for SignsAtCreation {
        async fn signs_at_creation(&self, _template_id: &str) -> bool {
            true
        }
    }

    /// The issuance context with the `dc+sd-jwt` configuration `sd-jwt-vc` and its template, without a reaction to
    /// template events, and an original credential of it, issued at creation.
    struct Fixture {
        issuance: TestIssuance,
        _library: crate::tests::TestLibrary,
        original_credential_id: String,
    }

    async fn test_state() -> Fixture {
        let issuance = issuance_state_with(|settings| settings.signing_at_creation = Arc::new(SignsAtCreation)).await;
        initialize(&issuance).await;
        let library = test_library_state().await;
        issuance.templates.set(Arc::new((*library.state()).clone()));
        add_sd_jwt_credential_configuration(&issuance).await;
        let original_credential_id = create_original_credential(&issuance).await;
        Fixture {
            issuance,
            _library: library,
            original_credential_id,
        }
    }

    async fn add_sd_jwt_credential_configuration(state: &TestIssuance) {
        let credential_configuration = serde_json::from_value::<CredentialConfiguration>(json!({
            "credential_configuration_id": "sd-jwt-vc",
            "format": "dc+sd-jwt",
            "display": [
                {
                    "name": "SD-JWT VC Credential",
                    "locale": "en"
                }
            ],
            "claims": [
                {
                    "path": ["first_name"],
                    "display": [{ "name": "First Name", "locale": "en" }]
                },
                {
                    "path": ["last_name"],
                    "display": [{ "name": "Last Name", "locale": "en" }]
                },
                {
                    "path": ["dob"],
                    "display": [{ "name": "Date of Birth", "locale": "en" }]
                }
            ]
        }))
        .unwrap();

        state
            .issuance()
            .update_credential_configuration(&Access::internal(), credential_configuration, false)
            .await
            .unwrap();
    }

    /// Creates the original credential, signed at creation, and answers with its ID.
    async fn create_original_credential(state: &TestIssuance) -> String {
        state
            .issuance()
            .create_credential(
                &Access::internal(),
                "sd-jwt-vc",
                "original-offer",
                NewCredential::Unsigned {
                    credential: json!({
                        "first_name": "Ferris",
                        "last_name": "Rustacean",
                        "dob": "2010-01-01"
                    }),
                    expires_at: Some(CredentialExpiry::Never),
                },
            )
            .await
            .unwrap()
            .credential_id
    }

    async fn test_library_state() -> crate::tests::TestLibrary {
        let state = crate::tests::TestLibrary::start().await;
        state
            .library
            .create_template_with_id(
                &bc_library::access::Access::public(),
                "sd-jwt-vc",
                bc_library::facade::NewTemplate {
                    title: "sd-jwt-vc".to_owned(),
                    status: bc_library::values::Status::Published,
                    credential_expiration: Some(bc_library::values::Expiration::Never),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .into_answer();
        state
    }

    async fn post_reissuance(state: &Fixture) -> (StatusCode, Value) {
        let app = router(state.issuance.clone());
        let response = app
            .oneshot(
                Request::builder()
                    .method(http::Method::POST)
                    .uri(format!("{API_VERSION}/reissue-credential"))
                    .header(http::header::CONTENT_TYPE, mime::APPLICATION_JSON.as_ref())
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "originalCredentialId": state.original_credential_id,
                            "credentialConfigurationId": "sd-jwt-vc",
                            "credential": {
                                "first_name": "Ferris",
                                "last_name": "Reissued",
                                "dob": "2010-01-01"
                            },
                            "reason": "data_changed",
                            "triggerType": "manual",
                            "triggeredBy": "unitrust"
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();

        let status = response.status();
        let body = body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (status, serde_json::from_slice(&body).unwrap())
    }

    #[tokio::test]
    async fn test_credential_reissuance_endpoint_prepares_offer_and_relation() {
        let state = test_state().await;

        let (status, body) = post_reissuance(&state).await;

        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(body["originalCredentialId"], state.original_credential_id);
        assert_eq!(body["credentialConfigurationId"], "sd-jwt-vc");
        assert!(body["id"].is_string());
        assert!(body["newCredentialId"].is_string());
        assert!(body["offerId"].is_string());
        assert!(body["credentialOffer"].is_string());

        let reissuance_id = body["id"].as_str().unwrap();
        let new_credential_id = body["newCredentialId"].as_str().unwrap();
        let offer_id = body["offerId"].as_str().unwrap();

        let internal = Access::internal();
        let issuance = state.issuance.issuance();
        let reissuance = issuance.reissuance(&internal, reissuance_id).await.unwrap().unwrap();
        let new_credential = issuance
            .credential(&internal, new_credential_id)
            .await
            .unwrap()
            .unwrap();
        let offer = issuance.offer(&internal, offer_id).await.unwrap().unwrap();

        assert_eq!(reissuance.original_credential_id, state.original_credential_id);
        assert_eq!(reissuance.new_credential_id, new_credential_id);
        assert_eq!(reissuance.offer_id, offer_id);
        assert_eq!(new_credential.data.unwrap().raw["last_name"], json!("Reissued"));
        assert_eq!(offer.credential_ids, vec![new_credential_id.to_string()]);
    }

    #[tokio::test]
    #[serial]
    async fn test_reissued_credential_can_be_issued_through_oid4vci() {
        let state = test_state().await;

        let (status, body) = post_reissuance(&state).await;

        assert_eq!(status, StatusCode::CREATED);
        let offer_id = body["offerId"].as_str().unwrap();
        let new_credential_id = body["newCredentialId"].as_str().unwrap();

        let (mut authorization_app, _authorization_database) =
            authorization::tests::authorization_app(&state.issuance).await;
        let access_token = token(
            &mut authorization_app,
            false,
            (
                Some(AuthorizationCode {
                    issuer_state: Some(offer_id.to_string()),
                    authorization_server: None,
                }),
                None,
            ),
        )
        .await;

        let nonce = generate_nonce(&state.issuance).await;
        let proof = key_proof("did:key", Some(holder_did("did:key").await), &nonce).await;
        let app = router(state.issuance.clone());
        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/openid4vci/credential")
                    .header(header::CONTENT_TYPE, mime::APPLICATION_JSON.as_ref())
                    .header(header::AUTHORIZATION, format!("Bearer {access_token}"))
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "credential_configuration_id": "sd-jwt-vc",
                            "proofs": {
                                "jwt": [proof]
                            }
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/json"
        );

        let body = body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let body: Value = serde_json::from_slice(&body).unwrap();

        assert!(body["credentials"][0]["credential"].is_string());

        let credential = state
            .issuance
            .issuance()
            .credential(&Access::internal(), new_credential_id)
            .await
            .unwrap()
            .unwrap();

        assert_eq!(credential.status, CredentialStatus::Issued);
        assert!(credential.signed.is_some());
    }

    #[tokio::test]
    async fn test_all_credential_reissuances_endpoint_returns_relations() {
        let state = test_state().await;
        let (status, created_body) = post_reissuance(&state).await;
        assert_eq!(status, StatusCode::CREATED);

        let app = router(state.issuance.clone());
        let response = app
            .oneshot(
                Request::builder()
                    .method(http::Method::GET)
                    .uri(format!("{API_VERSION}/list-all-credential-reissuances"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let body: Value = serde_json::from_slice(&body).unwrap();

        assert_eq!(body.as_array().unwrap().len(), 1);
        assert_eq!(body[0]["id"], created_body["id"]);
        assert_eq!(body[0]["original_credential_id"], state.original_credential_id);
    }

    #[tokio::test]
    async fn test_credential_reissuance_endpoint_returns_relation_by_id() {
        let state = test_state().await;
        let (status, created_body) = post_reissuance(&state).await;
        assert_eq!(status, StatusCode::CREATED);

        let reissuance_id = created_body["id"].as_str().unwrap();
        let app = router(state.issuance.clone());
        let response = app
            .oneshot(
                Request::builder()
                    .method(http::Method::GET)
                    .uri(format!("{API_VERSION}/get-credential-reissuance/{reissuance_id}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let body: Value = serde_json::from_slice(&body).unwrap();

        assert_eq!(body["id"], created_body["id"]);
        assert_eq!(body["original_credential_id"], state.original_credential_id);
        assert_eq!(body["new_credential_id"], created_body["newCredentialId"]);
    }

    #[tokio::test]
    async fn test_credential_reissuance_endpoint_returns_not_found_for_unknown_id() {
        let state = test_state().await;
        let app = router(state.issuance.clone());

        let response = app
            .oneshot(
                Request::builder()
                    .method(http::Method::GET)
                    .uri(format!("{API_VERSION}/get-credential-reissuance/unknown-reissuance-id"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn test_reissuance_endpoints_reject_unauthorized_actor() {
        use shared_kernel::authorization::{
            Actor, AuthorizationChecker, AuthorizationError, AuthorizationRequest, Caller,
        };

        struct DenyActor;

        #[async_trait::async_trait]
        impl AuthorizationChecker for DenyActor {
            async fn is_authorized(&self, request: &AuthorizationRequest) -> Result<(), AuthorizationError> {
                assert_eq!(request.caller, Caller::Actor(Actor::user("denied-user")));
                Err(AuthorizationError::Forbidden)
            }
        }

        let state = test_state().await;
        let app = router(Arc::new(IssuanceState {
            issuance: Arc::clone(state.issuance.issuance()),
            authorization_checker: Arc::new(DenyActor),
        }));

        for (method, path, body) in [
            (Method::GET, "/list-all-credential-reissuances", Body::empty()),
            (Method::GET, "/get-credential-reissuance/reissuance-id", Body::empty()),
            (
                Method::POST,
                "/reissue-credential",
                Body::from(
                    json!({
                        "originalCredentialId": state.original_credential_id,
                        "credentialConfigurationId": "sd-jwt-vc",
                        "credential": {},
                        "expiresAt": "never"
                    })
                    .to_string(),
                ),
            ),
        ] {
            let mut request = Request::builder()
                .method(method)
                .uri(format!("{API_VERSION}{path}"))
                .header(header::CONTENT_TYPE, mime::APPLICATION_JSON.as_ref())
                .body(body)
                .unwrap();
            request.extensions_mut().insert(Actor::user("denied-user"));
            let response = app.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
        }

        let internal = Access::internal();
        let issuance = state.issuance.issuance();
        assert!(issuance.list_reissuances(&internal).await.unwrap().is_empty());
        assert_eq!(
            issuance.list_offers(&internal).await.unwrap().len(),
            1,
            "only the offer of the original credential"
        );
    }
    #[test]
    fn reissuance_request_rejects_unsupported_status_action() {
        let error = serde_json::from_value::<CreateCredentialReissuanceRequest>(json!({
            "originalCredentialId": "original", "credentialConfigurationId": "sd-jwt-vc", "credential": {}, "expiresAt": "never", "statusAction": "revoked"
        })).unwrap_err();
        assert!(error.to_string().contains("statusAction"));
    }

    #[test]
    fn reissuance_errors_preserve_existing_api_statuses() {
        use bc_issuance::error::{CredentialError, ReissuanceError};
        use eventsourcingdb::StoreFailure;

        assert_eq!(
            IssueError::Credential(CredentialError::InvalidCredentialPayloadError("invalid".to_owned()))
                .into_api_error()
                .status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            IssueError::Store(StoreFailure::Conflict).into_api_error().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            ReissuanceError::AlreadyExists.into_api_error().status(),
            StatusCode::CONFLICT
        );
        assert_eq!(
            ReissuanceError::TooLarge.into_api_error().status(),
            StatusCode::PAYLOAD_TOO_LARGE
        );
    }
}
