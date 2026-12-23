use crate::error::IntoApiErrorExt;
use crate::extractors::{JsonBody, RequestActor};
use crate::v0::issuance::state::IssuanceState;
use axum::{
    extract::State,
    response::{IntoResponse, Response},
    Json,
};
use bc_issuance::flows::IssueError;
use bc_issuance::public_offer::Change;
use bc_issuance::queries::{self, PublicOfferSummary};
use http_api_problem::ApiError;
use hyper::StatusCode;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

#[derive(Clone, Debug, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PublicOfferStatusDto {
    pub id: String,
    pub template_id: String,
    pub amount_issued: u32,
    #[schema(inline)]
    pub status: PublicOfferStatus,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, utoipa::ToSchema)]
pub enum PublicOfferStatus {
    Active,
    Inactive,
}

#[derive(Clone, Debug, Deserialize, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CreatePublicOfferRequest {
    pub offer_id: String,
    pub template_id: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TakePublicOfferOfflineRequest {
    pub offer_id: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TakePublicOfferOnlineRequest {
    pub offer_id: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DeletePublicOfferRequest {
    pub offer_id: String,
}

impl From<PublicOfferSummary> for PublicOfferStatusDto {
    fn from(summary: PublicOfferSummary) -> Self {
        PublicOfferStatusDto {
            id: summary.id,
            template_id: summary.template_id,
            amount_issued: summary.amount_issued,
            status: match summary.status {
                queries::PublicOfferStatus::Active => PublicOfferStatus::Active,
                queries::PublicOfferStatus::Inactive => PublicOfferStatus::Inactive,
            },
        }
    }
}

/// Get all public offers
#[utoipa::path(
    get,
    path = "/get-all-public-offers",
    tags = ["Issuance"],
    responses(
        (status = 200, description = "Public offers retrieved successfully", body = [PublicOfferStatusDto])
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn all_public_offers(
    State(issuance_state): State<Arc<IssuanceState>>,
    RequestActor(actor): RequestActor,
) -> Result<Response, ApiError> {
    let offers: Vec<PublicOfferStatusDto> = issuance_state
        .issuance
        .list_public_offers(&issuance_state.access(actor))
        .await
        .map_err(IntoApiErrorExt::into_api_error)?
        .into_iter()
        .map(PublicOfferStatusDto::from)
        .collect();

    Ok((StatusCode::OK, Json(offers)).into_response())
}

/// Create a public offer mapping
#[utoipa::path(
    post,
    path = "/create-public-offer",
    tags = ["Issuance"],
    request_body = CreatePublicOfferRequest,
    responses(
        (status = 201, description = "Public offer created successfully"),
        (status = 404, description = "Template or offer not found"),
        (status = 400, description = "Template schema invalid for public offers"),
        (status = 409, description = "A public offer with this ID already exists"),
        (status = 413, description = "Request body larger than `max_request_body_bytes` (2 MiB by default), or the public offer is too large to be kept: an event of it would exceed 64 KiB (`issuance#public-offer-too-large`)"),
        (status = 422, description = "Request body does not match the expected schema"),
        (status = 503, description = crate::error::AGGREGATE_CONFLICT_RESPONSE),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn create_public_offer(
    State(issuance_state): State<Arc<IssuanceState>>,
    RequestActor(actor): RequestActor,
    JsonBody(CreatePublicOfferRequest { offer_id, template_id }): JsonBody<CreatePublicOfferRequest>,
) -> Result<Response, ApiError> {
    issuance_state
        .issuance
        .create_public_offer(&issuance_state.access(actor), &offer_id, &template_id)
        .await
        .map_err(IntoApiErrorExt::into_api_error)?;

    Ok((StatusCode::CREATED).into_response())
}

/// Take a public offer offline
#[utoipa::path(
    post,
    path = "/take-public-offer-offline",
    tags = ["Issuance"],
    request_body = TakePublicOfferOfflineRequest,
    responses(
        (status = 204, description = "Public offer taken offline successfully"),
        (status = 400, description = "Malformed JSON request body"),
        (status = 404, description = "Public offer not found"),
        (status = 422, description = "Request body does not match the expected schema"),
        (status = 503, description = crate::error::AGGREGATE_CONFLICT_RESPONSE),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn take_public_offer_offline(
    State(issuance_state): State<Arc<IssuanceState>>,
    RequestActor(actor): RequestActor,
    JsonBody(TakePublicOfferOfflineRequest { offer_id }): JsonBody<TakePublicOfferOfflineRequest>,
) -> Result<Response, ApiError> {
    issuance_state
        .issuance
        .change_public_offer(&issuance_state.access(actor), &offer_id, Change::TakeOffline)
        .await
        .map_err(|failure| IssueError::from(failure).into_api_error())?;

    Ok((StatusCode::NO_CONTENT).into_response())
}

/// Take a public offer online
#[utoipa::path(
    post,
    path = "/take-public-offer-online",
    tags = ["Issuance"],
    request_body = TakePublicOfferOnlineRequest,
    responses(
        (status = 204, description = "Public offer taken online successfully"),
        (status = 400, description = "Malformed JSON request body"),
        (status = 404, description = "Public offer not found"),
        (status = 422, description = "Request body does not match the expected schema"),
        (status = 503, description = crate::error::AGGREGATE_CONFLICT_RESPONSE),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn take_public_offer_online(
    State(issuance_state): State<Arc<IssuanceState>>,
    RequestActor(actor): RequestActor,
    JsonBody(TakePublicOfferOnlineRequest { offer_id }): JsonBody<TakePublicOfferOnlineRequest>,
) -> Result<Response, ApiError> {
    issuance_state
        .issuance
        .change_public_offer(&issuance_state.access(actor), &offer_id, Change::TakeOnline)
        .await
        .map_err(|failure| IssueError::from(failure).into_api_error())?;

    Ok((StatusCode::NO_CONTENT).into_response())
}

/// Delete a public offer
#[utoipa::path(
    post,
    path = "/delete-public-offer",
    tags = ["Issuance"],
    request_body = DeletePublicOfferRequest,
    responses(
        (status = 204, description = "Public offer deleted successfully"),
        (status = 400, description = "Malformed JSON request body"),
        (status = 404, description = "Public offer not found"),
        (status = 422, description = "Request body does not match the expected schema"),
        (status = 503, description = crate::error::AGGREGATE_CONFLICT_RESPONSE),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn delete_public_offer(
    State(issuance_state): State<Arc<IssuanceState>>,
    RequestActor(actor): RequestActor,
    JsonBody(DeletePublicOfferRequest { offer_id }): JsonBody<DeletePublicOfferRequest>,
) -> Result<Response, ApiError> {
    issuance_state
        .issuance
        .change_public_offer(&issuance_state.access(actor), &offer_id, Change::Delete)
        .await
        .map_err(|failure| IssueError::from(failure).into_api_error())?;

    Ok((StatusCode::NO_CONTENT).into_response())
}

#[cfg(test)]
mod tests {
    use crate::tests::TestLibrary;
    use crate::tests::TEMPLATE_ID;
    use crate::v0::issuance::credentials::tests::{create_test_template_with_auth, credentials, setup_library_state};
    use crate::v0::issuance::router;
    use crate::v0::issuance::test_utils::{initialize, issuance_state};
    use crate::API_VERSION;
    use axum::{
        body::Body,
        http::{self, Request, StatusCode},
        Router,
    };
    use bc_library::access::Access;
    use bc_library::template::TemplateChanges;
    use serde_json::Value;

    use tower::Service as _;

    async fn create_public_offer_request(offer_id: &str, template_id: &str) -> Request<Body> {
        Request::builder()
            .method(http::Method::POST)
            .uri(format!("{API_VERSION}/create-public-offer"))
            .header(http::header::CONTENT_TYPE, mime::APPLICATION_JSON.as_ref())
            .body(Body::from(
                serde_json::to_vec(&serde_json::json!({
                    "offerId": offer_id,
                    "templateId": template_id,
                }))
                .unwrap(),
            ))
            .unwrap()
    }

    async fn get_all_public_offers_request() -> Request<Body> {
        Request::builder()
            .method(http::Method::GET)
            .uri(format!("{API_VERSION}/get-all-public-offers"))
            .body(Body::empty())
            .unwrap()
    }

    async fn setup_app() -> (Router, TestLibrary) {
        let issuance_state = issuance_state().await;
        initialize(&issuance_state).await;

        let library_state = setup_library_state(&issuance_state).await;
        create_test_template_with_auth(&library_state, true).await;

        (router(issuance_state.clone()), library_state)
    }

    /// Updates the schema of an existing template for public-offer schema validation tests.
    /// Uses `UpdateSchema` rather than `CreateNewTemplate` to preserve the template's Published
    /// status (required for credential creation) while setting the schema under test.
    async fn update_template_schema(library_state: &TestLibrary, template_id: &str, schema: Option<Value>) {
        let Some(schema) = schema else { return };
        library_state
            .library
            .update_template(
                &Access::public(),
                template_id,
                TemplateChanges {
                    schema: Some(schema),
                    ..TemplateChanges::default()
                },
            )
            .await
            .unwrap();
    }

    /// A list or a table is fixed by a `const` of its own; what its items say does not fix it.
    #[test]
    fn a_list_is_fixed_by_its_own_const() {
        let schema = |skills: Value| {
            Some(serde_json::json!({
                "type": "object",
                "properties": { "name": { "const": "Alice" }, "skills": skills }
            }))
        };

        let fixed = schema(serde_json::json!({
            "type": "array",
            "items": { "type": "string" },
            "const": ["Rust"]
        }));
        assert!(bc_issuance::templates::schema_has_only_consts(fixed.as_ref()));

        let open = schema(serde_json::json!({ "type": "array", "items": { "type": "string" } }));
        assert!(!bc_issuance::templates::schema_has_only_consts(open.as_ref()));

        let fixed_items_only = schema(serde_json::json!({
            "type": "array",
            "items": { "type": "object", "properties": { "name": { "const": "Rust" } } }
        }));
        assert!(!bc_issuance::templates::schema_has_only_consts(
            fixed_items_only.as_ref()
        ));

        // `properties` say nothing about an array, so they don't make it a container of fixed values.
        for properties in [
            serde_json::json!({}),
            serde_json::json!({ "label": { "const": "Rust" } }),
        ] {
            let open_with_properties = schema(serde_json::json!({
                "type": "array",
                "items": { "type": "string" },
                "properties": properties
            }));
            assert!(!bc_issuance::templates::schema_has_only_consts(
                open_with_properties.as_ref()
            ));
        }
    }

    fn const_only_schema() -> Value {
        serde_json::json!({
            "type": "object",
            "properties": {
                "credentialSubject": {
                    "type": "object",
                    "properties": {
                        "name": { "const": "Alice" }
                    }
                }
            }
        })
    }

    fn non_const_schema() -> Value {
        serde_json::json!({
            "type": "object",
            "properties": {
                "credentialSubject": {
                    "type": "object",
                    "properties": {
                        "name": { "type": "string" }
                    }
                }
            }
        })
    }

    #[serial_test::serial]
    #[tokio::test]
    #[tracing_test::traced_test]
    async fn test_get_all_public_offers_returns_empty_list() {
        let (mut app, _library_state) = setup_app().await;

        let response = app.call(get_all_public_offers_request().await).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let list: Vec<Value> = serde_json::from_slice(&body).unwrap();
        assert!(list.is_empty());
    }

    #[serial_test::serial]
    #[tokio::test]
    #[tracing_test::traced_test]
    async fn test_create_public_offer_succeeds() {
        let (mut app, library_state) = setup_app().await;

        update_template_schema(&library_state, TEMPLATE_ID, Some(const_only_schema())).await;

        // A credential (and its associated offer) must exist before creating a public offer.
        credentials(&mut app).await;

        let response = app
            .call(create_public_offer_request(crate::tests::OFFER_ID, TEMPLATE_ID).await)
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);

        // Should appear as Active in the list.
        let response = app.call(get_all_public_offers_request().await).await.unwrap();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let list: Vec<Value> = serde_json::from_slice(&body).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0]["status"], "Active");
        assert_eq!(list[0]["id"], crate::tests::OFFER_ID);
        assert_eq!(list[0]["templateId"], TEMPLATE_ID);
    }

    #[serial_test::serial]
    #[tokio::test]
    #[tracing_test::traced_test]
    async fn test_create_public_offer_fails_when_underlying_offer_not_found() {
        let (mut app, _library_state) = setup_app().await;

        let response = app
            .call(create_public_offer_request("nonexistent-offer", TEMPLATE_ID).await)
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[serial_test::serial]
    #[tokio::test]
    #[tracing_test::traced_test]
    async fn test_create_public_offer_fails_when_already_exists() {
        let (mut app, library_state) = setup_app().await;

        update_template_schema(&library_state, TEMPLATE_ID, Some(const_only_schema())).await;

        credentials(&mut app).await;

        let first = app
            .call(create_public_offer_request(crate::tests::OFFER_ID, TEMPLATE_ID).await)
            .await
            .unwrap();
        assert_eq!(first.status(), StatusCode::CREATED);

        // Second create on the same offer ID must fail with 409 Conflict.
        let second = app
            .call(create_public_offer_request(crate::tests::OFFER_ID, TEMPLATE_ID).await)
            .await
            .unwrap();
        assert_eq!(second.status(), StatusCode::CONFLICT);
    }

    #[serial_test::serial]
    #[tokio::test]
    #[tracing_test::traced_test]
    async fn test_take_public_offer_offline() {
        let (mut app, library_state) = setup_app().await;

        update_template_schema(&library_state, TEMPLATE_ID, Some(const_only_schema())).await;

        credentials(&mut app).await;
        let _ = app
            .call(create_public_offer_request(crate::tests::OFFER_ID, TEMPLATE_ID).await)
            .await
            .unwrap();

        let response = app
            .call(
                Request::builder()
                    .method(http::Method::POST)
                    .uri(format!("{API_VERSION}/take-public-offer-offline"))
                    .header(http::header::CONTENT_TYPE, mime::APPLICATION_JSON.as_ref())
                    .body(Body::from(
                        serde_json::to_vec(&serde_json::json!({ "offerId": crate::tests::OFFER_ID })).unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);

        let response = app.call(get_all_public_offers_request().await).await.unwrap();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let list: Vec<Value> = serde_json::from_slice(&body).unwrap();
        assert_eq!(list[0]["status"], "Inactive");
    }

    #[serial_test::serial]
    #[tokio::test]
    #[tracing_test::traced_test]
    async fn test_take_public_offer_online() {
        let (mut app, library_state) = setup_app().await;

        update_template_schema(&library_state, TEMPLATE_ID, Some(const_only_schema())).await;

        credentials(&mut app).await;
        let _ = app
            .call(create_public_offer_request(crate::tests::OFFER_ID, TEMPLATE_ID).await)
            .await
            .unwrap();

        // Take offline first.
        app.call(
            Request::builder()
                .method(http::Method::POST)
                .uri(format!("{API_VERSION}/take-public-offer-offline"))
                .header(http::header::CONTENT_TYPE, mime::APPLICATION_JSON.as_ref())
                .body(Body::from(
                    serde_json::to_vec(&serde_json::json!({ "offerId": crate::tests::OFFER_ID })).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

        // Then bring back online.
        let response = app
            .call(
                Request::builder()
                    .method(http::Method::POST)
                    .uri(format!("{API_VERSION}/take-public-offer-online"))
                    .header(http::header::CONTENT_TYPE, mime::APPLICATION_JSON.as_ref())
                    .body(Body::from(
                        serde_json::to_vec(&serde_json::json!({ "offerId": crate::tests::OFFER_ID })).unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);

        let response = app.call(get_all_public_offers_request().await).await.unwrap();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let list: Vec<Value> = serde_json::from_slice(&body).unwrap();
        assert_eq!(list[0]["status"], "Active");
    }

    #[serial_test::serial]
    #[tokio::test]
    #[tracing_test::traced_test]
    async fn test_delete_public_offer_removes_from_list() {
        let (mut app, library_state) = setup_app().await;

        update_template_schema(&library_state, TEMPLATE_ID, Some(const_only_schema())).await;

        credentials(&mut app).await;
        let _ = app
            .call(create_public_offer_request(crate::tests::OFFER_ID, TEMPLATE_ID).await)
            .await
            .unwrap();

        let response = app
            .call(
                Request::builder()
                    .method(http::Method::POST)
                    .uri(format!("{API_VERSION}/delete-public-offer"))
                    .header(http::header::CONTENT_TYPE, mime::APPLICATION_JSON.as_ref())
                    .body(Body::from(
                        serde_json::to_vec(&serde_json::json!({ "offerId": crate::tests::OFFER_ID })).unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);

        let response = app.call(get_all_public_offers_request().await).await.unwrap();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let list: Vec<Value> = serde_json::from_slice(&body).unwrap();
        assert!(list.is_empty(), "deleted offer must not appear in list");
    }

    #[serial_test::serial]
    #[tokio::test]
    #[tracing_test::traced_test]
    async fn test_take_public_offer_offline_returns_not_found_for_unknown_offer() {
        let (mut app, _library_state) = setup_app().await;

        let response = app
            .call(
                Request::builder()
                    .method(http::Method::POST)
                    .uri(format!("{API_VERSION}/take-public-offer-offline"))
                    .header(http::header::CONTENT_TYPE, mime::APPLICATION_JSON.as_ref())
                    .body(Body::from(
                        serde_json::to_vec(&serde_json::json!({ "offerId": "nonexistent" })).unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[serial_test::serial]
    #[tokio::test]
    #[tracing_test::traced_test]
    async fn test_create_public_offer_fails_when_template_not_found() {
        let (mut app, _library_state) = setup_app().await;

        credentials(&mut app).await;

        let response = app
            .call(create_public_offer_request(crate::tests::OFFER_ID, "missing-template").await)
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[serial_test::serial]
    #[tokio::test]
    #[tracing_test::traced_test]
    async fn test_create_public_offer_fails_when_template_schema_has_non_const_leaf() {
        let (mut app, library_state) = setup_app().await;

        update_template_schema(&library_state, TEMPLATE_ID, Some(non_const_schema())).await;
        credentials(&mut app).await;

        let response = app
            .call(create_public_offer_request(crate::tests::OFFER_ID, TEMPLATE_ID).await)
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[serial_test::serial]
    #[tokio::test]
    #[tracing_test::traced_test]
    async fn test_credential_offer_uri_resolves_only_active_offers() {
        let (mut app, library_state) = setup_app().await;
        update_template_schema(&library_state, TEMPLATE_ID, Some(const_only_schema())).await;

        async fn post(app: &mut Router, command: &str) {
            let response = app
                .call(
                    Request::builder()
                        .method(http::Method::POST)
                        .uri(format!("{API_VERSION}/{command}"))
                        .header(http::header::CONTENT_TYPE, mime::APPLICATION_JSON.as_ref())
                        .body(Body::from(
                            serde_json::to_vec(&serde_json::json!({ "offerId": crate::tests::OFFER_ID })).unwrap(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::NO_CONTENT);
        }
        async fn resolve(app: &mut Router, offer_id: &str) -> (StatusCode, Value) {
            let response = app
                .call(
                    Request::builder()
                        .method(http::Method::GET)
                        .uri(format!("/openid4vci/credential-offer/{offer_id}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = response.status();
            let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
            (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
        }

        assert_eq!(resolve(&mut app, "unknown").await.0, StatusCode::NOT_FOUND);

        // An offer without a public-offer record resolves like any other offer.
        credentials(&mut app).await;
        let (status, credential_offer) = resolve(&mut app, crate::tests::OFFER_ID).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            credential_offer["credential_configuration_ids"],
            serde_json::json!([TEMPLATE_ID])
        );

        let response = app
            .call(create_public_offer_request(crate::tests::OFFER_ID, TEMPLATE_ID).await)
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        assert_eq!(
            resolve(&mut app, crate::tests::OFFER_ID).await,
            (status, credential_offer.clone())
        );

        post(&mut app, "take-public-offer-offline").await;
        assert_eq!(resolve(&mut app, crate::tests::OFFER_ID).await.0, StatusCode::NOT_FOUND);

        post(&mut app, "take-public-offer-online").await;
        assert_eq!(resolve(&mut app, crate::tests::OFFER_ID).await.0, StatusCode::OK);

        post(&mut app, "delete-public-offer").await;
        assert_eq!(resolve(&mut app, crate::tests::OFFER_ID).await.0, StatusCode::NOT_FOUND);
    }
}
