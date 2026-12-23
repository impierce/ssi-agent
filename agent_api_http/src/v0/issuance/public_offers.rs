use crate::error::IntoApiErrorExt;
use crate::extractors::{JsonBody, RequestActor};
use crate::handlers::{caller, command_handler, public_query_handler, query_handler};
use crate::v0::issuance::error::PublicError;
use agent_issuance::public_offer::aggregate::PublicOffer;
use agent_issuance::public_offer::command::PublicOfferCommand;
use agent_issuance::public_offer::error::PublicOfferError;
use agent_issuance::state::IssuanceState;
use agent_library::queries;
use agent_library::state::LibraryState;
use agent_library::template::aggregate::is_array_schema;
use agent_shared::handlers::QueryHandlerError;
use axum::Extension;
use axum::{
    extract::State,
    response::{IntoResponse, Response},
    Json,
};
use http_api_problem::ApiError;
use hyper::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use shared_kernel::authorization::AuthorizationError;
use std::sync::Arc;

/// public-offer aggregate ID is namespaced, so it doesn't collide with existing offer streams.
fn public_offer_aggregate_id(offer_id: &str) -> String {
    format!("public_offer:{offer_id}")
}

/// Validates that a schema only contains const-only leaf fields.
/// A const-only leaf is a field without properties that has `const` set.
fn validate_schema_has_only_consts(schema: &Option<Value>) -> Result<(), PublicOfferError> {
    match schema {
        None => Ok(()),
        Some(root) => {
            if !root.is_object() {
                return Ok(());
            }

            let properties = root
                .get("properties")
                .and_then(|p| p.as_object())
                .ok_or(PublicOfferError::TemplateNotEligible)?;

            for (_key, prop) in properties {
                validate_leaf_is_const(prop)?;
            }

            Ok(())
        }
    }
}

/// Recursively validates that a schema property is either a const value or a container with const children.
fn validate_leaf_is_const(prop: &Value) -> Result<(), PublicOfferError> {
    if !prop.is_object() {
        return Err(PublicOfferError::TemplateNotEligible);
    }

    let obj = prop.as_object().unwrap();

    // If this has nested properties, it's a container—recurse into children. An array is no container: `properties`
    // say nothing about it, so it is fixed only by a `const` of its own.
    if let Some(nested_props) = obj
        .get("properties")
        .and_then(|p| p.as_object())
        .filter(|_| !is_array_schema(prop))
    {
        for (_key, nested) in nested_props {
            validate_leaf_is_const(nested)?;
        }
        return Ok(());
    }

    // If this is a leaf and has const, it's valid.
    if obj.contains_key("const") {
        return Ok(());
    }

    // Leaf without const is invalid.
    Err(PublicOfferError::TemplateNotEligible)
}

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

impl From<&PublicOffer> for PublicOfferStatusDto {
    fn from(offer: &PublicOffer) -> Self {
        PublicOfferStatusDto {
            id: offer.id.clone(),
            template_id: offer.template_id.clone(),
            amount_issued: 0,
            status: if offer.active && !offer.deleted {
                PublicOfferStatus::Active
            } else {
                PublicOfferStatus::Inactive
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
    let all_offers = query_handler(
        issuance_state.authorization_checker.clone(),
        actor.clone(),
        "all_public_offers",
        None,
        &issuance_state.query.all_public_offers,
    )
    .await?
    .unwrap_or_default();

    let mut offers = Vec::with_capacity(all_offers.offers.len());

    for public_offer in crate::utils::newest_first_ref(&all_offers.offers) {
        let mut dto = PublicOfferStatusDto::from(public_offer);
        if let Some(offer_view) = query_handler(
            issuance_state.authorization_checker.clone(),
            actor.clone(),
            &public_offer.id,
            Some(&public_offer.id),
            &issuance_state.query.offer,
        )
        .await?
        {
            dto.amount_issued = offer_view.successful_issuances;
        }
        offers.push(dto);
    }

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
        (status = 422, description = "Request body does not match the expected schema"),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn create_public_offer(
    State(issuance_state): State<Arc<IssuanceState>>,
    RequestActor(actor): RequestActor,
    Extension(library_state): Extension<Arc<LibraryState>>,
    JsonBody(CreatePublicOfferRequest { offer_id, template_id }): JsonBody<CreatePublicOfferRequest>,
) -> Result<Response, ApiError> {
    if query_handler(
        issuance_state.authorization_checker.clone(),
        actor.clone(),
        &offer_id,
        Some(&offer_id),
        &issuance_state.query.offer,
    )
    .await?
    .is_none()
    {
        return Err(ApiError::new(StatusCode::NOT_FOUND));
    }

    let template = queries::get_template(&library_state, caller(actor.clone()), &template_id)
        .await
        .map_err(|error| match error {
            // The authorization state couldn't be read: say so, never "not found".
            QueryHandlerError::Authorization(AuthorizationError::Unavailable) => error.into_api_error(),
            _ => PublicOfferError::TemplateNotFound.into_api_error(),
        })?
        .ok_or_else(|| PublicOfferError::TemplateNotFound.into_api_error())?
        .view;

    // Validate that the template schema only contains const-only leaf fields
    validate_schema_has_only_consts(&template.schema).map_err(|e| e.into_api_error())?;

    let command = PublicOfferCommand::Create {
        offer_id: offer_id.clone(),
        template_id,
    };

    let aggregate_id = public_offer_aggregate_id(&offer_id);
    command_handler(
        issuance_state.authorization_checker.clone(),
        actor,
        &aggregate_id,
        &issuance_state.command.public_offer,
        command,
    )
    .await?;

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
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn take_public_offer_offline(
    State(issuance_state): State<Arc<IssuanceState>>,
    RequestActor(actor): RequestActor,
    JsonBody(TakePublicOfferOfflineRequest { offer_id }): JsonBody<TakePublicOfferOfflineRequest>,
) -> Result<Response, ApiError> {
    let command = PublicOfferCommand::TakeOffline {
        offer_id: offer_id.clone(),
    };

    let aggregate_id = public_offer_aggregate_id(&offer_id);
    command_handler(
        issuance_state.authorization_checker.clone(),
        actor,
        &aggregate_id,
        &issuance_state.command.public_offer,
        command,
    )
    .await?;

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
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn take_public_offer_online(
    State(issuance_state): State<Arc<IssuanceState>>,
    RequestActor(actor): RequestActor,
    JsonBody(TakePublicOfferOnlineRequest { offer_id }): JsonBody<TakePublicOfferOnlineRequest>,
) -> Result<Response, ApiError> {
    let command = PublicOfferCommand::TakeOnline {
        offer_id: offer_id.clone(),
    };

    let aggregate_id = public_offer_aggregate_id(&offer_id);
    command_handler(
        issuance_state.authorization_checker.clone(),
        actor,
        &aggregate_id,
        &issuance_state.command.public_offer,
        command,
    )
    .await?;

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
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn delete_public_offer(
    State(issuance_state): State<Arc<IssuanceState>>,
    RequestActor(actor): RequestActor,
    JsonBody(DeletePublicOfferRequest { offer_id }): JsonBody<DeletePublicOfferRequest>,
) -> Result<Response, ApiError> {
    let command = PublicOfferCommand::Delete {
        offer_id: offer_id.clone(),
    };

    let aggregate_id = public_offer_aggregate_id(&offer_id);
    command_handler(
        issuance_state.authorization_checker.clone(),
        actor,
        &aggregate_id,
        &issuance_state.command.public_offer,
        command,
    )
    .await?;

    Ok((StatusCode::NO_CONTENT).into_response())
}

/// Whether `offer_id` is a Public Offer, also a deleted or inactive one: an offer redeemable by any number of wallets.
pub(crate) async fn is_public_offer(state: &IssuanceState, offer_id: &str) -> Result<bool, PublicError> {
    let aggregate_id = public_offer_aggregate_id(offer_id);

    Ok(public_query_handler(&aggregate_id, &state.query.public_offer)
        .await?
        .is_some())
}

/// Check if a public offer can be resolved (is active and not deleted)
pub(crate) async fn can_resolve_public_offer(state: &Arc<IssuanceState>, offer_id: &str) -> Result<bool, ApiError> {
    let aggregate_id = public_offer_aggregate_id(offer_id);

    // Deleted offers must stay visible here: without a record, the offer would count as a normal offer.
    match public_query_handler(&aggregate_id, &state.query.public_offer).await? {
        Some(offer) => Ok(offer.active && !offer.deleted),
        // If there is no public-offer record, treat it as a normal offer.
        None => Ok(true),
    }
}

#[cfg(test)]
mod tests {
    use crate::handlers::public_command_handler;
    use crate::tests::TEMPLATE_ID;
    use crate::v0::issuance::credentials::tests::{create_test_template_with_auth, credentials, setup_library_state};
    use crate::v0::issuance::router;
    use crate::API_VERSION;
    use agent_issuance::issuance_state;
    use agent_issuance::services::IssuanceServices;
    use agent_issuance::state::initialize;
    use agent_library::state::LibraryState;
    use agent_library::template::command::TemplateCommand;
    use agent_secret_manager::service::Service;
    use agent_store::in_memory::InMemory;
    use axum::{
        body::Body,
        http::{self, Request, StatusCode},
        Router,
    };
    use serde_json::Value;
    use shared_kernel::authorization::{
        AuthorizationChecker, AuthorizationError, AuthorizationRequest, Caller, ReadDecision, ReadRequest,
    };
    use std::sync::Arc;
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

    async fn setup_app() -> (Router, Arc<LibraryState>) {
        let issuance_state =
            Arc::new(issuance_state(&InMemory, IssuanceServices::default().await, &Default::default()).await);
        initialize(&issuance_state).await.unwrap();

        let library_state = setup_library_state(&issuance_state).await;
        create_test_template_with_auth(&library_state, true).await;

        (router((issuance_state, library_state.clone())), library_state)
    }

    /// Updates the schema of an existing template for public-offer schema validation tests.
    /// Uses `UpdateSchema` rather than `CreateNewTemplate` to preserve the template's Published
    /// status (required for credential creation) while setting the schema under test.
    async fn update_template_schema(library_state: &Arc<LibraryState>, template_id: &str, schema: Option<Value>) {
        let Some(schema) = schema else { return };
        let command = TemplateCommand::UpdateSchema {
            template_id: template_id.to_string(),
            schema,
        };

        public_command_handler(template_id, &library_state.command.template, command)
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
        assert!(super::validate_schema_has_only_consts(&fixed).is_ok());

        let open = schema(serde_json::json!({ "type": "array", "items": { "type": "string" } }));
        assert!(super::validate_schema_has_only_consts(&open).is_err());

        let fixed_items_only = schema(serde_json::json!({
            "type": "array",
            "items": { "type": "object", "properties": { "name": { "const": "Rust" } } }
        }));
        assert!(super::validate_schema_has_only_consts(&fixed_items_only).is_err());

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
            assert!(super::validate_schema_has_only_consts(&open_with_properties).is_err());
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

    /// Allows every request, but can't read the state a template read needs.
    struct TemplateReadsUnavailable;

    #[shared_kernel::async_trait]
    impl AuthorizationChecker for TemplateReadsUnavailable {
        async fn is_authorized(&self, _request: &AuthorizationRequest) -> Result<(), AuthorizationError> {
            Ok(())
        }

        async fn authorize_read(
            &self,
            _caller: &Caller,
            _read: ReadRequest<'_>,
        ) -> Result<ReadDecision, AuthorizationError> {
            Err(AuthorizationError::Unavailable)
        }
    }

    #[serial_test::serial]
    #[tokio::test]
    async fn a_public_offer_does_not_turn_authorization_unavailable_into_not_found() {
        let issuance_state =
            Arc::new(issuance_state(&InMemory, IssuanceServices::default().await, &Default::default()).await);
        initialize(&issuance_state).await.unwrap();
        let library_state = setup_library_state(&issuance_state).await;
        create_test_template_with_auth(&library_state, true).await;
        update_template_schema(&library_state, TEMPLATE_ID, Some(const_only_schema())).await;
        credentials(&mut router((issuance_state.clone(), library_state.clone()))).await;
        let unavailable = Arc::new(LibraryState {
            authorization_checker: Arc::new(TemplateReadsUnavailable),
            ..(*library_state).clone()
        });

        let response = router((issuance_state, unavailable))
            .call(create_public_offer_request(crate::tests::OFFER_ID, TEMPLATE_ID).await)
            .await
            .unwrap();

        let status = response.status();
        let problem: Value =
            serde_json::from_slice(&axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap()).unwrap();
        assert_eq!(
            (status, &problem["title"]),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                &serde_json::json!("Authorization Unavailable")
            )
        );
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
