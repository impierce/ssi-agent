pub mod send;

use crate::extractors::{JsonBody, PathParams, RequestActor};
use crate::{
    error::{type_url, IntoApiErrorExt},
    handlers::{caller, command_handler, query_handler},
};
use agent_issuance::{
    application::{
        credential_configuration_id::credential_configuration_id, template_issuance::issued_credential_format,
    },
    offer::{aggregate::DeliveryOptions, command::OfferCommand, views::OfferView},
    state::IssuanceState,
};
use agent_library::{
    queries,
    state::LibraryState,
    template::aggregate::{Status as TemplateStatus, Template},
};
use agent_shared::signed_credential_format::SignedCredentialFormat;
use axum::{
    extract::{Json, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    Extension,
};
use http_api_problem::ApiError;
use hyper::header;
use oid4vci::credential_offer::GrantType;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

#[derive(Deserialize, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OffersEndpointRequest {
    /// Unique identifier of the offer to create or retrieve.
    pub offer_id: String,
    /// Published templates whose derived credential configurations are advertised by the offer.
    ///
    /// At least one template ID is required. These IDs select the credential types a wallet may
    /// request; they do not identify credential instances or provide credential claim data.
    #[schema(min_items = 1)]
    pub template_ids: Vec<String>,
    /// The format to offer the templates in, one all of them offer. Defaults to that of each template: `jwt_vc_json` for
    /// W3C VC 1.1 and organisation templates, `vc+sd-jwt` for the others. W3C VC 2.0 templates for individuals also
    /// offer `dc+sd-jwt`. Credentials added to the offer later need the same format.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_format: Option<SignedCredentialFormat>,
    /// Optional delivery settings associated with the offer.
    #[serde(default)]
    pub delivery_options: Option<DeliveryOptions>,
}

/// Create a credential offer
///
/// Creates and returns an OpenID4VCI credential offer advertising the credential configurations
/// derived from one or more published templates. `templateIds` is required because an offer must
/// tell the wallet which credential types it may request. It does not create credential instances
/// or contain their claim data; credentials may be attached beforehand or supplied just in time
/// after the wallet starts the issuance flow.
///
/// If an offer with the given `offerId` already exists, the existing encoded offer is returned
/// unchanged.
#[utoipa::path(
    post,
    path = "/offers",
    operation_id = "create_offer",
    tags = ["Issuance"],
    request_body(
        content = OffersEndpointRequest,
        description = "Identifies the offer and the published templates whose derived credential configurations it advertises.",
        example = json!({
            "offerId": "c86289fa-b105-4ec3-9326-a02436788f11",
            "templateIds": ["w3c_vc_credential"]
        })
    ),
    responses(
        (
            status = 200,
            description = "Credential offer created successfully",
            body = String,
            content_type = "application/x-www-form-urlencoded"
        ),
        (status = 400, description = "Template IDs are missing or invalid"),
        (status = 422, description = "A template was not found, is not published or can't issue in `credentialFormat`"),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn offers(
    State(state): State<Arc<IssuanceState>>,
    RequestActor(actor): RequestActor,
    Extension(library_state): Extension<Arc<LibraryState>>,
    JsonBody(OffersEndpointRequest {
        offer_id,
        template_ids,
        credential_format,
        delivery_options,
    }): JsonBody<OffersEndpointRequest>,
) -> Result<Response, ApiError> {
    if template_ids.is_empty() || template_ids.iter().any(|id| id.is_empty()) {
        return Err(ApiError::builder(StatusCode::BAD_REQUEST)
            .title("Missing Template IDs")
            .type_url(type_url("issuance#missing-template-ids"))
            .message("The `templateIds` field is required and all IDs must not be empty.")
            .finish());
    }

    // Validate and load all templates.
    let mut templates = Vec::with_capacity(template_ids.len());
    let mut credential_configuration_ids = Vec::with_capacity(template_ids.len());

    for template_id in &template_ids {
        let template: Template = queries::get_template(&library_state, caller(actor.clone()), template_id)
            .await
            .map_err(IntoApiErrorExt::into_api_error)?
            .ok_or_else(|| {
                ApiError::builder(StatusCode::UNPROCESSABLE_ENTITY)
                    .title("Template Not Found")
                    .type_url(type_url("issuance#template-not-found"))
                    .message(format!("No template found with id: `{template_id}`"))
                    .finish()
            })?;

        // Template must be in "Published" status
        if template.status != TemplateStatus::Published {
            return Err(ApiError::builder(StatusCode::UNPROCESSABLE_ENTITY)
                .title("Template Not Published")
                .type_url(type_url("issuance#template-not-published"))
                .message(format!(
                    "Template `{template_id}` must be Published to be used in an offer."
                ))
                .finish());
        }

        let credential_format =
            issued_credential_format(&template, credential_format).map_err(IntoApiErrorExt::into_api_error)?;
        credential_configuration_ids.push(credential_configuration_id(template_id, credential_format));
        templates.push(template);
    }

    // Use first template for authorization/grant determination.
    let first_template = templates.first().expect("template_ids can not be empty");

    let authorization = first_template.holder_authorization.clone();

    let tx_code_constraints = authorization
        .pre_authorized
        .then_some(authorization.tx_code_constraints)
        .flatten();

    let grant_types = vec![if authorization.pre_authorized {
        GrantType::PreAuthorizedCode
    } else {
        GrantType::AuthorizationCode
    }];

    // Create an offer if it does not exist yet.
    if query_handler(
        state.authorization_checker.clone(),
        actor.clone(),
        &offer_id,
        Some(&offer_id),
        &state.query.offer,
    )
    .await?
    .is_none()
    {
        let command = OfferCommand::CreateCredentialOffer {
            offer_id: offer_id.clone(),
            template_ids: credential_configuration_ids,
            grant_types,
            tx_code_constraints,
            delivery_options,
        };

        command_handler(
            state.authorization_checker.clone(),
            actor.clone(),
            &offer_id,
            &state.command.offer,
            command,
        )
        .await?;
    }

    query_handler(
        state.authorization_checker.clone(),
        actor.clone(),
        &offer_id,
        Some(&offer_id),
        &state.query.offer,
    )
    .await?
    .and_then(|offer_view| offer_view.form_url_encoded_credential_offer)
    .map(|form_url_encoded_credential_offer| {
        (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/x-www-form-urlencoded")],
            form_url_encoded_credential_offer,
        )
            .into_response()
    })
    // Unreachable error
    .ok_or_else(|| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR))
}

/// Get all offers
///
/// List all credential offers.
#[utoipa::path(
    get,
    path = "/offers",
    operation_id = "get_all_offers",
    tags = ["Issuance"],
    responses(
        (status = 200, description = "All offers retrieved successfully", body = [OfferView])
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn all_offers(
    State(state): State<Arc<IssuanceState>>,
    RequestActor(actor): RequestActor,
) -> Result<Response, ApiError> {
    let all_offers = query_handler(
        state.authorization_checker.clone(),
        actor.clone(),
        "all_offers",
        None,
        &state.query.all_offers,
    )
    .await?
    .map(|all_offers_view| crate::utils::newest_first(all_offers_view.offers).collect::<Vec<_>>())
    .unwrap_or_default();

    Ok((StatusCode::OK, Json(all_offers)).into_response())
}

/// Get offer by ID
///
/// Retrieves a credential offer by its ID.
#[utoipa::path(
    get,
    path = "/offers/{offer_id}",
    operation_id = "get_offer_by_id",
    params(("offer_id" = String, Path, description = "Offer ID")),
    tags = ["Issuance"],
    responses(
        (status = 200, description = "Offer retrieved successfully", body = OfferView),
        (status = 400, description = "Invalid path parameter"),
        (status = 404, description = "Offer not found"),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn offer(
    State(state): State<Arc<IssuanceState>>,
    RequestActor(actor): RequestActor,
    PathParams(offer_id): PathParams<String>,
) -> Result<Response, ApiError> {
    query_handler(
        state.authorization_checker.clone(),
        actor.clone(),
        &offer_id,
        Some(&offer_id),
        &state.query.offer,
    )
    .await?
    .map(|offer_view| (StatusCode::OK, Json(offer_view)).into_response())
    .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND))
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::tests::OFFER_ID;
    use crate::v0::issuance::{
        credentials::tests::{
            create_new_template, create_test_template, create_test_template_with_status_and_format,
            credentials_with_template, setup_library_state,
        },
        router,
    };
    use crate::API_VERSION;
    use agent_issuance::issuance_state;
    use agent_issuance::services::IssuanceServices;
    use agent_issuance::state::initialize;
    use agent_library::library_state;
    use agent_library::template::aggregate::{Expiration, Status};
    use agent_secret_manager::service::Service;
    use agent_shared::config::set_config;
    use agent_store::in_memory::InMemory;
    use axum::{
        body::Body,
        http::{self, Request, StatusCode},
        Router,
    };
    use oid4vci::credential_offer::{
        AuthorizationCode, CredentialOffer, CredentialOfferParameters, Grants, PreAuthorizedCode,
    };
    use serde_json::{json, Value};
    use std::str::FromStr;
    use tower::Service as _;

    async fn post_offer_request(app: &mut Router, template_id: &str) -> Response {
        app.call(
            Request::builder()
                .method(http::Method::POST)
                .uri(format!("{API_VERSION}/offers"))
                .header(http::header::CONTENT_TYPE, mime::APPLICATION_JSON.as_ref())
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "offerId": OFFER_ID,
                        "templateIds": vec![template_id],
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap()
    }

    pub async fn offers(
        app: &mut Router,
        template_id: &str,
    ) -> Option<(Option<AuthorizationCode>, Option<PreAuthorizedCode>)> {
        let response = post_offer_request(app, template_id).await;

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get("Content-Type").unwrap(),
            "application/x-www-form-urlencoded"
        );

        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let body: String = String::from_utf8(body.to_vec()).unwrap();

        match CredentialOffer::from_str(&body).unwrap() {
            CredentialOffer::CredentialOffer(credential_offer) => {
                assert_eq!(
                    &*credential_offer.credential_configuration_ids,
                    &vec![template_id.to_string()]
                );

                let CredentialOfferParameters {
                    grants:
                        Some(Grants {
                            authorization_code,
                            pre_authorized_code,
                        }),
                    ..
                } = *credential_offer
                else {
                    unreachable!()
                };

                Some((authorization_code, pre_authorized_code))
            }
            CredentialOffer::CredentialOfferUri(credential_offer_uri) => {
                assert_eq!(
                    credential_offer_uri,
                    url::Url::parse(&format!(
                        "https://my-domain.example.org/openid4vci/credential-offer/{OFFER_ID}"
                    ))
                    .unwrap()
                );

                None
            }
        }
    }

    #[serial_test::serial]
    #[tokio::test]
    async fn test_offers_endpoint_requires_existing_template() {
        let issuance_state =
            Arc::new(issuance_state(&InMemory, IssuanceServices::default().await, &Default::default()).await);
        initialize(&issuance_state).await.unwrap();

        let library_state = Arc::new(library_state(&InMemory, &Default::default(), vec![]).await);
        let mut app = router((issuance_state, library_state));

        let response = post_offer_request(&mut app, "missing-template").await;

        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["title"], "Template Not Found");
    }

    #[serial_test::serial]
    #[tokio::test]
    async fn test_offers_endpoint_requires_template_id() {
        let issuance_state =
            Arc::new(issuance_state(&InMemory, IssuanceServices::default().await, &Default::default()).await);
        initialize(&issuance_state).await.unwrap();

        let library_state = Arc::new(library_state(&InMemory, &Default::default(), vec![]).await);
        let mut app = router((issuance_state, library_state));

        let response = post_offer_request(&mut app, "").await;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["title"], "Missing Template IDs");
    }

    #[serial_test::serial]
    #[tokio::test]
    async fn test_offers_endpoint_requires_published_template() {
        let issuance_state =
            Arc::new(issuance_state(&InMemory, IssuanceServices::default().await, &Default::default()).await);
        initialize(&issuance_state).await.unwrap();

        let library_state = Arc::new(library_state(&InMemory, &Default::default(), vec![]).await);
        let template_id = create_test_template_with_status_and_format(
            &library_state,
            Status::Draft,
            Some(Expiration::Never),
            "jwt_vc_json",
        )
        .await;

        let mut app = router((issuance_state, library_state));
        let response = post_offer_request(&mut app, &template_id).await;

        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["title"], "Template Not Published");
    }

    #[serial_test::serial]
    #[tokio::test]
    async fn test_offers_endpoint_accepts_published_template_without_pre_synced_configuration() {
        let issuance_state =
            Arc::new(issuance_state(&InMemory, IssuanceServices::default().await, &Default::default()).await);
        initialize(&issuance_state).await.unwrap();

        let library_state = Arc::new(library_state(&InMemory, &Default::default(), vec![]).await);
        let template_id = create_new_template(
            &library_state,
            Status::Published,
            Some(Expiration::Never),
            true,
            agent_library::template::aggregate::DataModel::W3CVcDataModelV1_1,
        )
        .await;

        let mut app = router((issuance_state, library_state));
        let response = post_offer_request(&mut app, &template_id).await;

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get("Content-Type").unwrap(),
            "application/x-www-form-urlencoded"
        );
    }

    #[serial_test::serial]
    #[tokio::test]
    #[tracing_test::traced_test]
    async fn test_offers_endpoint() {
        let issuance_state =
            Arc::new(issuance_state(&InMemory, IssuanceServices::default().await, &Default::default()).await);
        initialize(&issuance_state).await.unwrap();

        let library_state = setup_library_state(&issuance_state).await;
        let template_id = create_test_template(&library_state).await;

        let mut app = router((issuance_state, library_state));

        credentials_with_template(&mut app, &template_id).await;
        let (_authorization_code, _pre_authorized_code) = offers(&mut app, &template_id).await.unwrap();
    }

    #[serial_test::serial]
    #[tokio::test]
    #[tracing_test::traced_test]
    async fn test_offers_endpoint_by_reference() {
        set_config().credential_offer_by_value_enabled = false;
        let issuance_state =
            Arc::new(issuance_state(&InMemory, IssuanceServices::default().await, &Default::default()).await);
        initialize(&issuance_state).await.unwrap();

        let library_state = setup_library_state(&issuance_state).await;
        let template_id = create_test_template(&library_state).await;

        let mut app = router((issuance_state, library_state));

        credentials_with_template(&mut app, &template_id).await;
        let none = offers(&mut app, &template_id).await;

        // When `credential_offer_by_value_enabled` is false, we expect no grants to be returned from the `offers` test function.
        assert!(none.is_none());

        set_config().credential_offer_by_value_enabled = true;
    }
}
