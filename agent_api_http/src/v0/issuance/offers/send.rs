use crate::error::IntoApiErrorExt;
use crate::extractors::{JsonBody, RequestActor};
use crate::v0::issuance::state::IssuanceState;
use axum::{
    extract::State,
    response::{IntoResponse, Response},
};
use bc_issuance::flows::IssueError;
use bc_issuance::offer::DeliveryMethod;
use http_api_problem::ApiError;
use hyper::StatusCode;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use url::Url;

/// Sends the offer `offer_id` by `delivery_method`. An offer that does not exist is `404`
/// `issuance#missing-credential-offer`, as before.
async fn send(
    state: &IssuanceState,
    actor: Option<shared_kernel::authorization::Actor>,
    offer_id: &str,
    delivery_method: DeliveryMethod,
) -> Result<Response, ApiError> {
    state
        .issuance
        .send_offer(&state.access(actor), offer_id, delivery_method)
        .await
        .map_err(IssueError::into_api_error)?;

    Ok(StatusCode::OK.into_response())
}

#[derive(Deserialize, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EmailOfferEndpointRequest {
    pub offer_id: String,
    pub recipient_email: String,
}

/// Send offer to individual
///
/// Sends a credential offer to an individual's email.
#[utoipa::path(
    post,
    path = "/offers/send-offer-to-individual",
    request_body = EmailOfferEndpointRequest,
    operation_id = "send_offer_to_individual",
    tags = ["Issuance"],
    responses(
        (status = 200, description = "Offer sent successfully"),
        (status = 404, description = "The credential offer does not exist"),
        (status = 413, description = "Request body larger than `max_request_body_bytes` (2 MiB by default), or the record of the email request is too large to be kept: an event of it would exceed 64 KiB (`issuance#offer-too-large`)"),
        (status = 422, description = "Request body does not match the expected schema"),
        (status = 503, description = crate::error::AGGREGATE_CONFLICT_RESPONSE),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn individual_offer(
    State(state): State<Arc<IssuanceState>>,
    RequestActor(actor): RequestActor,
    JsonBody(EmailOfferEndpointRequest {
        offer_id,
        recipient_email,
    }): JsonBody<EmailOfferEndpointRequest>,
) -> Result<Response, ApiError> {
    // Send the Credential Offer to the recipient's email.
    send(&state, actor, &offer_id, DeliveryMethod::Email { recipient_email }).await
}

#[derive(Deserialize, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TargetUrlOfferEndpointRequest {
    pub offer_id: String,
    pub target_url: Url,
}

/// Send offer to organization
///
/// Sends a credential offer to an organization's URL.
#[utoipa::path(
    post,
    path = "/offers/send-offer-to-organization",
    request_body = TargetUrlOfferEndpointRequest,
    operation_id = "send_offer_to_organization",
    tags = ["Issuance"],
    responses(
        (status = 200, description = "Offer sent successfully"),
        (status = 404, description = "The credential offer does not exist"),
        (status = 413, description = "Request body larger than `max_request_body_bytes` (2 MiB by default), or the record of the delivery is too large to be kept: an event of it would exceed 64 KiB (`issuance#offer-too-large`); the offer was sent"),
        (status = 422, description = "Request body does not match the expected schema"),
        (status = 502, description = "The target URL could not be reached or did not accept the offer"),
        (status = 503, description = crate::error::AGGREGATE_CONFLICT_RESPONSE),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn organization_offer(
    State(state): State<Arc<IssuanceState>>,
    RequestActor(actor): RequestActor,
    JsonBody(TargetUrlOfferEndpointRequest { offer_id, target_url }): JsonBody<TargetUrlOfferEndpointRequest>,
) -> Result<Response, ApiError> {
    // Send the offer to the organizational url.
    send(&state, actor, &offer_id, DeliveryMethod::TargetUrl { target_url }).await
}

#[cfg(test)]
mod tests {
    use crate::tests::{OFFER_ID, TEMPLATE_ID};
    use crate::v0::issuance::test_utils::{initialize, issuance_state};
    use crate::v0::issuance::{
        credentials::tests::{create_test_template, credentials, setup_library_state},
        offers::tests::offers,
        router,
    };
    use crate::API_VERSION;
    use axum::{
        body::{to_bytes, Body},
        extract::Request,
        http::StatusCode,
        Router,
    };
    use serde_json::{json, Value};

    use tower::ServiceExt;
    use wiremock::{
        matchers::{method, path},
        Mock, MockServer, ResponseTemplate,
    };

    /// Returns an issuance router holding the credential offer `OFFER_ID`.
    async fn app_with_offer() -> Router {
        let issuance_state = issuance_state().await;
        initialize(&issuance_state).await;
        let library_state = setup_library_state(&issuance_state).await;
        create_test_template(&library_state).await;

        let mut app = router(issuance_state.clone());
        credentials(&mut app).await;
        offers(&mut app, TEMPLATE_ID).await;

        app
    }

    async fn send(app: &Router, request: Request<Body>) -> (StatusCode, Value) {
        let response = app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();

        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }

    async fn post(app: &Router, path: &str, body: Value) -> StatusCode {
        send(
            app,
            Request::post(format!("{API_VERSION}{path}"))
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .0
    }

    async fn get(app: &Router, path: &str) -> (StatusCode, Value) {
        send(
            app,
            Request::get(format!("{API_VERSION}{path}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
    }

    #[serial_test::serial]
    #[tokio::test]
    async fn an_offer_can_be_sent_to_an_organization() {
        let app = app_with_offer().await;
        let wallet = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/credential_offer"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&wallet)
            .await;

        let status = post(
            &app,
            "/offers/send-offer-to-organization",
            json!({ "offerId": OFFER_ID, "targetUrl": wallet.uri() }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        let received_requests = wallet.received_requests().await.unwrap();
        assert!(received_requests[0]
            .url
            .query_pairs()
            .any(|(key, _)| key == "credential_offer" || key == "credential_offer_uri"));

        let (status, offer) = get(&app, &format!("/offers/{OFFER_ID}")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(offer["status"], "Pending");

        let (status, offers) = get(&app, "/offers").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(offers.as_array().unwrap().len(), 1);
    }

    #[serial_test::serial]
    #[tokio::test]
    async fn an_offer_is_delivered_through_a_redirect() {
        let app = app_with_offer().await;
        let wallet = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/credential_offer"))
            .respond_with(ResponseTemplate::new(302).insert_header("Location", format!("{}/moved", wallet.uri())))
            .mount(&wallet)
            .await;
        Mock::given(method("GET"))
            .and(path("/moved"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&wallet)
            .await;

        let status = post(
            &app,
            "/offers/send-offer-to-organization",
            json!({ "offerId": OFFER_ID, "targetUrl": wallet.uri() }),
        )
        .await;

        assert_eq!(status, StatusCode::OK);
    }

    #[rstest::rstest]
    #[case::server_error(500)]
    #[case::not_found(404)]
    #[case::not_modified(304)]
    #[serial_test::serial]
    #[tokio::test]
    async fn an_offer_rejected_by_the_organization_fails(#[case] wallet_status: u16) {
        let app = app_with_offer().await;
        let wallet = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/credential_offer"))
            .respond_with(ResponseTemplate::new(wallet_status))
            .mount(&wallet)
            .await;

        let status = post(
            &app,
            "/offers/send-offer-to-organization",
            json!({ "offerId": OFFER_ID, "targetUrl": wallet.uri() }),
        )
        .await;

        assert_eq!(status, StatusCode::BAD_GATEWAY);
    }

    #[serial_test::serial]
    #[tokio::test]
    async fn an_offer_can_be_sent_to_an_individual() {
        let app = app_with_offer().await;

        let status = post(
            &app,
            "/offers/send-offer-to-individual",
            json!({ "offerId": OFFER_ID, "recipientEmail": "holder@example.com" }),
        )
        .await;

        assert_eq!(status, StatusCode::OK);
    }

    #[serial_test::serial]
    #[tokio::test]
    async fn unknown_offers_cannot_be_sent() {
        let app = app_with_offer().await;

        for (path, body) in [
            (
                "/offers/send-offer-to-individual",
                json!({ "offerId": "unknown", "recipientEmail": "holder@example.com" }),
            ),
            (
                "/offers/send-offer-to-organization",
                json!({ "offerId": "unknown", "targetUrl": "https://wallet.example.com" }),
            ),
        ] {
            assert_eq!(post(&app, path, body).await, StatusCode::NOT_FOUND, "{path}");
        }

        let (status, _) = get(&app, "/offers/unknown").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
}
