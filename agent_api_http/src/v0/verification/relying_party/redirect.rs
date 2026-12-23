use crate::handlers::{public_command_handler, public_query_handler};
use crate::v0::openapi::PROTOCOL_TAG;
use agent_verification::{
    authorization_request::command::AuthorizationRequestCommand, generic_oid4vc::GenericAuthorizationResponse,
    state::VerificationState,
};
use anyhow::{self, Result};
use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use http_api_problem::ApiError;
use oid4vc_core::utils::form_urlencoded::from_form_urlencoded_string;
use std::sync::Arc;

/// An authorization response sent to the relying party, either as a SIOPv2 ID Token or as an OID4VP VP Token.
#[allow(dead_code)]
#[derive(utoipa::ToSchema)]
#[serde(untagged)]
pub(crate) enum AuthorizationResponseForm {
    IdToken(IdTokenAuthorizationResponse),
    VpToken(VpTokenAuthorizationResponse),
}

/// A [SIOPv2](https://openid.net/specs/openid-connect-self-issued-v2-1_0.html#name-self-issued-openid-provider-a)
/// authorization response.
#[allow(dead_code)]
#[derive(utoipa::ToSchema)]
pub(crate) struct IdTokenAuthorizationResponse {
    /// The `state` of the authorization request, which identifies it.
    state: String,
    /// The Self-Issued ID Token as a compact JWT.
    id_token: String,
}

/// An [OID4VP](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#name-response) authorization
/// response.
#[allow(dead_code)]
#[derive(utoipa::ToSchema)]
pub(crate) struct VpTokenAuthorizationResponse {
    /// The `state` of the authorization request, which identifies it.
    state: String,
    /// JSON-encoded object that maps each DCQL credential query ID to a non-empty array of presentations.
    vp_token: String,
}

/// Submit an authorization response
///
/// Receives and verifies the authorization response of a SIOPv2 or OID4VP authorization request, sent with the
/// `direct_post` response mode.
#[utoipa::path(
    post,
    path = "/redirect",
    operation_id = "redirect",
    tags = ["OID4VP / SIOPv2", PROTOCOL_TAG],
    request_body(content = AuthorizationResponseForm, content_type = "application/x-www-form-urlencoded"),
    responses(
        (status = 200, description = "Authorization response verified"),
        (status = 400, description = "The authorization response is malformed, has no `state`, or is invalid"),
        (status = 404, description = "No authorization request exists for the `state`"),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn redirect(
    State(verification_state): State<Arc<VerificationState>>,
    body: String,
) -> Result<Response, ApiError> {
    let authorization_response: GenericAuthorizationResponse = from_form_urlencoded_string(&body).map_err(|e| {
        tracing::debug!(error = %e, "Failed to deserialize the authorization response");
        ApiError::new(StatusCode::BAD_REQUEST)
    })?;

    let authorization_request_id = if let Some(state) = authorization_response.state() {
        state.clone()
    } else {
        // TODO: Return a standardized error response.
        return Err(ApiError::new(StatusCode::BAD_REQUEST));
    };

    // Without this check, the command would run against a fresh aggregate for an unknown `state`.
    public_query_handler(
        &authorization_request_id,
        &verification_state.query.authorization_request,
    )
    .await?
    .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND))?;

    let command = AuthorizationRequestCommand::VerifyAuthorizationResponse { authorization_response };

    // Verify the authorization response.
    public_command_handler(
        &authorization_request_id,
        &verification_state.command.authorization_request,
        command,
    )
    .await?;

    Ok(StatusCode::OK.into_response())
}

#[cfg(test)]
pub mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::v0::verification::{
        authorization_requests::tests::authorization_requests, relying_party::request::tests::request, router,
    };
    use agent_secret_manager::{service::Service, subject::Subject};
    use agent_store::in_memory::InMemory;
    use agent_verification::{services::VerificationServices, verification_state};
    use axum::{
        body::Body,
        http::{self, Request},
        Router,
    };
    use jsonwebtoken::Algorithm;
    use oid4vc_manager::ProviderManager;
    use tower::Service as _;
    use wiremock::{
        matchers::{method, path},
        Mock, MockServer, ResponseTemplate,
    };

    /// Creates a SIOPv2 authorization request on the server and returns its `state`.
    pub async fn siopv2_authorization_request(app: &mut Router) -> String {
        let response = app
            .call(
                Request::builder()
                    .method(http::Method::POST)
                    .uri(format!("{}/authorization_requests", crate::API_VERSION))
                    .header(http::header::CONTENT_TYPE, mime::APPLICATION_JSON.as_ref())
                    .body(Body::from(serde_json::to_vec(&serde_json::json!({})).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let location = response
            .headers()
            .get(http::header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        location.split('/').next_back().unwrap().to_string()
    }

    pub async fn redirect(app: &mut Router, state: String) {
        // A conformant wallet answers the stored request: the ID Token echoes its `nonce` and names the verifier
        // (the request's `client_id`) as the audience. Build the response from the stored request so it matches.
        let get = app
            .call(
                Request::builder()
                    .method(http::Method::GET)
                    .uri(format!("{}/authorization_requests/{state}", crate::API_VERSION))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(get.status(), StatusCode::OK);
        let body = axum::body::to_bytes(get.into_body(), usize::MAX).await.unwrap();
        let view: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let authorization_request: agent_verification::generic_oid4vc::GenericAuthorizationRequest =
            serde_json::from_value(view["authorization_request"].clone()).unwrap();
        let authorization_request = authorization_request
            .as_siopv2_authorization_request()
            .expect("a SIOPv2 authorization request")
            .clone();

        let provider_manager = ProviderManager::new(
            Arc::new(Subject::test_subject().await),
            vec!["did:key", "did:jwk"],
            vec![Algorithm::ES256, Algorithm::EdDSA],
        )
        .unwrap();
        let authorization_response = provider_manager
            .generate_response(&authorization_request, Default::default())
            .await
            .unwrap();

        let response = app
            .call(
                Request::builder()
                    .method(http::Method::POST)
                    .uri("/redirect")
                    .header(
                        http::header::CONTENT_TYPE,
                        mime::APPLICATION_WWW_FORM_URLENCODED.as_ref(),
                    )
                    .body(Body::from(serde_urlencoded::to_string(authorization_response).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
    }

    #[serial_test::serial]
    #[tokio::test(flavor = "multi_thread")]
    #[tracing_test::traced_test]
    async fn test_redirect_endpoint() {
        let mock_server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/ssi-events-subscriber"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&mock_server)
            .await;

        let target_url = format!("{}/ssi-events-subscriber", mock_server.uri());

        let event_bus = shared_kernel::event_bus::EventBusHandle::new(1024);
        drop(
            bc_event_publishing::infrastructure::http::HttpEventPublisherWorker::new_allowing_local_network(
                "test-pub".to_string(),
                &bc_event_publishing::domain::event_publisher::config::EventPublisherFilter {
                    types: vec!["com.impierce.unicore.verification.presentation.verified".to_string()],
                },
                bc_event_publishing::domain::event_publisher::config::HttpPublisherConfig {
                    target_url,
                    headers: None,
                },
                &event_bus,
            )
            .unwrap()
            .spawn(),
        );

        let verification_state =
            Arc::new(verification_state(&InMemory, VerificationServices::default().await, &event_bus).await);

        let mut app = router(verification_state);

        let state = siopv2_authorization_request(&mut app).await;
        redirect(&mut app, state).await;

        // Wait for the request to arrive at the mock server endpoint.
        std::thread::sleep(std::time::Duration::from_millis(100));

        // Assert that the event was dispatched to the target URL.
        assert!(mock_server.received_requests().await.unwrap().len() == 1);
    }

    #[rstest::rstest]
    #[case::unknown_state("id_token=&state=unknown", false, StatusCode::NOT_FOUND)]
    #[case::invalid_id_token("id_token=&state={state}", true, StatusCode::BAD_REQUEST)]
    #[case::invalid_vp_token("vp_token=%7B%7D&state={state}", true, StatusCode::BAD_REQUEST)]
    #[serial_test::serial]
    #[tokio::test(flavor = "multi_thread")]
    async fn invalid_authorization_responses_are_client_errors(
        #[case] form: &str,
        #[case] existing_authorization_request: bool,
        #[case] expected_status: StatusCode,
    ) {
        let bus = shared_kernel::event_bus::EventBusHandle::new(1024);
        let verification_state =
            Arc::new(verification_state(&InMemory, VerificationServices::default().await, &bus).await);

        let mut app = router(verification_state);

        let form = if existing_authorization_request {
            let form_url_encoded_authorization_request = authorization_requests(&mut app).await;
            let state = form_url_encoded_authorization_request.split("%2F").last().unwrap();
            form.replace("{state}", state)
        } else {
            form.to_string()
        };

        let response = app
            .call(
                Request::builder()
                    .method(http::Method::POST)
                    .uri("/redirect")
                    .header(
                        http::header::CONTENT_TYPE,
                        mime::APPLICATION_WWW_FORM_URLENCODED.as_ref(),
                    )
                    .body(Body::from(form))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), expected_status);
    }

    /// Security regression: a SIOPv2 authorization response must be rejected when its ID Token does not match the
    /// request. `VerifyAuthorizationResponse` checks the ID Token signature only, never its `nonce`, `aud` or `exp`,
    /// so an old or foreign-audience ID Token can be replayed against any pending request whose `state` is known.
    #[serial_test::serial]
    #[tokio::test(flavor = "multi_thread")]
    async fn redirect_rejects_a_siopv2_id_token_with_wrong_nonce_audience_and_expiry() {
        use crate::tests::ForeignKey;

        let event_bus = shared_kernel::event_bus::EventBusHandle::new(1024);
        let verification_state =
            Arc::new(verification_state(&InMemory, VerificationServices::default().await, &event_bus).await);
        let mut app = router(verification_state);

        // A pending SIOPv2 request; the attacker learns its `state` (it travels in the request URL / QR code).
        let form_url_encoded_authorization_request = authorization_requests(&mut app).await;
        let state = form_url_encoded_authorization_request
            .split("%2F")
            .last()
            .unwrap()
            .to_string();
        request(&mut app, state.clone()).await;

        // A self-signed ID Token with a nonce the verifier never issued, an audience that is not this verifier, and
        // an expiry in the distant past (2010). Only the signature is genuine.
        let holder = ForeignKey::new();
        let forged_id_token = holder.sign(serde_json::json!({
            "iss": holder.did(),
            "sub": holder.did(),
            "aud": "https://attacker.example/not-this-verifier",
            "nonce": "nonce-the-verifier-never-issued",
            "exp": 1_262_304_000,
            "iat": 1_262_304_000,
        }));

        let body = format!(
            "id_token={}&state={}",
            urlencoding::encode(&forged_id_token),
            urlencoding::encode(&state),
        );

        let response = app
            .call(
                Request::builder()
                    .method(http::Method::POST)
                    .uri("/redirect")
                    .header(
                        http::header::CONTENT_TYPE,
                        mime::APPLICATION_WWW_FORM_URLENCODED.as_ref(),
                    )
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(
            response.status(),
            StatusCode::BAD_REQUEST,
            "a SIOPv2 ID Token with a wrong nonce, audience and expiry must be rejected"
        );
    }
}
