use crate::v0::{
    issuance::{credential_issuer::protocol_request, error::PublicError, state::IssuanceState},
    openapi::PROTOCOL_TAG,
};
use axum::{
    extract::{rejection::JsonRejection, Json, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use axum_auth::AuthBearer;
use oid4vci::credential_request::CredentialRequest;
use oid4vci::errors::CredentialErrorResponse;
use oid4vci::{credential_response::CredentialResponse, errors::OID4VCError};
use std::sync::Arc;

/// Issue credentials
///
/// Issues the credentials of an offer in exchange for a valid access token and key proofs, as defined by
/// [OpenID4VCI](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#name-credential-endpoint).
#[utoipa::path(
    post,
    path = "/openid4vci/credential",
    operation_id = "openid4vci_credential",
    tags = ["OpenID4VCI", PROTOCOL_TAG],
    security(("access_token" = [])),
    request_body(content = CredentialRequest, content_type = "application/json"),
    responses(
        (status = 200, description = "Credentials issued", body = CredentialResponse),
        (
            status = 400,
            description = "The credential request is invalid",
            body = OID4VCError<CredentialErrorResponse>,
        ),
        (
            status = 401,
            description = "The access token is missing (`WWW-Authenticate: Bearer`, empty body), or invalid or expired",
            content_type = "application/json",
            headers(("WWW-Authenticate" = String, description = "`Bearer` without an access token, otherwise `Bearer error=\"invalid_token\"`")),
            example = json!({"error": "invalid_token"}),
        ),
        (status = 415, description = "The request body is not `application/json`"),
        (status = 503, description = "A write of the request conflicted with another one recorded at the same time (`persistence#aggregate-conflict`); ask again with a new nonce"),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn credential(
    State(state): State<Arc<IssuanceState>>,
    bearer: Result<AuthBearer, axum_auth::Rejection>,
    credential_request: Result<Json<CredentialRequest>, JsonRejection>,
) -> Result<Response, PublicError> {
    let (access_token, credential_request) = protocol_request(bearer, credential_request, || {
        CredentialErrorResponse::InvalidCredentialRequest.into()
    })?;
    let credential_response = state
        .issuance
        .issue_credentials(&state.access(None), &access_token, credential_request)
        .await?;
    Ok((StatusCode::OK, Json(credential_response)).into_response())
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::tests::{holder_did, key_proof, OFFER_ID};
    use crate::v0::authorization;
    use crate::v0::authorization::authorization_server::token::tests::token;
    use crate::v0::issuance::test_utils::{
        generate_nonce, indices_added, initialize, integration_event_stream, issuance_state, issuance_state_with,
        stable_claims, TestIssuance,
    };
    use crate::v0::issuance::{
        credentials::tests::{create_test_template_with_auth, credentials_with_template, setup_library_state},
        credentials::CredentialsEndpointRequest,
        offers::tests::offers,
        router,
    };
    use crate::API_VERSION;
    use axum::{
        body::Body,
        http::{self, Request},
        Router,
    };
    use bc_issuance::credential::CredentialExpiry;
    use bc_issuance::templates::SigningAtCreationPolicy;
    use oid4vc_core::utils::jwt::get_unverified_jwt_claims;
    use rstest::rstest;
    use serde_json::{json, Value};
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::sync::Mutex;
    use tower::ServiceExt;
    use wiremock::{
        matchers::{method, path},
        Mock, MockServer, ResponseTemplate,
    };

    const CREDENTIAL_JWT: &str = "eyJ0eXAiOiJKV1QiLCJhbGciOiJFZERTQSIsImtpZCI6ImRpZDprZXk6ejZNa2dFODROQ01wTWVBeDlqSzljZjVXNEc4Z2NaOXh1d0p2RzFlN3dOazhLQ2d0I3o2TWtnRTg0TkNNcE1lQXg5aks5Y2Y1VzRHOGdjWjl4dXdKdkcxZTd3Tms4S0NndCJ9.eyJpc3MiOiJkaWQ6a2V5Ono2TWtnRTg0TkNNcE1lQXg5aks5Y2Y1VzRHOGdjWjl4dXdKdkcxZTd3Tms4S0NndCIsInN1YiI6ImRpZDprZXk6ejZNa2lpZXlvTE1TVnNKQVp2N0pqZTV3V1NrREV5bVVna3lGOGtiY3JqWnBYM3FkIiwibmJmIjoxMjYyMzA0MDAwLCJpYXQiOjEyNjIzMDQwMDAsImp0aSI6InVybjp1dWlkOjEyM2U0NTY3LWU4OWItMTJkMy1hNDU2LTQyNjYxNDE3NDAwMCIsInZjIjp7ImNyZWRlbnRpYWxTdWJqZWN0Ijp7ImZpcnN0X25hbWUiOiJGZXJyaXMiLCJsYXN0X25hbWUiOiJSdXN0YWNlYW4iLCJpZCI6ImRpZDprZXk6ejZNa2lpZXlvTE1TVnNKQVp2N0pqZTV3V1NrREV5bVVna3lGOGtiY3JqWnBYM3FkIn0sInR5cGUiOlsiVmVyaWZpYWJsZUNyZWRlbnRpYWwiXSwiaWQiOiJ1cm46dXVpZDoxMjNlNDU2Ny1lODliLTEyZDMtYTQ1Ni00MjY2MTQxNzQwMDAiLCJuYW1lIjoiVmVyaWZpYWJsZSBDcmVkZW50aWFsIiwiaXNzdWVyIjp7Im5hbWUiOiJVbmlDb3JlIiwiaWQiOiJkaWQ6a2V5Ono2TWtnRTg0TkNNcE1lQXg5aks5Y2Y1VzRHOGdjWjl4dXdKdkcxZTd3Tms4S0NndCJ9LCJAY29udGV4dCI6WyJodHRwczovL3d3dy53My5vcmcvMjAxOC9jcmVkZW50aWFscy92MSIseyJsb2dvX3VyaSI6eyJAaWQiOiJodHRwczovL3d3dy5pYW5hLm9yZy9hc3NpZ25tZW50cy9qd3QjbG9nb191cmkiLCJAdHlwZSI6IkBpZCJ9fV0sImlzc3VhbmNlRGF0ZSI6IjIwMTAtMDEtMDFUMDA6MDA6MDBaIiwidmFsaWRGcm9tIjoiMjAxMC0wMS0wMVQwMDowMDowMFoiLCJjcmVkZW50aWFsU3RhdHVzIjp7InR5cGUiOiJzdGF0dXNsaXN0K2p3dCIsImlkIjoiaHR0cHM6Ly9teS1kb21haW4uZXhhbXBsZS5vcmcvaWV0Zi1vYXV0aC10b2tlbi1zdGF0dXMtbGlzdC8wIiwidXJpIjoiaHR0cHM6Ly9teS1kb21haW4uZXhhbXBsZS5vcmcvaWV0Zi1vYXV0aC10b2tlbi1zdGF0dXMtbGlzdC8wIiwiaWR4IjoxMjN9fSwic3RhdHVzIjp7InN0YXR1c19saXN0Ijp7ImlkeCI6MTIzLCJ1cmkiOiJodHRwczovL215LWRvbWFpbi5leGFtcGxlLm9yZy9pZXRmLW9hdXRoLXRva2VuLXN0YXR1cy1saXN0LzAifX19.COxDXhB4zmiP79bU2wVGCWXMjk24z38vCjC8j23sXjaEhzvsCr_v_HuhPDVh3pkNzcF09tULDZiwjg0tgM19Cw";
    const DEFAULT_EXTERNAL_SERVER_RESPONSE_TIMEOUT_MS: u64 = 1000;

    /// The claims of `CREDENTIAL_JWT`, but for the test holder's `did:key`: the DID of the key of its proofs, without the
    /// values that differ from one issuance to the next.
    async fn credential_jwt_claims_for_holder() -> Value {
        let claims = get_unverified_jwt_claims(&json!(CREDENTIAL_JWT))
            .unwrap()
            .to_string()
            .replace(
                "did:key:z6MkiieyoLMSVsJAZv7Jje5wWSkDEymUgkyF8kbcrjZpX3qd",
                &holder_did("did:key").await,
            );
        stable_claims(serde_json::from_str(&claims).unwrap())
    }

    trait CredentialEventTrigger {
        async fn prepare_credential_event_trigger(
            &self,
            app: Arc<Mutex<Option<Router>>>,
            template_id: String,
            is_self_signed: bool,
            delay: u64,
        );
    }

    // Adds a method to `MockServer` which can be used to mount a mock endpoint that will be triggered when a
    // `request_verified` integration event is dispatched from the `UniCore` server. The `MockServer` used in this test
    // module must be seen as a representation of an outside backend server.
    impl CredentialEventTrigger for MockServer {
        async fn prepare_credential_event_trigger(
            &self,
            app: Arc<Mutex<Option<Router>>>,
            template_id: String,
            is_self_signed: bool,
            delay: u64,
        ) {
            let runtime = tokio::runtime::Handle::current();
            Mock::given(method("POST"))
                .and(path("/ssi-events-subscriber"))
                .and(move |request: &wiremock::Request| {
                    let cloud_event: shared_kernel::event_bus::CloudEvent = request.body_json().unwrap();
                    if cloud_event.event_type != "com.impierce.unicore.issuance.credential.request_verified" {
                        return false;
                    }
                    let data = cloud_event.data.unwrap();
                    let offer_id = data["offer_id"].as_str().unwrap().to_string();
                    let subject_id = data["subject_id"].clone();
                    let app_clone = app.clone();
                    let template_id = template_id.clone();

                    // The backend answers in a task of the test's runtime, which drives the database clients of the
                    // contexts; this matcher only receives the event.
                    runtime.spawn(async move {
                        let app_clone = app_clone.lock().await.take().unwrap();

                        // This assertion is a representation of the 'outside' backend server retrieving the
                        // data that corresponds to the `offer_id`.
                        assert_eq!(offer_id, OFFER_ID);

                        // The 'backend' server can either opt for an already signed credential...
                        let credentials_endpoint_request = if is_self_signed {
                            CredentialsEndpointRequest {
                                template_id: template_id.clone(),
                                offer_id: offer_id.clone(),
                                credential: json!(CREDENTIAL_JWT),
                                is_signed: true,
                                expires_at: Some(CredentialExpiry::Never),
                            }
                        } else {
                            // ...or else, submitting the data that will be signed inside `UniCore`.
                            CredentialsEndpointRequest {
                                template_id: template_id.clone(),
                                offer_id: offer_id.clone(),
                                credential: json!({
                                    "credentialSubject": {
                                        "first_name": "Ferris",
                                        "last_name": "Rustacean",
                                        "id": subject_id
                                    }
                                }),
                                is_signed: false,
                                expires_at: Some(CredentialExpiry::Never),
                            }
                        };

                        tokio::time::sleep(Duration::from_millis(delay)).await;

                        // Sends the `CredentialsRequest` to the `credentials` endpoint.
                        app_clone
                            .oneshot(
                                Request::builder()
                                    .method(http::Method::POST)
                                    .uri(format!("{API_VERSION}/credentials"))
                                    .header(http::header::CONTENT_TYPE, mime::APPLICATION_JSON.as_ref())
                                    .body(Body::from(serde_json::to_vec(&credentials_endpoint_request).unwrap()))
                                    .unwrap(),
                            )
                            .await
                            .unwrap();
                    });

                    true
                })
                .respond_with(ResponseTemplate::new(200))
                .mount(self)
                .await;
        }
    }

    /// Asks the credential endpoint for the credential of `template_id` with a fresh nonce and the access token, and
    /// answers with the access token and the notification ID of the credential.
    pub(crate) async fn credential(
        issuance_app: &mut Router,
        issuance_state: &TestIssuance,
        template_id: &str,
        access_token: String,
        external_server: Option<MockServer>,
    ) -> (String, String) {
        let nonce = generate_nonce(issuance_state).await;
        let proof = key_proof("did:key", Some(holder_did("did:key").await), &nonce).await;

        let response = issuance_app
            .clone()
            .oneshot(
                Request::builder()
                    .method(http::Method::POST)
                    .uri("/openid4vci/credential")
                    .header(http::header::CONTENT_TYPE, mime::APPLICATION_JSON.as_ref())
                    .header(http::header::AUTHORIZATION, format!("Bearer {access_token}"))
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "credential_configuration_id": template_id,
                            "proofs": { "jwt": [proof] }
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers().get("Content-Type").unwrap(), "application/json");

        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            stable_claims(get_unverified_jwt_claims(&body["credentials"][0]["credential"]).unwrap()),
            credential_jwt_claims_for_holder().await
        );

        if let Some(external_server) = external_server {
            // Assert that the event was dispatched to the target URL.
            assert!(external_server.received_requests().await.unwrap().len() == 1);
        }

        let notification_id = body.get("notification_id").and_then(|v| v.as_str()).unwrap();

        (access_token, notification_id.to_string())
    }

    struct SignsEveryTemplateAtCreation;

    #[async_trait::async_trait]
    impl SigningAtCreationPolicy for SignsEveryTemplateAtCreation {
        async fn signs_at_creation(&self, _template_id: &str) -> bool {
            true
        }
    }

    #[rstest]
    #[case::pre_authorized_code(true, false, false, false, 0, false)]
    #[case::authorization_code(false, false, false, false, 0, false)]
    #[case::with_external_server(true, false, true, false, 0, false)]
    #[case::with_anonymous_access(true, true, false, false, 0, false)]
    #[case::with_external_server_and_self_signed_credential(true, false, true, true, 0, false)]
    #[case::signed_at_creation(true, false, false, false, 0, true)]
    #[should_panic(expected = "assertion `left == right` failed\n  left: 500\n right: 200")]
    #[case::should_panic_due_to_timeout(true, false, true, false, DEFAULT_EXTERNAL_SERVER_RESPONSE_TIMEOUT_MS + 100, false)]
    #[serial_test::serial]
    #[tokio::test(flavor = "multi_thread")]
    #[tracing_test::traced_test]
    async fn test_credential_endpoint(
        #[case] is_pre_authorized: bool,
        #[case] with_anonymous_access: bool,
        #[case] with_external_server: bool,
        #[case] is_self_signed: bool,
        #[case] delay: u64,
        #[case] signs_at_creation: bool,
    ) {
        let issuance_state = issuance_state_with(|settings| {
            if signs_at_creation {
                settings.signing_at_creation = Arc::new(SignsEveryTemplateAtCreation);
            }
        })
        .await;
        initialize(&issuance_state).await;
        let stream = integration_event_stream(&issuance_state).await;
        let external_server = if with_external_server {
            let external_server = MockServer::start().await;

            let target_url = format!("{}/ssi-events-subscriber", external_server.uri());

            drop(
                bc_event_publishing::infrastructure::http::HttpEventPublisherWorker::new_allowing_local_network(
                    "test-pub".to_string(),
                    &bc_event_publishing::domain::event_publisher::config::EventPublisherFilter {
                        types: vec!["com.impierce.unicore.issuance.credential.request_verified".to_string()],
                    },
                    bc_event_publishing::domain::event_publisher::config::HttpPublisherConfig {
                        target_url,
                        headers: None,
                    },
                    stream.as_ref(),
                )
                .unwrap()
                .spawn(),
            );
            Some(external_server)
        } else {
            None
        };

        let library_state = setup_library_state(&issuance_state).await;
        let template_id = create_test_template_with_auth(&library_state, is_pre_authorized).await;

        let nonce = generate_nonce(&issuance_state).await;

        let mut issuance_app = router(issuance_state.clone());

        if let Some(external_server) = &external_server {
            external_server
                .prepare_credential_event_trigger(
                    Arc::new(Mutex::new(Some(issuance_app.clone()))),
                    template_id.clone(),
                    is_self_signed,
                    delay,
                )
                .await;
        }

        // When `with_external_server` is false, then the credentials endpoint does not need to be called before the
        // start of the flow, since the `external_server` will do this once it is triggered by the
        // `CredentialRequestVerified` event.
        if !with_external_server {
            credentials_with_template(&mut issuance_app, &template_id).await;
        }

        let grants = offers(&mut issuance_app, &template_id).await.unwrap();

        let (mut authorization_app, _authorization_database) =
            authorization::tests::authorization_app(&issuance_state).await;

        let access_token: String = token(&mut authorization_app, is_pre_authorized, grants).await;
        let jwt = if with_anonymous_access {
            // With anonymous access to the token endpoint, the proof has no `iss` (OpenID4VCI 1.0, Appendix F.1).
            key_proof("did:jwk", None, &nonce).await
        } else {
            key_proof("did:key", Some(holder_did("did:key").await), &nonce).await
        };

        let response = issuance_app
            .oneshot(
                Request::builder()
                    .method(http::Method::POST)
                    .uri("/openid4vci/credential")
                    .header(http::header::CONTENT_TYPE, mime::APPLICATION_JSON.as_ref())
                    .header(http::header::AUTHORIZATION, format!("Bearer {access_token}"))
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "credential_configuration_id": template_id,
                            "proofs": {
                                "jwt":[jwt]
                            }
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers().get("Content-Type").unwrap(), "application/json");

        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let body: Value = serde_json::from_slice(&body).unwrap();

        if with_anonymous_access {
            // Without `iss`, the credential is still bound to the holder: the DID of the key of its proof.
            let credential = get_unverified_jwt_claims(&body["credentials"][0]["credential"]).unwrap();
            assert_eq!(credential["sub"], json!(holder_did("did:jwk").await));
        } else if is_self_signed {
            assert_eq!(body["credentials"][0]["credential"], json!(CREDENTIAL_JWT));
        } else {
            assert_eq!(
                stable_claims(get_unverified_jwt_claims(&body["credentials"][0]["credential"]).unwrap()),
                credential_jwt_claims_for_holder().await
            );
        }

        // The credential keeps the status-list index it got when it was signed.
        if !is_self_signed {
            assert_eq!(indices_added(&issuance_state).await, 1);
        }

        if let Some(external_server) = external_server {
            // Assert that the event was dispatched to the target URL.
            assert!(external_server.received_requests().await.unwrap().len() == 1);
        }
    }

    #[rstest]
    #[case::credential_offer(false)]
    #[case::public_offer(true)]
    #[serial_test::serial]
    #[tokio::test(flavor = "multi_thread")]
    async fn credential_offer_belongs_to_holder_of_first_verified_request(#[case] is_public_offer: bool) {
        let issuance_state = issuance_state().await;
        initialize(&issuance_state).await;

        let library_state = setup_library_state(&issuance_state).await;
        let template_id = create_test_template_with_auth(&library_state, true).await;

        let mut issuance_app = router(issuance_state.clone());
        credentials_with_template(&mut issuance_app, &template_id).await;
        let grants = offers(&mut issuance_app, &template_id).await.unwrap();

        if is_public_offer {
            // The template has claims that are no constants, which `POST /v0/create-public-offer` refuses.
            issuance_state
                .issuance()
                .record_public_offer_unchecked(&bc_issuance::access::Access::internal(), OFFER_ID, &template_id)
                .await
                .unwrap();
        }

        let (mut authorization_app, _authorization_database) =
            authorization::tests::authorization_app(&issuance_state).await;
        let access_token: String = token(&mut authorization_app, true, grants).await;

        let request_credential = |did_method: &'static str, iss: Option<String>| {
            let issuance_app = issuance_app.clone();
            let issuance_state = &issuance_state;
            let access_token = access_token.clone();
            let template_id = template_id.clone();
            async move {
                let nonce = generate_nonce(issuance_state).await;
                let proof = key_proof(did_method, iss, &nonce).await;
                let response = issuance_app
                    .oneshot(
                        Request::builder()
                            .method(http::Method::POST)
                            .uri("/openid4vci/credential")
                            .header(http::header::CONTENT_TYPE, mime::APPLICATION_JSON.as_ref())
                            .header(http::header::AUTHORIZATION, format!("Bearer {access_token}"))
                            .body(Body::from(
                                serde_json::to_vec(&json!({
                                    "credential_configuration_id": template_id,
                                    "proofs": { "jwt": [proof] }
                                }))
                                .unwrap(),
                            ))
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                let status = response.status();
                let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
                (status, serde_json::from_slice::<Value>(&body).unwrap_or_default())
            }
        };

        let holder = holder_did("did:key").await;
        let other_holder = holder_did("did:jwk").await;
        let subject =
            |body: &Value| get_unverified_jwt_claims(&body["credentials"][0]["credential"]).unwrap()["sub"].clone();

        // The first holder redeems the offer.
        let (status, body) = request_credential("did:key", Some(holder.clone())).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(subject(&body), json!(holder));

        // Another holder (the `did:jwk` key), also when its proof claims the first holder's DID as `iss`. A Public
        // Offer issues to it a credential of its own.
        for iss in [None, Some(holder.clone())] {
            let (status, body) = request_credential("did:jwk", iss).await;
            if is_public_offer {
                assert_eq!(status, StatusCode::OK);
                assert_eq!(subject(&body), json!(other_holder));
            } else {
                assert_eq!(status, StatusCode::BAD_REQUEST);
                assert_eq!(body["error"], "credential_request_denied");
            }
        }

        // The first holder again, also without `iss`.
        let (status, body) = request_credential("did:key", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(subject(&body), json!(holder));
    }

    /// Security regression: the credential endpoint must reject an access token signed by a key that is not an
    /// issuer key of this instance, even when `iss`, `aud` and `exp` are correct. Otherwise a forged token
    /// with `issuer_state` set to a known offer id would collect that offer's credential with no pre-authorized
    /// code, transaction code or consent. An attacker learns the offer id from the credential offer (e.g. a QR code).
    #[tokio::test(flavor = "multi_thread")]
    #[serial_test::serial]
    async fn credential_endpoint_rejects_a_foreign_signed_access_token() {
        use crate::tests::ForeignKey;

        let issuance_state = issuance_state().await;
        initialize(&issuance_state).await;

        let library_state = setup_library_state(&issuance_state).await;
        let template_id = create_test_template_with_auth(&library_state, true).await;
        let nonce = generate_nonce(&issuance_state).await;

        let mut issuance_app = router(issuance_state.clone());

        // A normal setup: attach a credential and publish the offer addressed by `OFFER_ID`.
        credentials_with_template(&mut issuance_app, &template_id).await;
        offers(&mut issuance_app, &template_id).await;

        // The attacker never obtains a legitimate token. They sign one with their own key, correct `iss`/`aud`/`exp`,
        // and `issuer_state` pointing at the known offer.
        let attacker = ForeignKey::new();
        let public_url = agent_shared::config::config().public_url.to_string();
        let forged = attacker.sign(json!({
            "iss": public_url,
            "sub": "user_id",
            "aud": public_url,
            "exp": 99_999_999_999u64,
            "iat": 0,
            "jti": "forged-by-foreign-key",
            "client_id": attacker.did(),
            "issuer_state": OFFER_ID,
        }));

        let proof = key_proof("did:key", Some(holder_did("did:key").await), &nonce).await;
        let response = issuance_app
            .oneshot(
                Request::builder()
                    .method(http::Method::POST)
                    .uri("/openid4vci/credential")
                    .header(http::header::CONTENT_TYPE, mime::APPLICATION_JSON.as_ref())
                    .header(http::header::AUTHORIZATION, format!("Bearer {forged}"))
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "credential_configuration_id": template_id,
                            "proofs": { "jwt": [proof] }
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "an access token signed by a key UniCore does not control must be rejected"
        );
    }
}
