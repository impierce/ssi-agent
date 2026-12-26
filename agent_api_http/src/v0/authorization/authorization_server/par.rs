use crate::v0::authorization::AuthorizationState;
use crate::{
    utils::StringifiedForm,
    v0::{issuance::error::PublicError, openapi::PROTOCOL_TAG},
};
use agent_shared::sensitive_logging::{sensitive, sensitive_debug};
use axum::{
    extract::{Json, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use oid4vci::{
    authorization_request::AuthorizationRequest,
    errors::{OID4VCError, TokenErrorResponse},
    interactive_authorization_response::InteractiveAuthorizationResponse,
    wallet::PushedAuthorizationResponse,
    InteractiveAuthorizationFollowUpRequest, InteractiveAuthorizationRequest,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tracing::debug;

#[derive(Serialize, Deserialize, Debug, Clone, utoipa::ToSchema)]
#[serde(untagged)]
pub enum AuthorizationRequestDto {
    InteractiveAuthorizationRequest(InteractiveAuthorizationRequest),
    FollowUpInteractiveAuthorizationRequest(InteractiveAuthorizationFollowUpRequest),
    PushedAuthorizationRequest(AuthorizationRequest),
}

/// Push an authorization request
///
/// Handles the Pushed Authorization Request (PAR) endpoint as defined by
/// [RFC 9126](https://www.rfc-editor.org/rfc/rfc9126.html), as well as the Interactive Authorization Request flow
/// as defined in OpenID4VCI 1.1.
///
/// Nested values, such as `authorization_details`, are JSON-encoded form values.
#[utoipa::path(
    post,
    path = "/auth/par",
    operation_id = "auth_par",
    tags = ["OAuth 2.0", PROTOCOL_TAG],
    request_body(content = AuthorizationRequestDto, content_type = "application/x-www-form-urlencoded"),
    responses(
        (
            status = 200,
            description = "Interactive authorization response to an initial or follow-up interactive authorization request",
            body = InteractiveAuthorizationResponse,
        ),
        (status = 201, description = "Pushed authorization response", body = PushedAuthorizationResponse),
        (
            status = 400,
            description = "The request body is not `application/x-www-form-urlencoded`, or the authorization request is invalid or too large to be kept",
        ),
        (status = 401, description = "The client is invalid", body = OID4VCError<TokenErrorResponse>),
        (status = 422, description = "The request body is not a valid authorization request"),
        (status = 503, description = "The interactive authorization request, or its OpenID4VP request, conflicted with another write; nothing was written, try again"),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn par(
    State(state): State<Arc<AuthorizationState>>,
    StringifiedForm(authorization_request): StringifiedForm<AuthorizationRequestDto>,
) -> Result<Response, PublicError> {
    match authorization_request {
        AuthorizationRequestDto::InteractiveAuthorizationRequest(interactive_authorization_request) => {
            debug!(
                request = sensitive_debug(&interactive_authorization_request),
                "Received interactive authorization request"
            );

            let interactive_authorization_response = state
                .authorization
                .interactive_authorization_request(interactive_authorization_request)
                .await?;

            Ok((StatusCode::OK, Json(interactive_authorization_response)).into_response())
        }
        AuthorizationRequestDto::FollowUpInteractiveAuthorizationRequest(InteractiveAuthorizationFollowUpRequest {
            auth_session,
            openid4vp_response,
            code_verifier,
        }) => {
            debug!(
                auth_session = sensitive(&auth_session),
                openid4vp_response = sensitive_debug(&openid4vp_response),
                "Received follow-up interactive authorization request"
            );

            let interactive_authorization_follow_up_response = state
                .authorization
                .interactive_authorization_follow_up(auth_session, openid4vp_response, code_verifier)
                .await?;

            Ok((StatusCode::OK, Json(interactive_authorization_follow_up_response)).into_response())
        }
        AuthorizationRequestDto::PushedAuthorizationRequest(pushed_authorization_request) => {
            debug!(
                request = sensitive_debug(&pushed_authorization_request),
                "Received pushed authorization request"
            );

            let authorization_response = state
                .authorization
                .push_authorization_request(pushed_authorization_request)
                .await?;

            Ok((StatusCode::CREATED, Json(authorization_response)).into_response())
        }
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::tests::TEMPLATE_ID;
    use crate::v0::authorization::tests::{authorization_app, code_challenge};
    use crate::v0::issuance::router;
    use crate::v0::issuance::test_utils::{initialize, issuance_state};
    use crate::v0::{
        authorization,
        issuance::{
            credentials::tests::{create_test_template_with_auth, credentials, setup_library_state},
            offers::tests::offers,
        },
    };
    use axum::{
        body::Body,
        http::{self, Request},
        Router,
    };
    use bc_authorization::values::{INTERACTION_TYPE_OPENID4VP, UNIME_CLIENT_ID, UNIME_REDIRECT_URI};
    use oid4vc_core::utils::form_urlencoded::to_form_urlencoded_string;
    use oid4vci::{
        authorization_details::{AuthorizationDetailsObject, OpenidCredential},
        authorization_request::CodeChallengeMethod,
        credential_offer::AuthorizationCode,
        wallet::PushedAuthorizationResponse,
        InteractiveAuthorizationResponse, InteractiveAuthorizationStatus,
    };
    use serde_json::json;
    use tower::Service as _;
    use verification_authorization::VerificationAuthorizationAdapter;

    pub async fn par(app: &mut Router, issuer_state: String) -> String {
        let response = app
            .call(
                Request::builder()
                    .method(http::Method::POST)
                    .uri("/auth/par")
                    .header(
                        http::header::CONTENT_TYPE,
                        mime::APPLICATION_WWW_FORM_URLENCODED.as_ref(),
                    )
                    .body(Body::from(
                        to_form_urlencoded_string(&json!(AuthorizationRequest {
                            response_type: "code".to_string(),
                            state: Some("test_state".to_string()),
                            client_id: UNIME_CLIENT_ID.to_string(),
                            redirect_uri: Some(UNIME_REDIRECT_URI.parse().unwrap()),
                            code_challenge: Some(code_challenge()),
                            code_challenge_method: Some(CodeChallengeMethod::S256),
                            scope: Some("openid profile".to_string()),
                            issuer_state: Some(issuer_state),
                            authorization_details: Some(vec![AuthorizationDetailsObject {
                                r#type: OpenidCredential::Type,
                                locations: None,
                                credential_configuration_id: "configuration_id".to_string(),
                                credential_identifiers: None,
                                claims: None,
                            }]),
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::CREATED);
        assert_eq!(response.headers().get("Content-Type").unwrap(), "application/json");

        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let pushed_authorization_response: PushedAuthorizationResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(pushed_authorization_response.expires_in, 3600);

        pushed_authorization_response.request_uri
    }

    pub async fn interactive_authorization_request(
        app: &mut Router,
        issuer_state: String,
    ) -> InteractiveAuthorizationResponse {
        let response = app
            .call(
                Request::builder()
                    .method(http::Method::POST)
                    .uri("/auth/par")
                    .header(
                        http::header::CONTENT_TYPE,
                        mime::APPLICATION_WWW_FORM_URLENCODED.as_ref(),
                    )
                    .body(Body::from(
                        to_form_urlencoded_string(&json!(InteractiveAuthorizationRequest {
                            authorization_request: AuthorizationRequest {
                                response_type: "code".to_string(),
                                state: Some("test_state".to_string()),
                                client_id: UNIME_CLIENT_ID.to_string(),
                                redirect_uri: Some(UNIME_REDIRECT_URI.parse().unwrap()),
                                code_challenge: Some(code_challenge()),
                                code_challenge_method: Some(CodeChallengeMethod::S256),
                                scope: None,
                                issuer_state: Some(issuer_state),
                                authorization_details: Some(vec![AuthorizationDetailsObject {
                                    r#type: OpenidCredential::Type,
                                    locations: None,
                                    credential_configuration_id: "configuration_id".to_string(),
                                    credential_identifiers: None,
                                    claims: None,
                                }]),
                            },
                            interaction_types_supported: INTERACTION_TYPE_OPENID4VP.to_string(),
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
        let interactive_authorization_response: InteractiveAuthorizationResponse =
            serde_json::from_slice(&body).unwrap();

        let response = app
            .call(
                Request::builder()
                    .method(http::Method::POST)
                    .uri("/auth/par")
                    .header(
                        http::header::CONTENT_TYPE,
                        mime::APPLICATION_WWW_FORM_URLENCODED.as_ref(),
                    )
                    .body(Body::from(
                        to_form_urlencoded_string(&json!(
                            AuthorizationRequestDto::FollowUpInteractiveAuthorizationRequest(
                                InteractiveAuthorizationFollowUpRequest {
                                    auth_session: interactive_authorization_response.auth_session.clone().unwrap(),
                                    openid4vp_response: Some(serde_json::json!({})),
                                    code_verifier: None,
                                },
                            )
                        ))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers().get("Content-Type").unwrap(), "application/json");

        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let interactive_authorization_response: InteractiveAuthorizationResponse =
            serde_json::from_slice(&body).unwrap();

        interactive_authorization_response
    }

    #[serial_test::serial]
    #[tokio::test]
    async fn test_pushed_authorization_request_endpoint() {
        let issuance_state = issuance_state().await;

        initialize(&issuance_state).await;

        let library_state = setup_library_state(&issuance_state).await;
        create_test_template_with_auth(&library_state, false).await;

        let mut app = router(issuance_state.clone());

        credentials(&mut app).await;
        let (authorization_code, _pre_authorized_code) = offers(&mut app, TEMPLATE_ID).await.unwrap();
        let AuthorizationCode { issuer_state, .. } = authorization_code.unwrap();
        let issuer_state = issuer_state.unwrap();

        let (mut app, _database) = authorization_app(&issuance_state).await;

        let _request_uri = par(&mut app, issuer_state).await;
    }

    // TODO: The holder functionality exists but is outdated and not easily integrated in this test structure. Once
    // holder state can be instantiated and initialized here, add holder service and state creation. Consider creating
    // a separate test module or helper that demonstrates holder functionality integration
    #[ignore = "Holder integration requires refactoring test infrastructure to support holder state alongside authorization state"]
    #[serial_test::serial]
    #[tokio::test]
    async fn test_interactive_authorization_request_flow() {
        let issuance_state = issuance_state().await;

        initialize(&issuance_state).await;
        let library_state = setup_library_state(&issuance_state).await;
        create_test_template_with_auth(&library_state, false).await;

        let mut app = router(issuance_state.clone());

        credentials(&mut app).await;
        let (authorization_code, _pre_authorized_code) = offers(&mut app, TEMPLATE_ID).await.unwrap();
        let AuthorizationCode { issuer_state, .. } = authorization_code.unwrap();
        let issuer_state = issuer_state.unwrap();

        let database = bc_authorization::test_database::Database::start().await;
        let verification = crate::v0::verification::authorization_requests::tests::verification(&database).await;
        let authorization_state = crate::v0::authorization::tests::authorization_state_on(
            &database,
            &issuance_state,
            Arc::new(VerificationAuthorizationAdapter::new(verification)),
        )
        .await;
        let mut app = authorization::router(authorization_state);

        let interactive_authorization_request = interactive_authorization_request(&mut app, issuer_state).await;

        assert_eq!(
            interactive_authorization_request.status,
            InteractiveAuthorizationStatus::Ok
        );
        // TODO: more field checks needed on the response
    }

    mod interactive {
        use super::*;
        use bc_authorization::ports::{OpenId4VpPresentationService, PresentationRequestError};
        use bc_authorization::test_database::Database;
        use bc_verification::facade::Verification;
        use bc_verification::test_utils::{dcql_query, Wallet};
        use serde_json::Value;
        use tower::ServiceExt as _;

        async fn app() -> (Router, Database) {
            app_with(|verification_state| Arc::new(VerificationAuthorizationAdapter::new(verification_state))).await
        }

        /// The routes of the authorization context with the presentation service `presentation_service` makes of the
        /// verification context, both on one database.
        async fn app_with(
            presentation_service: impl FnOnce(Arc<Verification>) -> Arc<dyn OpenId4VpPresentationService>,
        ) -> (Router, Database) {
            let issuance_state = issuance_state().await;
            let database = Database::start().await;
            let verification = crate::v0::verification::authorization_requests::tests::verification(&database).await;
            let authorization_state = crate::v0::authorization::tests::authorization_state_on(
                &database,
                &issuance_state,
                presentation_service(verification),
            )
            .await;
            (authorization::router(authorization_state), database)
        }

        fn authorization_request() -> AuthorizationRequest {
            AuthorizationRequest {
                response_type: "code".to_string(),
                state: Some("test_state".to_string()),
                client_id: UNIME_CLIENT_ID.to_string(),
                redirect_uri: Some(UNIME_REDIRECT_URI.parse().unwrap()),
                code_challenge: Some(code_challenge()),
                code_challenge_method: Some(CodeChallengeMethod::S256),
                scope: None,
                issuer_state: None,
                authorization_details: None,
            }
        }

        fn interactive_request(authorization_request: AuthorizationRequest) -> Value {
            json!(InteractiveAuthorizationRequest {
                authorization_request,
                interaction_types_supported: INTERACTION_TYPE_OPENID4VP.to_string(),
            })
        }

        async fn post_par(app: &Router, body: &Value) -> (StatusCode, Value) {
            let response = app
                .clone()
                .oneshot(
                    Request::post("/auth/par")
                        .header(
                            http::header::CONTENT_TYPE,
                            mime::APPLICATION_WWW_FORM_URLENCODED.as_ref(),
                        )
                        .body(Body::from(to_form_urlencoded_string(body).unwrap()))
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = response.status();
            let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();

            (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
        }

        #[tokio::test]
        async fn an_interactive_authorization_request_requires_an_openid4vp_presentation() {
            let (app, _database) = app().await;

            let (status, body) = post_par(&app, &interactive_request(authorization_request())).await;

            assert_eq!(status, StatusCode::OK, "{body}");
            let response: InteractiveAuthorizationResponse = serde_json::from_value(body).unwrap();
            assert_eq!(response.status, InteractiveAuthorizationStatus::RequireInteraction);
            assert!(response.auth_session.is_some());
            assert!(response.openid4vp_request.is_some());
            assert!(response.code.is_none());
        }

        #[tokio::test]
        async fn invalid_interactive_authorization_requests_are_rejected() {
            let (app, _database) = app().await;

            let unsupported_interaction_type = json!(InteractiveAuthorizationRequest {
                authorization_request: authorization_request(),
                interaction_types_supported: "urn:example:unsupported".to_string(),
            });
            let unknown_redirect_uri = interactive_request(AuthorizationRequest {
                redirect_uri: Some("unime://other".parse().unwrap()),
                ..authorization_request()
            });
            let missing_redirect_uri = interactive_request(AuthorizationRequest {
                redirect_uri: None,
                ..authorization_request()
            });
            let unsupported_response_type = interactive_request(AuthorizationRequest {
                response_type: "token".to_string(),
                ..authorization_request()
            });
            let missing_code_challenge_method = interactive_request(AuthorizationRequest {
                code_challenge_method: None,
                ..authorization_request()
            });
            let unsupported_code_challenge_method = interactive_request(AuthorizationRequest {
                code_challenge_method: Some(CodeChallengeMethod::Plain),
                ..authorization_request()
            });

            for (case, body) in [
                ("unsupported interaction type", unsupported_interaction_type),
                ("unknown redirect URI", unknown_redirect_uri),
                ("missing redirect URI", missing_redirect_uri),
                ("unsupported response type", unsupported_response_type),
                ("missing code challenge method", missing_code_challenge_method),
                ("unsupported code challenge method", unsupported_code_challenge_method),
            ] {
                let (status, body) = post_par(&app, &body).await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{case}: {body}");
                assert_eq!(body["error"], "invalid_request", "{case}");
            }
        }

        /// Security regression: a request that announces PKCE (a `code_challenge_method`) but carries no
        /// `code_challenge` must be rejected for a client with `require_pkce`. Otherwise the authorization code it
        /// yields is redeemable with no `code_verifier`, which removes the PKCE binding the client declared.
        #[tokio::test]
        async fn a_pkce_method_without_a_code_challenge_is_rejected() {
            let (app, _database) = app().await;

            let without_code_challenge = AuthorizationRequest {
                code_challenge: None,
                code_challenge_method: Some(CodeChallengeMethod::S256),
                ..authorization_request()
            };

            for (case, body) in [
                ("pushed", json!(without_code_challenge)),
                ("interactive", interactive_request(without_code_challenge)),
            ] {
                let (status, body) = post_par(&app, &body).await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{case}: {body}");
                assert_eq!(body["error"], "invalid_request", "{case}");
            }
        }

        #[tokio::test]
        async fn follow_up_requests_need_a_known_session_and_a_valid_presentation() {
            let (app, _database) = app().await;
            let (_, body) = post_par(&app, &interactive_request(authorization_request())).await;
            let auth_session = body["auth_session"].as_str().unwrap().to_string();

            let unknown_session = json!(InteractiveAuthorizationFollowUpRequest {
                auth_session: "urn:uuid:00000000-0000-0000-0000-000000000000".to_string(),
                openid4vp_response: Some(json!({})),
                code_verifier: None,
            });
            let missing_presentation = json!({ "auth_session": auth_session });
            let invalid_presentation = json!(InteractiveAuthorizationFollowUpRequest {
                auth_session,
                openid4vp_response: Some(json!({})),
                code_verifier: None,
            });

            for (case, body) in [
                ("unknown session", unknown_session),
                ("missing presentation", missing_presentation),
                ("invalid presentation", invalid_presentation),
            ] {
                let (status, body) = post_par(&app, &body).await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{case}: {body}");
                assert_eq!(body["error"], "invalid_request", "{case}");
            }
        }

        #[tokio::test]
        async fn a_verified_presentation_completes_the_interactive_authorization_with_a_code() {
            /// Creates real OpenID4VP requests, but accepts only the presentation `"verified"`.
            struct AcceptingPresentationService(VerificationAuthorizationAdapter);

            #[async_trait::async_trait]
            impl OpenId4VpPresentationService for AcceptingPresentationService {
                async fn create_openid4vp_presentation_request(
                    &self,
                    state: String,
                ) -> Result<Value, PresentationRequestError> {
                    self.0.create_openid4vp_presentation_request(state).await
                }

                async fn verify_openid4vp_response(&self, openid4vp_response: Value) -> anyhow::Result<()> {
                    anyhow::ensure!(openid4vp_response["vp_token"] == "verified");
                    Ok(())
                }
            }

            let (app, _database) = app_with(|verification_state| {
                Arc::new(AcceptingPresentationService(VerificationAuthorizationAdapter::new(
                    verification_state,
                )))
            })
            .await;
            let (_, started) = post_par(&app, &interactive_request(authorization_request())).await;
            let state = started["openid4vp_request"]["state"].clone();

            let (status, body) = post_par(
                &app,
                &follow_up(&started, json!({ "vp_token": "verified", "state": state })),
            )
            .await;

            assert_eq!(status, StatusCode::OK, "{body}");
            let response: InteractiveAuthorizationResponse = serde_json::from_value(body).unwrap();
            assert_eq!(response.status, InteractiveAuthorizationStatus::Ok);
            assert!(response.code.is_some());
            assert_eq!(response.expires_in, Some(600));
            assert!(response.auth_session.is_none());
            assert!(response.openid4vp_request.is_none());
        }

        /// The routes with the adapter over the verification context, asking for the credential the wallet of the tests
        /// holds instead of the eduID credentials.
        async fn app_asking_for_the_example_credential() -> (Router, Database) {
            app_with(|verification| {
                Arc::new(VerificationAuthorizationAdapter::with_dcql_query(
                    verification,
                    dcql_query(&["example-credential"]),
                ))
            })
            .await
        }

        /// The wallet's response to the `OpenID4VP` request of the interactive authorization response `started`.
        async fn presentation(wallet: &Wallet, started: &Value) -> Value {
            let request = &started["openid4vp_request"];
            json!({
                "vp_token": wallet
                    .vp_token(request["nonce"].as_str().unwrap(), request["client_id"].as_str().unwrap())
                    .await,
                "state": request["state"],
            })
        }

        fn follow_up(started: &Value, openid4vp_response: Value) -> Value {
            json!(AuthorizationRequestDto::FollowUpInteractiveAuthorizationRequest(
                InteractiveAuthorizationFollowUpRequest {
                    auth_session: started["auth_session"].as_str().unwrap().to_string(),
                    openid4vp_response: Some(openid4vp_response),
                    code_verifier: None,
                }
            ))
        }

        fn assert_completed_with_a_code(status: StatusCode, body: Value) {
            assert_eq!(status, StatusCode::OK, "{body}");
            let response: InteractiveAuthorizationResponse = serde_json::from_value(body).unwrap();
            assert_eq!(response.status, InteractiveAuthorizationStatus::Ok);
            assert!(response.code.is_some());
        }

        #[tokio::test]
        async fn a_presentation_the_verification_context_verifies_completes_with_a_code() {
            let (app, _database) = app_asking_for_the_example_credential().await;
            let wallet = Wallet::new().await;

            for issuer_state in [None, Some("offer-1".to_string())] {
                let (_, started) = post_par(
                    &app,
                    &interactive_request(AuthorizationRequest {
                        issuer_state: issuer_state.clone(),
                        ..authorization_request()
                    }),
                )
                .await;
                let response = presentation(&wallet, &started).await;

                let (status, body) = post_par(&app, &follow_up(&started, response)).await;

                assert_completed_with_a_code(status, body);
            }
        }

        fn assert_refused(status: StatusCode, body: &Value, case: &str) {
            assert_eq!(status, StatusCode::BAD_REQUEST, "{case}: {body}");
            assert_eq!(body["error"], "invalid_request", "{case}");
        }

        /// Two interactive authorizations with the same issuer state, the second started while the first is pending,
        /// each have an `OpenID4VP` request of their own, with a nonce of its own, and both complete.
        #[tokio::test]
        async fn interactive_authorizations_with_one_issuer_state_complete_each() {
            let (app, _database) = app_asking_for_the_example_credential().await;
            let wallet = Wallet::new().await;
            let request = interactive_request(AuthorizationRequest {
                issuer_state: Some("offer-1".to_string()),
                ..authorization_request()
            });
            let (_, first) = post_par(&app, &request).await;
            let (_, second) = post_par(&app, &request).await;
            assert_ne!(
                first["openid4vp_request"]["state"],
                second["openid4vp_request"]["state"]
            );
            assert_ne!(
                first["openid4vp_request"]["nonce"],
                second["openid4vp_request"]["nonce"]
            );
            assert_ne!(first["openid4vp_request"]["state"], "offer-1");

            for started in [&first, &second] {
                let response = presentation(&wallet, started).await;
                let (status, body) = post_par(&app, &follow_up(started, response)).await;
                assert_completed_with_a_code(status, body);
            }
        }

        /// After an interactive authorization completed, another one with the same issuer state completes too.
        #[tokio::test]
        async fn an_interactive_authorization_after_a_verified_one_completes() {
            let (app, _database) = app_asking_for_the_example_credential().await;
            let wallet = Wallet::new().await;
            let request = interactive_request(AuthorizationRequest {
                issuer_state: Some("offer-1".to_string()),
                ..authorization_request()
            });
            for _ in 0..2 {
                let (_, started) = post_par(&app, &request).await;
                let response = presentation(&wallet, &started).await;
                let (status, body) = post_par(&app, &follow_up(&started, response)).await;
                assert_completed_with_a_code(status, body);
            }
        }

        /// A response to the `OpenID4VP` request of another interactive authorization, which it answers and which
        /// verifies there, is refused; the other authorization completes with it afterwards.
        #[tokio::test]
        async fn a_response_to_the_request_of_another_authorization_is_refused() {
            let (app, _database) = app_asking_for_the_example_credential().await;
            let wallet = Wallet::new().await;
            let (_, first) = post_par(&app, &interactive_request(authorization_request())).await;
            let (_, other) = post_par(&app, &interactive_request(authorization_request())).await;
            let response_to_other = presentation(&wallet, &other).await;

            let (status, body) = post_par(&app, &follow_up(&first, response_to_other.clone())).await;
            assert_refused(status, &body, "response to another request");

            let (status, body) = post_par(&app, &follow_up(&other, response_to_other)).await;
            assert_completed_with_a_code(status, body);
        }

        /// A presentation whose verified event would exceed 64 KiB is refused, and the authorization does not complete;
        /// one with a claim of 60,000 characters fits and completes.
        #[tokio::test]
        async fn a_presentation_too_large_to_be_kept_is_refused() {
            let (app, _database) = app_asking_for_the_example_credential().await;
            let wallet = Wallet::new().await;
            for (length, fits) in [(70_000, false), (60_000, true)] {
                let (_, started) = post_par(&app, &interactive_request(authorization_request())).await;
                let request = &started["openid4vp_request"];
                let claim = "x".repeat(length);
                let response = json!({
                    "vp_token": wallet
                        .vp_token_of(
                            request["nonce"].as_str().unwrap(),
                            request["client_id"].as_str().unwrap(),
                            &[("example-credential", claim.as_str())],
                        )
                        .await,
                    "state": request["state"],
                });

                let (status, body) = post_par(&app, &follow_up(&started, response)).await;

                if fits {
                    assert_completed_with_a_code(status, body);
                } else {
                    assert_refused(status, &body, "presentation too large");
                }
            }
        }

        /// A `SIOPv2` response is no answer to an interactive authorization, also with the `state` of its request.
        #[tokio::test]
        async fn a_siopv2_follow_up_is_refused() {
            let (app, _database) = app_asking_for_the_example_credential().await;
            let wallet = Wallet::new().await;
            let (_, started) = post_par(&app, &interactive_request(authorization_request())).await;
            let request = &started["openid4vp_request"];
            let id_token = wallet
                .id_token(
                    request["client_id"].as_str().unwrap(),
                    request["nonce"].as_str().unwrap(),
                )
                .await;

            let (status, body) = post_par(
                &app,
                &follow_up(&started, json!({ "id_token": id_token, "state": request["state"] })),
            )
            .await;

            assert_refused(status, &body, "SIOPv2 response");
            let response = presentation(&wallet, &started).await;
            let (status, body) = post_par(&app, &follow_up(&started, response)).await;
            assert_completed_with_a_code(status, body);
        }

        /// A follow-up retried after the authorization context failed to write its decision presents the response the
        /// verification context verified already; the adapter takes it again, so that the retry can complete.
        #[tokio::test]
        async fn the_adapter_takes_a_verified_response_again() {
            let database = Database::start().await;
            let verification = crate::v0::verification::authorization_requests::tests::verification(&database).await;
            let adapter =
                VerificationAuthorizationAdapter::with_dcql_query(verification, dcql_query(&["example-credential"]));
            let wallet = Wallet::new().await;
            let request = adapter
                .create_openid4vp_presentation_request(uuid::Uuid::new_v4().to_string())
                .await
                .unwrap();
            let response = presentation(&wallet, &json!({ "openid4vp_request": request })).await;

            adapter.verify_openid4vp_response(response.clone()).await.unwrap();
            adapter.verify_openid4vp_response(response).await.unwrap();
        }
    }
}
