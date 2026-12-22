use crate::v0::authorization::AuthorizationState;
use crate::v0::issuance::error::PublicError;
use crate::v0::openapi::PROTOCOL_TAG;
use agent_authorization::application::token_issuance_service::TokenIssuanceService;
use agent_issuance::state::IssuanceState;
use axum::{
    extract::{rejection::RawFormRejection, Json, RawForm, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use oid4vci::{
    errors::{OID4VCError, TokenErrorResponse},
    token_request::TokenRequest,
    token_response::TokenResponse,
};
use std::sync::Arc;
use url::form_urlencoded;

/// The `grant_type` values of [`TokenRequest`].
const SUPPORTED_GRANT_TYPES: [&str; 2] = [
    "authorization_code",
    "urn:ietf:params:oauth:grant-type:pre-authorized_code",
];

/// Request an access token
///
/// Exchanges an authorization code or a pre-authorized code for an access token, as defined by
/// [OpenID4VCI](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#name-token-endpoint).
#[utoipa::path(
    post,
    path = "/auth/token",
    operation_id = "auth_token",
    tags = ["OAuth 2.0", PROTOCOL_TAG],
    request_body(content = TokenRequest, content_type = "application/x-www-form-urlencoded"),
    responses(
        (status = 200, description = "Access token issued", body = TokenResponse),
        (status = 400, description = "The token request is invalid", body = OID4VCError<TokenErrorResponse>),
        (status = 401, description = "The client is invalid", body = OID4VCError<TokenErrorResponse>),
        (status = 415, description = "The request body is not `application/x-www-form-urlencoded`"),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn token(
    State((authorization_state, issuance_state)): State<(Arc<AuthorizationState>, Arc<IssuanceState>)>,
    form: Result<RawForm, RawFormRejection>,
) -> Result<Response, PublicError> {
    let token_request = parse_token_request(form)?;
    let token_response =
        TokenIssuanceService::issue_token(&authorization_state, &issuance_state, token_request).await?;

    Ok((StatusCode::OK, Json(token_response)).into_response())
}

/// Reports a body that is not a valid token request in the error format of RFC 6749, section 5.2. The `Form` extractor
/// would answer with a plain-text response that quotes the request.
fn parse_token_request(form: Result<RawForm, RawFormRejection>) -> Result<TokenRequest, PublicError> {
    let RawForm(body) = form.map_err(|rejection| match rejection {
        RawFormRejection::InvalidFormContentType(_) => PublicError::UnsupportedMediaType,
        _ => PublicError::from(TokenErrorResponse::InvalidRequest),
    })?;

    serde_urlencoded::from_bytes(&body).map_err(|_| {
        let mut grant_types = form_urlencoded::parse(&body).filter(|(name, _)| name == "grant_type");
        match (grant_types.next(), grant_types.next()) {
            (Some((_, grant_type)), None)
                if !grant_type.is_empty() && !SUPPORTED_GRANT_TYPES.contains(&grant_type.as_ref()) =>
            {
                PublicError::from(TokenErrorResponse::UnsupportedGrantType)
            }
            _ => PublicError::from(TokenErrorResponse::InvalidRequest),
        }
    })
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::tests::TEMPLATE_ID;
    use crate::v0::issuance::router;
    use crate::v0::{
        authorization::{
            self,
            authorization_server::{
                authorize::tests::{authorize_after_consent, authorize_before_consent},
                consent::tests::{get_consent, post_consent},
                par::tests::par,
            },
        },
        issuance::{
            self,
            credentials::tests::{create_test_template_with_auth, credentials, setup_library_state},
            offers::tests::offers,
        },
    };
    use agent_authorization::authorization_state;
    use agent_authorization::services::AuthorizationServices;
    use agent_authorization::state::UNIME_CLIENT_ID;
    use agent_authorization::{
        domain::oauth2_authorization_request::aggregate::test_utils::code_verifier, state::UNIME_REDIRECT_URI,
    };
    use agent_issuance::issuance_state;
    use agent_issuance::public_offer::command::PublicOfferCommand;
    use agent_issuance::services::IssuanceServices;
    use agent_secret_manager::service::Service;
    use agent_shared::handlers::public_command_handler as command_handler;
    use agent_store::in_memory::InMemory;
    use axum::{
        body::Body,
        http::{self, Request},
        Router,
    };
    use oid4vc_core::utils::form_urlencoded::to_form_urlencoded_string;
    use oid4vci::{
        credential_offer::{AuthorizationCode, PreAuthorizedCode},
        token_response::TokenResponse,
    };
    use rstest::rstest;
    use tower::Service as _;

    pub async fn token(
        app: &mut Router,
        is_pre_authorized: bool,
        (authorization_code, pre_authorized_code): (Option<AuthorizationCode>, Option<PreAuthorizedCode>),
    ) -> String {
        let code = if let Some(PreAuthorizedCode {
            pre_authorized_code, ..
            // TODO: handle `tx_code`
        }) = pre_authorized_code
        {
            (!is_pre_authorized).then(|| {
                panic!("Expected authorization code, but got pre-authorized code");
            });

            pre_authorized_code
        } else if let Some(AuthorizationCode { issuer_state, .. }) = authorization_code {
            is_pre_authorized.then(|| {
                panic!("Expected pre-authorized code, but got authorization code");
            });

            let issuer_state = issuer_state.unwrap();

            let request_uri = par(app, issuer_state).await;

            let see_other_location =
                authorize_before_consent(app, UNIME_CLIENT_ID.to_string(), request_uri.clone()).await;

            get_consent(app, see_other_location.clone()).await;

            let see_other_location = post_consent(app, UNIME_CLIENT_ID.to_string(), request_uri, true).await;

            let code = authorize_after_consent(app, see_other_location).await;

            code
        } else {
            panic!("Expected either authorization code or pre-authorized code, but got neither");
        };

        let token_request = if is_pre_authorized {
            TokenRequest::PreAuthorizedCode {
                pre_authorized_code: code,
                tx_code: None,
                authorization_details: None,
            }
        } else {
            let code_verifier = String::from_utf8(code_verifier().to_vec()).unwrap();

            TokenRequest::AuthorizationCode {
                client_id: UNIME_CLIENT_ID.to_string(),
                code,
                code_verifier: Some(code_verifier),
                redirect_uri: UNIME_REDIRECT_URI.parse().ok(),
                authorization_details: None,
            }
        };

        let response = app
            .call(
                Request::builder()
                    .method(http::Method::POST)
                    .uri("/auth/token")
                    .header(
                        http::header::CONTENT_TYPE,
                        mime::APPLICATION_WWW_FORM_URLENCODED.as_ref(),
                    )
                    .body(Body::from(to_form_urlencoded_string(&token_request).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers().get("Content-Type").unwrap(), "application/json");

        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let token_response: TokenResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(token_response.token_type, "bearer");
        token_response.access_token
    }

    #[rstest]
    #[case::pre_authorized_code(true)]
    #[case::authorization_code(false)]
    #[serial_test::serial]
    #[tokio::test]
    async fn test_token_endpoint(#[case] is_pre_authorized: bool) {
        let issuance_state =
            Arc::new(issuance_state(&InMemory, IssuanceServices::default().await, &Default::default()).await);

        agent_issuance::state::initialize(&issuance_state).await.unwrap();

        let library_state = setup_library_state(&issuance_state).await;
        create_test_template_with_auth(&library_state, is_pre_authorized).await;

        let mut app = router((issuance_state.clone(), library_state));

        credentials(&mut app).await;
        let grants = offers(&mut app, TEMPLATE_ID).await.unwrap();

        let authorization_state = Arc::new(
            authorization_state(
                &InMemory,
                AuthorizationServices::default().await,
                &Default::default(),
                Default::default(),
            )
            .await,
        );

        agent_authorization::state::initialize(&authorization_state)
            .await
            .unwrap();

        let mut app = authorization::router((authorization_state.clone(), issuance_state.clone()));

        let _access_token = token(&mut app, is_pre_authorized, grants).await;
    }

    async fn send_token_request(content_type: &str, body: &'static str) -> Response {
        let issuance_state =
            Arc::new(issuance_state(&InMemory, IssuanceServices::default().await, &Default::default()).await);
        let authorization_state = Arc::new(
            authorization_state(
                &InMemory,
                AuthorizationServices::default().await,
                &Default::default(),
                Default::default(),
            )
            .await,
        );

        authorization::router((authorization_state, issuance_state))
            .call(
                Request::builder()
                    .method(http::Method::POST)
                    .uri("/auth/token")
                    .header(http::header::CONTENT_TYPE, content_type)
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    #[rstest]
    #[case::unknown_grant_type("grant_type=%3Cb%3Eunknown%3C%2Fb%3E", "unsupported_grant_type")]
    #[case::empty_body("", "invalid_request")]
    #[case::missing_grant_type("code=c&client_id=c", "invalid_request")]
    #[case::empty_grant_type("grant_type=", "invalid_request")]
    #[case::repeated_grant_type("grant_type=unknown&grant_type=unknown", "invalid_request")]
    #[case::authorization_code_without_code("grant_type=authorization_code&client_id=c", "invalid_request")]
    #[case::pre_authorized_code_without_code(
        "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Apre-authorized_code",
        "invalid_request"
    )]
    #[case::invalid_redirect_uri(
        "grant_type=authorization_code&client_id=c&code=c&redirect_uri=%3Cb%3E",
        "invalid_request"
    )]
    #[serial_test::serial]
    #[tokio::test]
    async fn rejected_token_requests_use_the_oauth_error_format(#[case] body: &'static str, #[case] error: &str) {
        let response = send_token_request(mime::APPLICATION_WWW_FORM_URLENCODED.as_ref(), body).await;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(response.headers()[http::header::CONTENT_TYPE], "application/json");
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        // The whole body, so that nothing of the request is quoted.
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
            serde_json::json!({ "error": error })
        );
    }

    #[serial_test::serial]
    #[tokio::test]
    async fn token_requests_without_form_content_type_are_unsupported() {
        let response = send_token_request("application/json", r#"{"grant_type":"authorization_code"}"#).await;

        assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        assert!(body.is_empty());
    }

    #[serial_test::serial]
    #[tokio::test]
    async fn test_pre_authorized_token_redemption_fails_when_public_offer_is_offline() {
        let issuance_state =
            Arc::new(issuance_state(&InMemory, IssuanceServices::default().await, &Default::default()).await);

        agent_issuance::state::initialize(&issuance_state).await.unwrap();

        let library_state = setup_library_state(&issuance_state).await;
        create_test_template_with_auth(&library_state, true).await;

        let mut issuance_app = router((issuance_state.clone(), library_state));
        credentials(&mut issuance_app).await;
        let (_authorization_code, pre_authorized_code) = offers(&mut issuance_app, TEMPLATE_ID).await.unwrap();

        let offer_id = crate::tests::OFFER_ID;
        let aggregate_id = format!("public_offer:{offer_id}");

        command_handler(
            &aggregate_id,
            &issuance_state.command.public_offer,
            PublicOfferCommand::Create {
                offer_id: offer_id.to_string(),
                template_id: TEMPLATE_ID.to_string(),
            },
        )
        .await
        .unwrap();

        command_handler(
            &aggregate_id,
            &issuance_state.command.public_offer,
            PublicOfferCommand::TakeOffline {
                offer_id: offer_id.to_string(),
            },
        )
        .await
        .unwrap();

        let authorization_state = Arc::new(
            authorization_state(
                &InMemory,
                AuthorizationServices::default().await,
                &Default::default(),
                Default::default(),
            )
            .await,
        );

        agent_authorization::state::initialize(&authorization_state)
            .await
            .unwrap();

        let mut app = authorization::router((authorization_state, issuance_state));

        let pre_authorized_code = pre_authorized_code
            .expect("expected pre-authorized code for pre-authorized flow")
            .pre_authorized_code;

        let token_request = TokenRequest::PreAuthorizedCode {
            pre_authorized_code,
            tx_code: None,
            authorization_details: None,
        };

        let response = app
            .call(
                Request::builder()
                    .method(http::Method::POST)
                    .uri("/auth/token")
                    .header(
                        http::header::CONTENT_TYPE,
                        mime::APPLICATION_WWW_FORM_URLENCODED.as_ref(),
                    )
                    .body(Body::from(to_form_urlencoded_string(&token_request).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let body = String::from_utf8(body.to_vec()).unwrap();
        assert!(body.contains("invalid_grant"));
    }

    #[serial_test::serial]
    #[tokio::test]
    async fn test_pre_authorized_token_redemption_fails_when_public_offer_is_deleted() {
        let issuance_state =
            Arc::new(issuance_state(&InMemory, IssuanceServices::default().await, &Default::default()).await);

        agent_issuance::state::initialize(&issuance_state).await.unwrap();

        let library_state = setup_library_state(&issuance_state).await;
        create_test_template_with_auth(&library_state, true).await;

        let mut issuance_app = issuance::router((issuance_state.clone(), library_state.clone()));
        credentials(&mut issuance_app).await;
        let (_authorization_code, pre_authorized_code) = offers(&mut issuance_app, TEMPLATE_ID).await.unwrap();

        let offer_id = crate::tests::OFFER_ID;
        let aggregate_id = format!("public_offer:{offer_id}");

        command_handler(
            &aggregate_id,
            &issuance_state.command.public_offer,
            PublicOfferCommand::Create {
                offer_id: offer_id.to_string(),
                template_id: TEMPLATE_ID.to_string(),
            },
        )
        .await
        .unwrap();

        command_handler(
            &aggregate_id,
            &issuance_state.command.public_offer,
            PublicOfferCommand::Delete {
                offer_id: offer_id.to_string(),
            },
        )
        .await
        .unwrap();

        let authorization_state = Arc::new(
            authorization_state(
                &InMemory,
                AuthorizationServices::default().await,
                &Default::default(),
                Default::default(),
            )
            .await,
        );

        agent_authorization::state::initialize(&authorization_state)
            .await
            .unwrap();

        let mut app = authorization::router((authorization_state, issuance_state));

        let pre_authorized_code = pre_authorized_code
            .expect("expected pre-authorized code for pre-authorized flow")
            .pre_authorized_code;

        let token_request = TokenRequest::PreAuthorizedCode {
            pre_authorized_code,
            tx_code: None,
            authorization_details: None,
        };

        let response = app
            .call(
                Request::builder()
                    .method(http::Method::POST)
                    .uri("/auth/token")
                    .header(
                        http::header::CONTENT_TYPE,
                        mime::APPLICATION_WWW_FORM_URLENCODED.as_ref(),
                    )
                    .body(Body::from(to_form_urlencoded_string(&token_request).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let body = String::from_utf8(body.to_vec()).unwrap();
        assert!(body.contains("invalid_grant"));
    }
}
