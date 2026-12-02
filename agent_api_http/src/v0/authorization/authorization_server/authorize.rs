use crate::v0::issuance::error::PublicError;
use crate::v0::openapi::PROTOCOL_TAG;
use agent_authorization::application::oauth2_authorization_service::{
    OAuth2AuthorizationService, OAuth2AuthorizationServiceResponse,
};
use agent_authorization::state::AuthorizationState;
use axum::extract::Query;
use axum::response::Redirect;
use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use http::header;
use oid4vci::wallet::AuthorizationRequestByReference;
use std::sync::Arc;

/// Authorize a pushed authorization request
///
/// Starts the authorization of a pushed authorization request by reference, as defined by
/// [RFC 9126](https://www.rfc-editor.org/rfc/rfc9126.html#name-authorization-request). The user agent is
/// redirected to the consent page, or back to the client once consent has been given.
#[utoipa::path(
    get,
    path = "/auth/authorize",
    operation_id = "auth_authorize",
    tags = ["OAuth 2.0", PROTOCOL_TAG],
    params(AuthorizationRequestByReference),
    responses(
        (
            status = 302,
            description = "Redirect to the client's registered redirect URI, with `code` once consent is granted or `error=access_denied` once it is denied, and `state`",
            headers(("Location" = String, description = "The client's redirect URI")),
        ),
        (
            status = 303,
            description = "Redirect to the consent page",
            headers(("Location" = String, description = "The consent page URI")),
        ),
        (status = 400, description = "The query string is invalid, the authorization request is unknown, expired, for another client or without a redirect URI (`invalid_request`), or its client is not registered or the redirect URI is not registered for it (`unauthorized_client`)"),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn authorize(
    State(state): State<Arc<AuthorizationState>>,
    Query(authorization_request): Query<AuthorizationRequestByReference>,
) -> Result<Response, PublicError> {
    match OAuth2AuthorizationService::handle_authorization_request(&state, authorization_request).await? {
        OAuth2AuthorizationServiceResponse::RedirectToConsent(location) => Ok(Redirect::to(&location).into_response()),
        OAuth2AuthorizationServiceResponse::RedirectToClient(location) => {
            Ok((StatusCode::FOUND, [(header::LOCATION, location.to_string())]).into_response())
        }
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::tests::TEMPLATE_ID;
    use crate::v0::authorization;
    use crate::v0::authorization::authorization_server::consent::tests::{get_consent, post_consent};
    use crate::v0::authorization::authorization_server::par::tests::par;
    use crate::v0::issuance::credentials::tests::{create_test_template_with_auth, credentials, setup_library_state};
    use crate::v0::issuance::offers::tests::offers;
    use crate::v0::issuance::router;
    use agent_authorization::authorization_state;
    use agent_authorization::services::AuthorizationServices;
    use agent_authorization::state::UNIME_CLIENT_ID;
    use agent_issuance::issuance_state;
    use agent_issuance::services::IssuanceServices;
    use agent_secret_manager::service::Service;
    use agent_store::in_memory::InMemory;
    use axum::{
        body::Body,
        http::{self, Request},
        Router,
    };
    use oid4vci::credential_offer::AuthorizationCode;
    use tower::Service as _;

    pub async fn authorize_before_consent(app: &mut Router, client_id: String, request_uri: String) -> String {
        let encoded_request_uri = urlencoding::encode(&request_uri);
        let response = app
            .call(
                Request::builder()
                    .method(http::Method::GET)
                    .uri(format!(
                        "/auth/authorize?client_id={client_id}&request_uri={encoded_request_uri}",
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::SEE_OTHER);

        let see_other_location = response.headers().get("Location").unwrap().to_str().unwrap();

        assert_eq!(
            see_other_location,
            format!("/auth/consent?request_uri={encoded_request_uri}")
        );

        see_other_location.to_string()
    }

    pub async fn authorize_after_consent(app: &mut Router, see_other_location: String) -> String {
        let response = app
            .call(
                Request::builder()
                    .method(http::Method::GET)
                    .uri(see_other_location)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::FOUND);

        let found_location = response.headers().get("Location").unwrap().to_str().unwrap();
        assert!(found_location.starts_with("unime://callback?code="));

        let code = found_location
            .split("code=")
            .nth(1)
            .unwrap()
            .split('&')
            .next()
            .unwrap()
            .to_string();

        code
    }

    #[serial_test::serial]
    #[tokio::test]
    async fn test_authorization_endpoint() {
        let issuance_state =
            Arc::new(issuance_state(&InMemory, IssuanceServices::default().await, &Default::default()).await);

        agent_issuance::state::initialize(&issuance_state).await.unwrap();

        let library_state = setup_library_state(&issuance_state).await;
        create_test_template_with_auth(&library_state, false).await;

        let mut app = router((issuance_state.clone(), library_state.state()));

        credentials(&mut app).await;
        let (authorization_code, _pre_authorized_code) = offers(&mut app, TEMPLATE_ID).await.unwrap();
        let AuthorizationCode { issuer_state, .. } = authorization_code.unwrap();
        let issuer_state = issuer_state.unwrap();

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

        let request_uri = par(&mut app, issuer_state).await;

        let see_other_location =
            authorize_before_consent(&mut app, UNIME_CLIENT_ID.to_string(), request_uri.clone()).await;

        get_consent(&mut app, see_other_location.clone()).await;

        let see_other_location = post_consent(&mut app, UNIME_CLIENT_ID.to_string(), request_uri, true).await;

        let _code = authorize_after_consent(&mut app, see_other_location).await;
    }

    #[serial_test::serial]
    #[tokio::test]
    async fn denied_consent_redirects_to_the_client_with_access_denied() {
        let issuance_state =
            Arc::new(issuance_state(&InMemory, IssuanceServices::default().await, &Default::default()).await);
        agent_issuance::state::initialize(&issuance_state).await.unwrap();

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

        let request_uri = par(&mut app, "issuer-state".to_string()).await;
        let see_other_location = post_consent(&mut app, UNIME_CLIENT_ID.to_string(), request_uri, false).await;

        let response = app
            .call(Request::builder().uri(see_other_location).body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::FOUND);
        assert_eq!(
            response.headers()[header::LOCATION],
            "unime://callback?error=access_denied&state=test_state"
        );
    }

    async fn app() -> Router {
        let issuance_state =
            Arc::new(issuance_state(&InMemory, IssuanceServices::default().await, &Default::default()).await);
        agent_issuance::state::initialize(&issuance_state).await.unwrap();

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

        authorization::router((authorization_state, issuance_state))
    }

    async fn submit_consent(app: &mut Router, client_id: &str, request_uri: &str) -> (StatusCode, serde_json::Value) {
        let response = app
            .call(
                Request::builder()
                    .method(http::Method::POST)
                    .uri("/auth/consent")
                    .header(
                        http::header::CONTENT_TYPE,
                        mime::APPLICATION_WWW_FORM_URLENCODED.as_ref(),
                    )
                    .body(Body::from(
                        serde_urlencoded::to_string([
                            ("client_id", client_id),
                            ("request_uri", request_uri),
                            ("consent_given", "true"),
                        ])
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (status, serde_json::from_slice(&body).unwrap_or_default())
    }

    #[serial_test::serial]
    #[tokio::test]
    async fn consent_requires_a_registered_client() {
        let mut app = app().await;

        // Pushed authorization requests of unregistered clients are accepted, with any redirect URI.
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
                        "response_type=code&client_id=unregistered&redirect_uri=https%3A%2F%2Fattacker.example%2Fcb",
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let request_uri = serde_json::from_slice::<serde_json::Value>(&body).unwrap()["request_uri"]
            .as_str()
            .unwrap()
            .to_string();

        let (status, body) = submit_consent(&mut app, "unregistered", &request_uri).await;

        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "unauthorized_client");
    }

    #[serial_test::serial]
    #[tokio::test]
    async fn consent_is_given_once_by_the_requesting_client() {
        let mut app = app().await;
        let request_uri = par(&mut app, "issuer-state".to_string()).await;

        let (status, body) = submit_consent(&mut app, "another-client", &request_uri).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "invalid_request");

        post_consent(&mut app, UNIME_CLIENT_ID.to_string(), request_uri.clone(), true).await;

        let (status, body) = submit_consent(&mut app, UNIME_CLIENT_ID, &request_uri).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "invalid_request");
    }
}
