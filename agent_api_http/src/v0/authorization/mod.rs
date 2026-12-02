// Endpoint handlers
pub mod authorization_server;

pub mod error;
pub mod openapi;
#[cfg(test)]
mod protocol_errors;
pub mod state;

use crate::v0::authorization::authorization_server::consent::{get_consent, post_consent};
use crate::API_VERSION;
use authorization_server::{authorize::authorize, par::par, token::token};
use axum::routing::get;
use axum::{routing::post, Router};
pub use state::AuthorizationState;
use std::sync::Arc;

pub fn router(authorization_state: Arc<AuthorizationState>) -> Router {
    Router::new()
        .nest(API_VERSION, Router::new())
        .route("/auth/consent", get(get_consent).post(post_consent))
        .route("/auth/par", post(par))
        .route("/auth/authorize", get(authorize))
        .route("/auth/token", post(token))
        .with_state(authorization_state)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use agent_issuance::issuance_state;
    use agent_issuance::services::IssuanceServices;
    use agent_issuance::state::IssuanceState;
    use agent_secret_manager::service::Service as _;
    use agent_store::in_memory::InMemory;
    use axum::{
        body::Body,
        http::{self, Request, StatusCode},
    };
    use bc_authorization::access::Access;
    use bc_authorization::facade::{Authorization, Settings};
    use bc_authorization::ports::OpenId4VpPresentationService;
    use bc_authorization::signing::ConfiguredSigner;
    use bc_authorization::test_database::Database;
    use bc_authorization::test_utils::FakeVerifier;
    use bc_authorization::values::{system_clock, ClientRegistration};
    use issuance_authorization::IssuanceOffers;
    use rstest::rstest;
    use serde_json::{json, Value};
    use tower::Service as _;

    /// The authorization context on a database of its own, with `unime` registered, reading the offers of
    /// `issuance_state`, signing with the test subject of the secret manager, asking `presentations` for OpenID4VP
    /// requests and their verification. The database lives as long as the state is used.
    pub(crate) async fn authorization_state_with(
        issuance_state: &Arc<IssuanceState>,
        presentations: Arc<dyn OpenId4VpPresentationService>,
    ) -> (Arc<AuthorizationState>, Database) {
        let database = Database::start().await;
        let state = authorization_state_on(&database, issuance_state, presentations).await;
        (state, database)
    }

    /// [`authorization_state_with`] on `database`, which other contexts of a test share.
    pub(crate) async fn authorization_state_on(
        database: &Database,
        issuance_state: &Arc<IssuanceState>,
        presentations: Arc<dyn OpenId4VpPresentationService>,
    ) -> Arc<AuthorizationState> {
        let authorization = Authorization::start(
            database.client(),
            "https://unicore.test",
            Settings {
                presentations,
                offers: Arc::new(IssuanceOffers(Arc::clone(issuance_state))),
                signer: Arc::new(ConfiguredSigner(Arc::new(
                    agent_secret_manager::subject::Subject::test_subject().await,
                ))),
                clock: system_clock(),
            },
        )
        .await
        .unwrap();
        authorization
            .register_client_unless_registered(&Access::internal(), ClientRegistration::unime())
            .await
            .unwrap();
        Arc::new(AuthorizationState::new(Arc::new(authorization)))
    }

    /// The code verifier of the tests of the routes, and its `S256` challenge.
    pub(crate) const CODE_VERIFIER: &str = "example-code-verifier-of-the-route-tests-0123456789abcdefghijklmnop";

    pub(crate) fn code_verifier() -> &'static [u8] {
        CODE_VERIFIER.as_bytes()
    }

    pub(crate) fn code_challenge() -> String {
        oid4vci::pkce::code_challenge(code_verifier())
    }

    /// The routes of [`authorization_state_with`], with the fake presentation service of `bc-authorization`.
    pub(crate) async fn authorization_app(issuance_state: &Arc<IssuanceState>) -> (axum::Router, Database) {
        let (state, database) = authorization_state_with(issuance_state, Arc::new(FakeVerifier::default())).await;
        (router(state), database)
    }

    #[rstest]
    #[case::authorize_unknown_request(http::Method::GET, "/auth/authorize?client_id=&request_uri=", None)]
    #[case::get_consent_unknown_request(http::Method::GET, "/auth/consent?request_uri=", None)]
    #[case::post_consent_unknown_request(
        http::Method::POST,
        "/auth/consent",
        Some("client_id=&request_uri=&consent_given=true")
    )]
    #[case::par_follow_up_without_openid4vp_response(http::Method::POST, "/auth/par", Some("auth_session="))]
    #[case::par_follow_up_unknown_auth_session(
        http::Method::POST,
        "/auth/par",
        Some("auth_session=unknown&openid4vp_response=%7B%7D")
    )]
    #[tokio::test]
    async fn invalid_authorization_requests_are_rejected_with_invalid_request(
        #[case] method: http::Method,
        #[case] uri: &str,
        #[case] form: Option<&str>,
    ) {
        let issuance_state =
            Arc::new(issuance_state(&InMemory, IssuanceServices::default().await, &Default::default()).await);
        let (mut app, _database) = authorization_app(&issuance_state).await;

        let request = Request::builder().method(method).uri(uri);
        let request = match form {
            Some(form) => request
                .header(
                    http::header::CONTENT_TYPE,
                    mime::APPLICATION_WWW_FORM_URLENCODED.as_ref(),
                )
                .body(Body::from(form.to_string())),
            None => request.body(Body::empty()),
        }
        .unwrap();

        let response = app.call(request).await.unwrap();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body, json!({ "error": "invalid_request" }));
    }
}
