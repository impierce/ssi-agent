use crate::error::IntoApiErrorExt as _;
use crate::v0::openapi::PROTOCOL_TAG;
use crate::v0::verification::VerificationState;
use anyhow::{self, Result};
use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use bc_verification::access::Access;
use bc_verification::error::AuthorizationRequestError;
use bc_verification::facade::VerificationError;
use bc_verification::generic_oid4vc::GenericAuthorizationResponse;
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
        (status = 500, description = "The response could not be recorded: EventSourcingDB failed"),
        (status = 503, description = "Another response to the request, or its creation, was recorded at the same time; nothing was written"),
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

    if authorization_response.state().is_none() {
        // TODO: Return a standardized error response.
        return Err(ApiError::new(StatusCode::BAD_REQUEST));
    }

    // Verify the authorization response.
    verification_state
        .verification
        .verify_authorization_response(&Access::public(), authorization_response)
        .await
        .map_err(redirect_error)?;

    Ok(StatusCode::OK.into_response())
}

/// What `POST /redirect` answers a failure with: `404` for a `state` that names no request, `400` without detail for a
/// refused response, also one too large to be kept, and a failure of the store as the other routes answer it.
fn redirect_error(error: VerificationError) -> ApiError {
    match error {
        VerificationError::Refused(AuthorizationRequestError::MissingAuthorizationRequest) => {
            ApiError::new(StatusCode::NOT_FOUND)
        }
        VerificationError::Refused(AuthorizationRequestError::TooLarge) => ApiError::new(StatusCode::BAD_REQUEST),
        other => other.into_api_error(),
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::v0::verification::authorization_requests::tests::{authorization_requests, verification_app};
    use crate::v0::verification::relying_party::request::tests::request;
    use crate::API_VERSION;
    use axum::{
        body::Body,
        http::{self, Request},
        Router,
    };
    use bc_verification::test_database::Database;
    use bc_verification::test_utils::Wallet;
    use tower::Service as _;

    /// Creates a `SIOPv2` request through the management route and answers with its `state`, nonce and client ID.
    async fn siopv2_request(app: &mut Router) -> (String, String, String) {
        let response = app
            .call(
                Request::post(format!("{API_VERSION}/authorization_requests"))
                    .header(http::header::CONTENT_TYPE, mime::APPLICATION_JSON.as_ref())
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let location = response.headers()[http::header::LOCATION].to_str().unwrap().to_string();
        let response = app
            .call(Request::get(&location).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let view: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let state = location.rsplit('/').next().unwrap().to_string();
        let field = |name: &str| view["authorization_request"][name].as_str().unwrap().to_string();
        (state, field("nonce"), field("client_id"))
    }

    /// Posts the holder's `SIOPv2` response to the request `state` and checks that it is verified.
    pub async fn redirect(app: &mut Router, state: &str, nonce: &str, client_id: &str) {
        let id_token = Wallet::new().await.id_token(client_id, nonce).await;
        let response = app
            .call(
                Request::builder()
                    .method(http::Method::POST)
                    .uri("/redirect")
                    .header(
                        http::header::CONTENT_TYPE,
                        mime::APPLICATION_WWW_FORM_URLENCODED.as_ref(),
                    )
                    .body(Body::from(
                        serde_urlencoded::to_string([("id_token", id_token.as_str()), ("state", state)]).unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
    }

    /// A wallet fetches the request object and posts its response, which is verified. The integration event of the
    /// verified response reaches event publishing through the bridge of the application (tested there).
    #[tokio::test]
    #[tracing_test::traced_test]
    async fn test_redirect_endpoint() {
        let database = Database::start().await;
        let mut app = verification_app(&database).await;
        let (state, nonce, client_id) = siopv2_request(&mut app).await;

        request(&mut app, state.clone()).await;
        redirect(&mut app, &state, &nonce, &client_id).await;
    }

    /// Posts an ID token to `/redirect` for the request `state` and returns the status.
    async fn post_id_token(app: &mut Router, id_token: &str, state: &str) -> StatusCode {
        app.call(
            Request::builder()
                .method(http::Method::POST)
                .uri("/redirect")
                .header(
                    http::header::CONTENT_TYPE,
                    mime::APPLICATION_WWW_FORM_URLENCODED.as_ref(),
                )
                .body(Body::from(
                    serde_urlencoded::to_string([("id_token", id_token), ("state", state)]).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap()
        .status()
    }

    /// An ID token whose `nonce` or `aud` does not match the pending request is refused, so an old or foreign ID token
    /// cannot be replayed against a request whose `state` is known.
    #[tokio::test]
    async fn redirect_refuses_a_siopv2_id_token_with_wrong_nonce_or_audience() {
        let database = Database::start().await;
        let mut app = verification_app(&database).await;
        let (state, nonce, client_id) = siopv2_request(&mut app).await;
        request(&mut app, state.clone()).await;

        let wrong_nonce = Wallet::new().await.id_token(&client_id, "wrong-nonce").await;
        assert_eq!(
            post_id_token(&mut app, &wrong_nonce, &state).await,
            StatusCode::BAD_REQUEST
        );

        let wrong_audience = Wallet::new().await.id_token("did:example:someone-else", &nonce).await;
        assert_eq!(
            post_id_token(&mut app, &wrong_audience, &state).await,
            StatusCode::BAD_REQUEST
        );
    }

    #[rstest::rstest]
    #[case::unknown_state("id_token=&state=unknown", false, StatusCode::NOT_FOUND)]
    #[case::invalid_id_token("id_token=&state={state}", true, StatusCode::BAD_REQUEST)]
    #[case::invalid_vp_token("vp_token=%7B%7D&state={state}", true, StatusCode::BAD_REQUEST)]
    #[tokio::test(flavor = "multi_thread")]
    async fn invalid_authorization_responses_are_client_errors(
        #[case] form: &str,
        #[case] existing_authorization_request: bool,
        #[case] expected_status: StatusCode,
    ) {
        let database = Database::start().await;
        let mut app = verification_app(&database).await;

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
}
