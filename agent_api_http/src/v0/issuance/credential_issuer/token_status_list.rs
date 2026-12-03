use std::sync::Arc;

use axum::{
    extract::{Path, State},
    response::{IntoResponse, Response},
};
use http::StatusCode;
use hyper::header;
use identity_kit::status_list::StatusListToken;

use crate::v0::issuance::error::PublicError;
use crate::v0::issuance::state::IssuanceState;
use crate::v0::openapi::PROTOCOL_TAG;

/// Get a status list token
///
/// Returns a Status List Token, as defined by
/// [Token Status List](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list#name-status-list-request).
/// The response is gzip-encoded if the request's `Accept-Encoding` allows it.
#[utoipa::path(
    get,
    path = "/ietf-oauth-token-status-list/{path}",
    operation_id = "token_status_list",
    tags = ["Status List", PROTOCOL_TAG],
    params(
        ("path" = String, Path, description = "Status list ID"),
    ),
    responses(
        (
            status = 200,
            description = "Status List Token as a compact JWT",
            body = String,
            content_type = "application/statuslist+jwt",
            headers(("Content-Encoding" = String, description = "`gzip` if the request's `Accept-Encoding` allows it")),
        ),
        (status = 404, description = "The status list does not exist"),
    )
)]
pub async fn token_status_list(
    State(state): State<Arc<IssuanceState>>,
    Path(status_list_id): Path<String>,
) -> Result<Response, PublicError> {
    let jwt_token = state
        .issuance
        .status_list_token(&status_list_id)
        .await?
        .ok_or(PublicError::NotFoundError)?;
    Ok((
        StatusCode::OK,
        [(header::CONTENT_TYPE, StatusListToken::MEDIA_TYPE)],
        jwt_token,
    )
        .into_response())
}

#[cfg(test)]
pub mod tests {
    use crate::v0::issuance::test_utils::{generate_nonce, initialize, issuance_state, TestIssuance};
    use agent_secret_manager::subject::Subject;
    use agent_shared::config::{config, BITS_PER_STATUS, STATUS_LIST_BYTES_AMOUNT};
    use agent_shared::credential_status_checker::{decode_status_list_token, decompress_gzip};
    use axum::{
        body::{self, Body},
        Router,
    };
    use http::{Request, StatusCode};
    use identity_kit::status_list::StatusListToken;
    use jsonwebtoken::{decode_header, Algorithm, DecodingKey};
    use oid4vc_core::authentication::verify::Verify;

    use crate::tests::{holder_did, key_proof, TEMPLATE_ID};
    use crate::v0::{
        authorization::{self, authorization_server::token::tests::token},
        issuance::{
            self,
            credentials::tests::{create_test_template, credentials, setup_library_state},
            offers::tests::offers,
        },
    };
    use serde_json::json;
    use tower::ServiceExt;

    /// This test calls the token status list endpoint which in turn calls the function above.
    /// The remainder of the test breaks down the Token Status List response in various steps and checks these steps one by one.
    #[tokio::test]
    pub async fn test_token_status_list() {
        let issuance_state = issuance_state().await;
        initialize(&issuance_state).await;

        let library_state = setup_library_state(&issuance_state).await;
        create_test_template(&library_state).await;

        let mut app = issuance::router(issuance_state.clone());

        // We must create a signed credential first to initiate the status list creation. There is no other way we expose Status List creation through the endpoints.
        let credential_endpoint = create_test_signed_credential(&mut app, &issuance_state, TEMPLATE_ID).await;
        let (status_list_id, _) = status_list_entry(&app, &credential_endpoint).await;

        // Fetch the Status List Token
        let token_status_list_response = app
            .oneshot(
                Request::builder()
                    .method(http::Method::GET)
                    .uri(format!("/ietf-oauth-token-status-list/{status_list_id}"))
                    .header(http::header::ACCEPT, StatusListToken::MEDIA_TYPE)
                    .header(http::header::ACCEPT_ENCODING, "gzip")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(token_status_list_response.status(), StatusCode::OK);
        assert_eq!(
            token_status_list_response
                .headers()
                .get(http::header::CONTENT_TYPE)
                .unwrap(),
            "application/statuslist+jwt"
        );
        assert_eq!(
            token_status_list_response
                .headers()
                .get(http::header::CONTENT_ENCODING)
                .unwrap(),
            "gzip"
        );

        let body_bytes = body::to_bytes(token_status_list_response.into_body(), usize::MAX)
            .await
            .unwrap();
        let jwt_status_list_token = decompress_gzip(&body_bytes).unwrap();
        let jwt_header = decode_header(&jwt_status_list_token).unwrap();

        let key_id = jwt_header.kid.unwrap();
        let relying_party_state = Subject::test_subject().await;
        let public_key = relying_party_state.public_key(&key_id).await.unwrap();
        let decoding_key = match jwt_header.alg {
            Algorithm::EdDSA => DecodingKey::from_ed_der(&public_key),
            Algorithm::ES256 => DecodingKey::from_ec_der(&public_key),
            _ => {
                panic!("Unsupported algorithm: {:?}", jwt_header.alg);
            }
        };

        let status_list_token =
            decode_status_list_token(&jwt_status_list_token, &decoding_key, chrono::Utc::now()).unwrap();

        assert_eq!(jwt_header.typ.unwrap(), StatusListToken::TYP);
        assert_eq!(
            status_list_token.sub,
            config().public_url.as_str().to_owned() + "ietf-oauth-token-status-list/" + &status_list_id
        );
        assert_eq!(status_list_token.status_list.bits(), BITS_PER_STATUS);
        assert_eq!(status_list_token.status_list.as_bytes().len(), STATUS_LIST_BYTES_AMOUNT);
    }

    /// Without `Accept-Encoding: gzip`, the Status List Token is returned uncompressed.
    #[tokio::test]
    pub async fn test_token_status_list_without_gzip() {
        let issuance_state = issuance_state().await;
        initialize(&issuance_state).await;

        let library_state = setup_library_state(&issuance_state).await;
        create_test_template(&library_state).await;

        let mut app = issuance::router(issuance_state.clone());

        let credential_endpoint = create_test_signed_credential(&mut app, &issuance_state, TEMPLATE_ID).await;
        let (status_list_id, _) = status_list_entry(&app, &credential_endpoint).await;

        let token_status_list_response = app
            .oneshot(
                Request::builder()
                    .method(http::Method::GET)
                    .uri(format!("/ietf-oauth-token-status-list/{status_list_id}"))
                    .header(http::header::ACCEPT, StatusListToken::MEDIA_TYPE)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(token_status_list_response.status(), StatusCode::OK);
        assert!(token_status_list_response
            .headers()
            .get(http::header::CONTENT_ENCODING)
            .is_none());

        let body_bytes = body::to_bytes(token_status_list_response.into_body(), usize::MAX)
            .await
            .unwrap();
        let jwt_status_list_token = String::from_utf8(body_bytes.to_vec()).unwrap();

        assert_eq!(
            decode_header(&jwt_status_list_token).unwrap().typ.unwrap(),
            StatusListToken::TYP
        );
    }

    /// This test helper creates a signed credential with the following parameters:
    /// - format: jwt_vc_json
    /// - data model: VC DM 1.1
    /// - is_pre_authorized: true
    /// - with_anonymous_access: false
    /// - with_external_server: false
    /// - is_self_signed: false
    pub(crate) async fn create_test_signed_credential(
        app: &mut Router,
        issuance_state: &TestIssuance,
        template_id: &str,
    ) -> String {
        let nonce = generate_nonce(issuance_state).await;

        let credential_endpoint = credentials(app).await;

        let grants = offers(app, template_id).await.unwrap();

        let (mut authorization_app, _authorization_database) =
            authorization::tests::authorization_app(issuance_state).await;

        let access_token: String = token(&mut authorization_app, true, grants).await;
        let jwt = key_proof("did:key", Some(holder_did("did:key").await), &nonce).await;

        let response = app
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

        credential_endpoint
    }

    /// The ID of the status list of the credential at `credential_endpoint`, and its index there.
    pub(crate) async fn status_list_entry(app: &Router, credential_endpoint: &str) -> (String, u64) {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(http::Method::GET)
                    .uri(credential_endpoint)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let credential: serde_json::Value =
            serde_json::from_slice(&body::to_bytes(response.into_body(), usize::MAX).await.unwrap()).unwrap();
        let status_list_url = credential["credential_status"]["status_list_url"].as_str().unwrap();
        (
            status_list_url.rsplit('/').next().unwrap().to_string(),
            credential["credential_status"]["index"].as_u64().unwrap(),
        )
    }
}
