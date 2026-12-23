use crate::v0::{
    issuance::{error::PublicError, state::IssuanceState},
    openapi::PROTOCOL_TAG,
};
use axum::{
    extract::{Path, State},
    response::{IntoResponse, Response},
};
use identity_kit::sd_jwt_vc::TypeMetadata;
use std::sync::Arc;

/// Get SD-JWT VC type metadata
///
/// Returns the type metadata of a credential configuration, as defined by
/// [SD-JWT VC](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-sd-jwt-vc#name-sd-jwt-vc-type-metadata).
#[utoipa::path(
    get,
    path = "/vct/{credential_configuration_id}/{version}",
    operation_id = "vct_type_metadata",
    tags = ["SD-JWT VC", PROTOCOL_TAG],
    params(
        (
            "credential_configuration_id" = String,
            Path,
            description = "Base64url-encoded (without padding) credential configuration ID",
        ),
        ("version" = String, Path, description = "Type version (currently ignored)"),
    ),
    responses(
        (status = 200, description = "SD-JWT VC type metadata", body = TypeMetadata),
        (status = 404, description = "The credential configuration does not exist"),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn type_metadata(
    State(state): State<Arc<IssuanceState>>,
    Path((encoded_credential_configuration_id, version)): Path<(String, String)>,
) -> Result<Response, PublicError> {
    let type_metadata = state
        .issuance
        .type_metadata(&encoded_credential_configuration_id, &version)
        .await
        .map_err(|_| PublicError::InternalServerError)?
        .ok_or(PublicError::NotFoundError)?;

    Ok((axum::http::StatusCode::OK, axum::Json(type_metadata)).into_response())
}

#[cfg(test)]
mod tests {
    use crate::v0::issuance::test_utils::{initialize, issuance_state};

    use crate::v0::issuance::{
        credentials::tests::{create_test_template_with_status_and_format, setup_library_state},
        router,
    };
    use agent_shared::config::config;
    use axum::{
        body::{to_bytes, Body},
        extract::Request,
        http::StatusCode,
        Router,
    };
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use bc_library::values::Status;
    use serde_json::Value;
    use tower::ServiceExt;

    /// Returns the issuance router and the ID of its only credential configuration, which uses the `vc+sd-jwt` format
    /// since only SD-JWT credential configurations describe their claims.
    async fn setup() -> (Router, String) {
        let issuance_state = issuance_state().await;
        initialize(&issuance_state).await;
        let library_state = setup_library_state(&issuance_state).await;
        create_test_template_with_status_and_format(&library_state, Status::Published, None, "vc+sd-jwt").await;

        let credential_configuration_id = issuance_state
            .issuance()
            .server_config()
            .await
            .unwrap()
            .credential_configurations
            .into_keys()
            .next()
            .unwrap();

        (router(issuance_state.clone()), credential_configuration_id)
    }

    async fn get(app: &Router, encoded_credential_configuration_id: &str) -> (StatusCode, Value) {
        let response = app
            .clone()
            .oneshot(
                Request::get(format!("/vct/{encoded_credential_configuration_id}/1.0"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();

        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }

    #[tokio::test]
    async fn type_metadata_is_derived_from_the_credential_configuration() {
        let (app, credential_configuration_id) = setup().await;

        let encoded_credential_configuration_id = URL_SAFE_NO_PAD.encode(&credential_configuration_id);
        let (status, type_metadata) = get(&app, &encoded_credential_configuration_id).await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            type_metadata,
            serde_json::json!({
                "vct": format!("{}vct/{encoded_credential_configuration_id}/1.0", config().public_url),
                "name": credential_configuration_id,
                "display": [{ "locale": "", "name": "Verifiable Credential" }],
                // The template's schema requires `first_name` and `last_name`. The claims follow the order of the
                // schema's properties as the template stores them; EventSourcingDB stores the members of an object in
                // lexicographic order (`model/library/BEHAVIOUR-CHANGES.md`, L-B-20).
                "claims": [
                    { "path": ["credentialSubject", "first_name"], "mandatory": true, "sd": "always" },
                    { "path": ["credentialSubject", "id"], "sd": "always" },
                    { "path": ["credentialSubject", "last_name"], "mandatory": true, "sd": "always" },
                ]
            })
        );
    }

    #[tokio::test]
    async fn unknown_or_malformed_credential_configuration_ids_are_not_found() {
        let (app, _) = setup().await;

        for encoded_credential_configuration_id in [URL_SAFE_NO_PAD.encode("unknown"), "a".to_string()] {
            let (status, _) = get(&app, &encoded_credential_configuration_id).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{encoded_credential_configuration_id}");
        }
    }
}
