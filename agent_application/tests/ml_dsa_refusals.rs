//! A template's ML-DSA signing algorithm is refused where no credential could be signed with it: on the template when
//! its format can't be, and on creating a credential when the DID document has no key for it.

use agent_application::{router, state};
use agent_secret_manager::subject::Subject;
use agent_shared::config::{config_mut, SupportedDidMethod, ToggleOptions};
use axum::{
    body::Body,
    extract::Request,
    http::{header, StatusCode},
    Router,
};
use serde_json::{json, Value};
use std::sync::Arc;
use tower::ServiceExt;

async fn post(app: &Router, uri: &str, body: Value) -> (StatusCode, Value) {
    let request = Request::post(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

fn template(holder_type: &str) -> Value {
    json!({
        "title": "Diploma",
        "dataModel": "w3c_vc_data_model_v2-0",
        "holderType": holder_type,
        "status": "published",
        "signingAlgorithm": "ML-DSA-65",
        "schema": { "type": "object", "properties": { "name": { "type": "string" } } }
    })
}

#[tokio::test]
async fn refuses_an_ml_dsa_template_algorithm_no_credential_can_be_signed_with() {
    // Each file in `tests/` runs in its own process, so this only configures this test binary.
    let _database = bc_holder::test_utils::configure_test_database().await;
    config_mut().did_methods = [(
        SupportedDidMethod::Web,
        ToggleOptions {
            enabled: true,
            preferred: Some(true),
        },
    )]
    .into();
    let state = state(Arc::new(Subject::test_subject().await)).await.unwrap();
    state.mark_ready();
    let app = router(state);

    // A template for organizations issues `jwt_vc_json` credentials, which ML-DSA can't sign.
    let (status, problem) = post(&app, "/v0/create-new-template", template("organization")).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{problem}");
    assert!(
        problem["type"]
            .as_str()
            .unwrap()
            .ends_with("library#unsupported-signing-algorithm-for-format"),
        "{problem}"
    );

    // A template for individuals issues SD-JWT VCs, which ML-DSA signs, so the template is accepted. The DID document
    // has no ML-DSA key, so no credential is created from it.
    let (status, template) = post(&app, "/v0/create-new-template", template("individual")).await;
    assert!(status.is_success(), "{status} {template}");
    let (status, problem) = post(
        &app,
        "/v0/credentials",
        json!({
            "templateId": template["id"],
            "offerId": "offer",
            "credential": { "credentialSubject": { "name": "Ferris" } }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{problem}");
    assert!(
        problem["type"]
            .as_str()
            .unwrap()
            .ends_with("issuance#no-signing-key-for-algorithm"),
        "{problem}"
    );
}
