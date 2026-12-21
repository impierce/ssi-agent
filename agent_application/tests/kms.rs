//! The Key Management System wired into the application: its keys are published in the `did:web` document and sign
//! for it.

use agent_application::{router, state};
use agent_secret_manager::{signer::SubjectSigner, subject::Subject};
use agent_shared::config::{config_mut, SupportedDidMethod, ToggleOptions};
use axum::{body::Body, extract::Request, http::StatusCode, Router};
use identity_kit::jose::{DefaultVerifier, Jwk, JwsAlgorithm, JwsVerifier, Signer};
use serde_json::{json, Value};
use std::sync::Arc;
use tower::ServiceExt;

async fn send(app: &Router, request: Request) -> (StatusCode, Value) {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

async fn try_post(app: &Router, uri: &str, body: Value) -> (StatusCode, Value) {
    let request = Request::post(uri)
        .header("Content-Type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    send(app, request).await
}

async fn post(app: &Router, uri: &str, body: Value) -> Value {
    let (status, body) = try_post(app, uri, body).await;
    assert!(status.is_success(), "{uri}: {status} {body}");
    body
}

async fn get(app: &Router, uri: &str) -> Value {
    let (status, body) = send(app, Request::get(uri).body(Body::empty()).unwrap()).await;
    assert!(status.is_success(), "{uri}: {status} {body}");
    body
}

/// The ids of the verification methods of the `did:web` document.
async fn document_methods(app: &Router) -> Vec<Value> {
    let document = get(app, "/.well-known/did.json").await;
    document["verificationMethod"]
        .as_array()
        .unwrap()
        .iter()
        .map(|method| method["id"].clone())
        .collect()
}

#[tokio::test]
async fn a_kms_key_is_published_when_created_signs_once_selected_and_is_withdrawn_when_deleted() {
    // Each file in `tests/` runs in its own process, so this only configures this test binary. The in-memory provider
    // and event store need the `development` profile.
    std::env::set_var("UNICORE__PROFILE", "development");
    std::env::set_var("UNICORE__EVENT_STORE__TYPE", "in_memory");
    config_mut().feature.kms = true;
    config_mut().did_methods = [(
        SupportedDidMethod::Web,
        ToggleOptions {
            enabled: true,
            preferred: Some(true),
        },
    )]
    .into();
    let subject = Arc::new(Subject::test_subject().await);
    let app = router(state(subject.clone()).await.unwrap());
    post(
        &app,
        "/v0/add-key-provider",
        json!({ "providerType": "in_memory", "name": "Local keys" }),
    )
    .await;
    let key = post(
        &app,
        "/v0/create-key",
        json!({ "providerType": "in_memory", "algorithm": "ES256" }),
    )
    .await;
    let method = key["verificationMethodId"].clone();
    assert!(document_methods(&app).await.contains(&method), "{method}");
    assert_eq!(get(&app, "/v0/get-all-keys").await, json!([key]));

    post(
        &app,
        "/v0/select-signing-key",
        json!({ "verificationMethodId": method }),
    )
    .await;
    let signer = SubjectSigner::new(subject, SupportedDidMethod::Web, JwsAlgorithm::ES256)
        .await
        .unwrap();

    let signature = signer.sign(b"message").await.unwrap();

    let public_key: Jwk = serde_json::from_value(key["publicKey"].clone()).unwrap();
    assert!(DefaultVerifier
        .verify(JwsAlgorithm::ES256, b"message", &signature, &public_key)
        .is_ok());
    assert_eq!(get(&app, "/v0/get-all-keys").await[0]["selectedToSign"], true);

    let (refused, problem) = try_post(&app, "/v0/delete-key", json!({ "id": key["id"] })).await;
    assert_eq!(refused, StatusCode::CONFLICT, "{problem}");
    assert!(document_methods(&app).await.contains(&method));

    post(&app, "/v0/deselect-signing-key", json!({ "algorithm": "ES256" })).await;
    post(&app, "/v0/delete-key", json!({ "id": key["id"] })).await;
    assert!(!document_methods(&app).await.contains(&method));
    assert_eq!(get(&app, "/v0/get-all-keys").await, json!([]));
}
