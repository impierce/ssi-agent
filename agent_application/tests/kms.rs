//! The Key Management System wired into the application: its keys sign for the `did:web` document through the signing
//! cache of the shared subject, which issuance, verification, authorization and the holder sign through.

use agent_application::{router, state};
use agent_secret_manager::{signer::SubjectSigner, subject::Subject};
use agent_shared::config::{config_mut, SupportedDidMethod, ToggleOptions};
use axum::{body::Body, extract::Request, http::StatusCode, Router};
use identity_kit::jose::{DefaultVerifier, Jwk, JwsAlgorithm, JwsVerifier, Signer};
use serde_json::{json, Value};
use serial_test::serial;
use std::sync::Arc;
use tower::ServiceExt;

async fn send(app: &Router, uri: &str, body: Value) -> (StatusCode, Value) {
    let request = Request::post(uri)
        .header("Content-Type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

async fn post(app: &Router, uri: &str, body: Value) -> Value {
    let (status, body) = send(app, uri, body).await;
    assert!(status.is_success(), "{uri}: {status} {body}");
    body
}

/// Configures this test binary for the KMS with its in-memory provider and the `did:web` document only. Each file in
/// `tests/` runs in its own process, so this only configures this test binary. The in-memory provider and event store
/// need the `development` profile.
fn configure() {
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
}

/// The application on the configured test database, its routes, and the subject it signs with.
async fn start(subject: &Arc<Subject>) -> Router {
    let state = state(Arc::clone(subject)).await.unwrap();
    state.verify_persisted_events().await;
    router(state)
}

/// Creates an ES256 key in the in-memory provider and adds it to the `did:web` document; returns the key and its
/// verification method.
async fn add_key(app: &Router) -> (Value, Value) {
    let key = post(
        app,
        "/v0/create-key",
        json!({ "providerType": "in_memory", "algorithm": "ES256" }),
    )
    .await;
    let method = post(app, "/v0/add-key-to-document", json!({ "keyId": key["id"] })).await;
    (key, method["verificationMethodId"].clone())
}

/// Whether what `subject` signs for the `did:web` document with ES256, as issuance and verification sign, verifies with
/// `public_key`.
async fn signs_with(subject: &Arc<Subject>, public_key: &Jwk) -> bool {
    let signer = SubjectSigner::new(
        Arc::clone(subject),
        SupportedDidMethod::Web.to_string(),
        jsonwebtoken::Algorithm::ES256,
    )
    .await
    .unwrap();
    let signature = signer.sign(b"message").await.unwrap();
    DefaultVerifier
        .verify(JwsAlgorithm::ES256, b"message", &signature, public_key)
        .is_ok()
}

#[tokio::test]
#[serial]
async fn a_kms_key_signs_with_the_key_its_provider_holds() {
    configure();
    let _database = bc_holder::test_utils::configure_test_database().await;
    let subject = Arc::new(Subject::test_subject().await);
    let app = start(&subject).await;
    post(
        &app,
        "/v0/add-key-provider",
        json!({ "providerType": "in_memory", "name": "Local keys" }),
    )
    .await;
    let (key, method) = add_key(&app).await;
    post(
        &app,
        "/v0/select-signing-key",
        json!({ "verificationMethodId": method }),
    )
    .await;
    // The key signs once the requests that created, added and selected it have answered, and `/readyz` counts the
    // projections of the key management and identity contexts.
    let ready = app
        .clone()
        .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert!(ready.status().is_success(), "{}", ready.status());

    let public_key: Jwk = serde_json::from_value(key["publicKey"].clone()).unwrap();
    assert!(signs_with(&subject, &public_key).await);
}

/// The identity context keeps the signing cache of the subject the other contexts sign through: after its start, the
/// configured issuer key signs; after a key of the KMS is selected, that key; after it is deselected, the configured
/// key again.
#[tokio::test]
#[serial]
async fn signs_through_the_cache_after_the_start_and_after_key_changes() {
    configure();
    let _database = bc_holder::test_utils::configure_test_database().await;
    let subject = Arc::new(Subject::test_subject().await);
    let app = start(&subject).await;
    let configured = subject
        .issuer_signer(jsonwebtoken::Algorithm::ES256)
        .await
        .unwrap()
        .public_jwk()
        .clone();
    assert!(
        signs_with(&subject, &configured).await,
        "the configured key signs after the start"
    );

    post(
        &app,
        "/v0/add-key-provider",
        json!({ "providerType": "in_memory", "name": "Local keys" }),
    )
    .await;
    let (key, method) = add_key(&app).await;
    assert!(
        signs_with(&subject, &configured).await,
        "an added key signs once selected only"
    );
    post(
        &app,
        "/v0/select-signing-key",
        json!({ "verificationMethodId": method }),
    )
    .await;
    let public_key: Jwk = serde_json::from_value(key["publicKey"].clone()).unwrap();
    assert!(signs_with(&subject, &public_key).await, "the selected key signs");

    post(&app, "/v0/deselect-signing-key", json!({ "algorithm": "ES256" })).await;
    assert!(
        signs_with(&subject, &configured).await,
        "the configured key signs again"
    );
}

/// A key the signing cache holds as unable to sign cannot be selected: after a restart, the in-memory provider no
/// longer holds the key it created, so the key of the verification method is gone and selecting it is refused, and the
/// configured key keeps signing.
#[tokio::test]
#[serial]
async fn a_key_that_cannot_sign_cannot_be_selected() {
    configure();
    let _database = bc_holder::test_utils::configure_test_database().await;
    let subject = Arc::new(Subject::test_subject().await);
    let app = start(&subject).await;
    post(
        &app,
        "/v0/add-key-provider",
        json!({ "providerType": "in_memory", "name": "Local keys" }),
    )
    .await;
    let (_key, method) = add_key(&app).await;
    drop(app);

    let subject = Arc::new(Subject::test_subject().await);
    let app = start(&subject).await;
    let (status, problem) = send(
        &app,
        "/v0/select-signing-key",
        json!({ "verificationMethodId": method }),
    )
    .await;

    assert_eq!(status, StatusCode::CONFLICT, "{problem}");
    let configured = subject
        .issuer_signer(jsonwebtoken::Algorithm::ES256)
        .await
        .unwrap()
        .public_jwk()
        .clone();
    assert!(signs_with(&subject, &configured).await);
}
