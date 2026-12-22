//! Credentials signed with ML-DSA by a key of the Key Management System, from a template that asks for it.

use agent_application::{router, state};
use agent_issuance::application::signing_at_creation::sign_at_creation;
use agent_secret_manager::subject::Subject;
use agent_shared::config::{config_mut, Pkcs11Config, SupportedDidMethod, ToggleOptions};
use axum::{body::Body, extract::Request, http::header, Router};
use identity_kit::did::{DidDocument, DidUrl};
use identity_kit::jose::{CompactJws, DefaultVerifier};
use serde_json::{json, Value};
use serial_test::serial;
use std::sync::Arc;
use tower::ServiceExt;

async fn send(app: &Router, request: Request<Body>) -> (Option<String>, Value) {
    let uri = request.uri().to_string();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let location = response
        .headers()
        .get(header::LOCATION)
        .map(|location| location.to_str().unwrap().to_string());
    let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
    assert!(
        status.is_success(),
        "{uri}: {status} {}",
        String::from_utf8_lossy(&body)
    );
    (location, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

async fn post(app: &Router, uri: &str, body: Value) -> (Option<String>, Value) {
    let request = Request::post(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    send(app, request).await
}

async fn get(app: &Router, uri: &str) -> Value {
    send(app, Request::get(uri).body(Body::empty()).unwrap()).await.1
}

fn configure() {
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
}

#[tokio::test]
#[serial]
async fn issues_an_ml_dsa_credential_with_an_in_memory_kms_key() {
    configure();

    issues_an_ml_dsa_credential("in_memory").await;
}

/// Needs a token that signs with ML-DSA, such as Kryoptic, given by `PKCS11_MODULE`, `PKCS11_TOKEN_LABEL` and
/// `PKCS11_PIN`. Passes without doing anything unless `PKCS11_EXPECT_ML_DSA` is set.
#[tokio::test]
#[serial]
async fn issues_an_ml_dsa_credential_with_an_hsm_key() {
    if std::env::var_os("PKCS11_EXPECT_ML_DSA").is_none() {
        eprintln!("PKCS11_EXPECT_ML_DSA is not set; skipping the test");
        return;
    }
    configure();
    let pin_file = std::env::temp_dir().join(format!("unicore-hsm-pin-{}", std::process::id()));
    std::fs::write(&pin_file, std::env::var("PKCS11_PIN").unwrap()).unwrap();
    config_mut().pkcs11 = Some(Pkcs11Config {
        module: std::env::var("PKCS11_MODULE").unwrap().into(),
        token_label: std::env::var("PKCS11_TOKEN_LABEL").unwrap(),
        pin_file: pin_file.clone(),
    });

    issues_an_ml_dsa_credential("pkcs11").await;

    std::fs::remove_file(pin_file).unwrap();
}

async fn issues_an_ml_dsa_credential(provider_type: &str) {
    let application = state(Arc::new(Subject::test_subject().await)).await.unwrap();
    let issuance = application.api.issuance_state.clone().unwrap();
    let app = router(application);
    post(
        &app,
        "/v0/add-key-provider",
        json!({ "providerType": provider_type, "name": "Keys" }),
    )
    .await;
    let (_, key) = post(
        &app,
        "/v0/create-key",
        json!({ "providerType": provider_type, "algorithm": "ML-DSA-65" }),
    )
    .await;
    let (_, method) = post(&app, "/v0/add-key-to-document", json!({ "keyId": key["id"] })).await;
    post(
        &app,
        "/v0/select-signing-key",
        json!({ "verificationMethodId": method["verificationMethodId"] }),
    )
    .await;
    let (_, template) = post(
        &app,
        "/v0/create-new-template",
        json!({
            "title": "Diploma",
            "dataModel": "w3c_vc_data_model_v2-0",
            "holderType": "individual",
            "status": "published",
            "signingAlgorithm": "ML-DSA-65",
            "schema": { "type": "object", "properties": { "name": { "type": "string" } } }
        }),
    )
    .await;
    let (location, _) = post(
        &app,
        "/v0/credentials",
        json!({
            "templateId": template["id"],
            "offerId": "offer",
            "credential": { "credentialSubject": { "name": "Ferris" } }
        }),
    )
    .await;
    let credential_id = location.unwrap().rsplit('/').next().unwrap().to_string();

    // Signs the credential as redeeming its offer does, without a holder to bind it to.
    sign_at_creation(&issuance, &credential_id).await.unwrap();

    let credential = get(&app, &format!("/v0/credentials/{credential_id}")).await;
    let issuer_signed_jwt = credential["signed"].as_str().unwrap().split('~').next().unwrap();
    let document: DidDocument = serde_json::from_value(get(&app, "/.well-known/did.json").await).unwrap();
    let method: DidUrl = serde_json::from_value(method["verificationMethodId"].clone()).unwrap();
    let public_key = document.verification_method(&method).unwrap().public_key_jwk().unwrap();
    let jws = CompactJws::decode(issuer_signed_jwt).unwrap();
    assert!(jws.verify(&DefaultVerifier, public_key).is_ok());
}
