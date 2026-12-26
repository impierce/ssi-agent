//! Credentials signed with ML-DSA by a key of the Key Management System, from a template that asks for it.

use agent_application::{router, state, IssuanceState};
use agent_secret_manager::subject::Subject;
use agent_shared::config::{config_mut, SupportedDidMethod, ToggleOptions};
use axum::{body::Body, extract::Request, http::header, Router};
use bc_issuance::facade::{Issuance, Settings};
use bc_issuance::services::Services;
use bc_issuance::signing::InstanceSigner;
use bc_issuance::templates::{NoOpReissuancePolicy, SigningAtCreationPolicy};
use identity_kit::did::{DidDocument, DidUrl};
use identity_kit::jose::{CompactJws, DefaultVerifier};
use serde_json::{json, Value};
use std::sync::Arc;
use tower::ServiceExt;

/// The body of a successful answer, as text, and its `Location`.
async fn send(app: &Router, request: Request<Body>) -> (Option<String>, String) {
    let uri = request.uri().to_string();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let location = response
        .headers()
        .get(header::LOCATION)
        .map(|location| location.to_str().unwrap().to_string());
    let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let body = String::from_utf8(body.to_vec()).unwrap();
    assert!(status.is_success(), "{uri}: {status} {body}");
    (location, body)
}

async fn post(app: &Router, uri: &str, body: Value) -> (Option<String>, Value) {
    let request = Request::post(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let (location, body) = send(app, request).await;
    (location, serde_json::from_str(&body).unwrap_or(Value::Null))
}

async fn get(app: &Router, uri: &str) -> Value {
    let (_, body) = send(app, Request::get(uri).body(Body::empty()).unwrap()).await;
    serde_json::from_str(&body).unwrap()
}

/// Signs the credentials of every template when they are created, without a holder to bind them to.
struct SignsAtCreation;

#[async_trait::async_trait]
impl SigningAtCreationPolicy for SignsAtCreation {
    async fn signs_at_creation(&self, _template_id: &str) -> bool {
        true
    }
}

#[tokio::test]
async fn issues_an_ml_dsa_credential_with_an_in_memory_kms_key() {
    // Each file in `tests/` runs in its own process, so this only configures this test binary. The in-memory provider
    // needs the `development` profile.
    std::env::set_var("UNICORE__PROFILE", "development");
    let database = bc_holder::test_utils::configure_test_database().await;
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
    let mut application = state(Arc::clone(&subject)).await.unwrap();
    // Redeeming the offer needs an access token, whose `did:web` key the instance would resolve over the network.
    let issuance = Issuance::start(
        database.client(),
        "https://unicore.test",
        Settings {
            services: Services::system(),
            status_list_signer: Arc::new(InstanceSigner::new(Arc::clone(&subject))),
            issuer: subject,
            templates: application.api.library_state.clone().unwrap(),
            signing_at_creation: Arc::new(SignsAtCreation),
            reissuance_policy: Arc::new(NoOpReissuancePolicy),
        },
    )
    .await
    .unwrap();
    application.api.issuance_state = Some(Arc::new(IssuanceState::new(Arc::new(issuance))));
    application.mark_ready();
    let app = router(application);
    post(
        &app,
        "/v0/add-key-provider",
        json!({ "providerType": "in_memory", "name": "Local keys" }),
    )
    .await;
    let (_, key) = post(
        &app,
        "/v0/create-key",
        json!({ "providerType": "in_memory", "algorithm": "ML-DSA-65" }),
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

    // The metadata say what the credential will be signed with, not the preferred signing algorithm. They follow the
    // template once the reaction to its events has run.
    let template_id = template["id"].as_str().unwrap();
    let metadata = get(&app, "/.well-known/openid-credential-issuer").await;
    assert_eq!(
        metadata["credential_configurations_supported"][template_id]["credential_signing_alg_values_supported"],
        json!(["ML-DSA-65"])
    );

    let credential = get(&app, &format!("/v0/credentials/{credential_id}")).await;
    let issuer_signed_jwt = credential["signed"].as_str().unwrap().split('~').next().unwrap();
    let document: DidDocument = serde_json::from_value(get(&app, "/.well-known/did.json").await).unwrap();
    let method: DidUrl = serde_json::from_value(method["verificationMethodId"].clone()).unwrap();
    let public_key = document.verification_method(&method).unwrap().public_key_jwk().unwrap();
    let jws = CompactJws::decode(issuer_signed_jwt).unwrap();
    assert!(jws.verify(&DefaultVerifier, public_key).is_ok());
}
