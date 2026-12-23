//! The Key Management System wired into the application: its keys are published in the `did:web` document and sign
//! the credentials of the templates whose Signature Policy names them.

use agent_application::{router, state};
use agent_issuance::application::signing_at_creation::sign_at_creation;
use agent_secret_manager::subject::Subject;
use agent_shared::config::{config_mut, SupportedDidMethod, ToggleOptions};
use axum::{body::Body, extract::Request, http::StatusCode, Router};
use identity_kit::jose::{CompactJws, DefaultVerifier, Jwk};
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

/// The key `id` as `get-all-keys` lists it.
async fn listed(app: &Router, id: &Value) -> Value {
    let keys = get(app, "/v0/get-all-keys").await;
    let key = keys.as_array().unwrap().iter().find(|key| &key["id"] == id);
    key.unwrap_or_else(|| panic!("{id} isn't listed in {keys}")).clone()
}

#[tokio::test]
async fn a_kms_key_is_published_when_created_signs_for_the_policy_that_names_it_and_is_withdrawn_when_deleted() {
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
    let application = state(Arc::new(Subject::test_subject().await)).await.unwrap();
    let issuance = application.api.issuance_state.clone().unwrap();
    let app = router(application);

    // Before any key is created, the keys the issuer is configured with are the keys policies can name.
    let built_in = get(&app, "/v0/get-all-keys").await;
    let built_in: Vec<(&Value, &Value, &Value)> = built_in
        .as_array()
        .unwrap()
        .iter()
        .map(|key| (&key["id"], &key["builtIn"], &key["usage"]))
        .collect();
    assert_eq!(
        built_in,
        [
            (&json!("built-in-es256"), &json!(true), &json!("signing")),
            (&json!("built-in-eddsa"), &json!(true), &json!("unused"))
        ]
    );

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
    assert_eq!(
        (&key["builtIn"], &key["ready"], &key["usage"], &key["retired"]),
        (&json!(false), &json!(true), &json!("unused"), &json!(false))
    );
    assert_eq!(listed(&app, &key["id"]).await, key);

    // One template whose credentials are issued as an SD-JWT, and one as `jwt_vc_json`.
    let mut templates = vec![];
    for (title, data_model) in [
        ("Diploma", "w3c_vc_data_model_v2-0"),
        ("Certificate", "w3c_vc_data_model_v1-1"),
    ] {
        let template = post(
            &app,
            "/v0/create-new-template",
            json!({
                "title": title,
                "dataModel": data_model,
                "holderType": "individual",
                "status": "published",
                "schema": { "type": "object", "properties": { "name": { "type": "string" } } }
            }),
        )
        .await;
        templates.push(template["id"].clone());
    }
    let policy = post(
        &app,
        "/v0/create-signature-policy",
        json!({
            "templateIds": templates,
            "schedule": [{ "effectiveFrom": "now", "keyIds": [key["id"]] }]
        }),
    )
    .await;
    assert_eq!(
        policy["schedule"][0]["keys"],
        json!([{ "id": key["id"], "algorithm": "ES256" }])
    );
    assert_eq!(listed(&app, &key["id"]).await["usage"], "signing");

    // The key signs the credentials of both templates, not the configured key of its algorithm.
    let public_key: Jwk = serde_json::from_value(key["publicKey"].clone()).unwrap();
    for (offer, template) in templates.iter().enumerate() {
        let request = Request::post("/v0/credentials")
            .header("Content-Type", "application/json")
            .body(Body::from(
                json!({
                    "templateId": template,
                    "offerId": format!("offer-{offer}"),
                    "credential": { "credentialSubject": { "name": "Ferris" } }
                })
                .to_string(),
            ))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert!(response.status().is_success(), "{}", response.status());
        let location = response.headers()["location"].to_str().unwrap().to_string();
        let credential_id = location.rsplit('/').next().unwrap();
        sign_at_creation(&issuance, credential_id).await.unwrap();
        let credential = get(&app, &format!("/v0/credentials/{credential_id}")).await;
        let jws = CompactJws::decode(credential["signed"].as_str().unwrap().split('~').next().unwrap()).unwrap();
        assert_eq!(Some(jws.kid().unwrap()), method.as_str(), "{template}");
        assert!(jws.verify(&DefaultVerifier, &public_key).is_ok(), "{template}");
    }

    let (refused, problem) = try_post(&app, "/v0/delete-key", json!({ "id": key["id"] })).await;
    assert_eq!(refused, StatusCode::CONFLICT, "{problem}");
    assert_eq!(problem["title"], "Key In Use");
    assert!(document_methods(&app).await.contains(&method));

    post(&app, "/v0/delete-signature-policy", json!({ "id": policy["id"] })).await;
    post(&app, "/v0/delete-key", json!({ "id": key["id"] })).await;
    assert!(!document_methods(&app).await.contains(&method));
    assert_eq!(get(&app, "/v0/get-all-keys").await.as_array().unwrap().len(), 2);
}
