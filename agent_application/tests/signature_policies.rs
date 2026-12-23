//! Signature Policies and the Default Verification Policy in the running application: which keys sign the credentials
//! of a template at a moment a test clock tells.

use agent_application::{router, state_at};
use agent_issuance::application::signing_at_creation::sign_at_creation;
use agent_issuance::state::IssuanceState;
use agent_kms::policy::ports::test_utils::TestClock;
use agent_secret_manager::subject::{MethodKey, Subject};
use agent_shared::config::{config_mut, SupportedDidMethod, ToggleOptions};
use agent_shared::sd_jwt_json::SdJwtJson;
use axum::{
    body::Body,
    extract::Request,
    http::{header, StatusCode},
    Router,
};
use identity_kit::did::{DidDocument, DidUrl};
use identity_kit::jose::{CompactJws, DefaultVerifier, JwsAlgorithm};
use serde_json::{json, Value};
use serial_test::serial;
use std::sync::Arc;
use tower::ServiceExt;

const T0: &str = "2030-01-01T00:00:00Z";
const T1: &str = "2030-02-01T00:00:00Z";
const T2: &str = "2030-03-01T00:00:00Z";

struct Application {
    app: Router,
    issuance: Arc<IssuanceState>,
    issuer: Arc<Subject>,
    clock: TestClock,
}

/// The application with the `kms` feature and a `did:web` issuer, at `T0`. Each file in `tests/` runs in its own
/// process, so this only configures this test binary. The in-memory provider and event store need the `development`
/// profile.
async fn application() -> Application {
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

    let clock = TestClock::at(T0);
    let issuer = Arc::new(Subject::test_subject().await);
    let application = state_at(issuer.clone(), clock.clock()).await.unwrap();
    let issuance = application.api.issuance_state.clone().unwrap();

    Application {
        app: router(application),
        issuance,
        issuer,
        clock,
    }
}

async fn send(app: &Router, request: Request<Body>) -> (StatusCode, Option<String>, Value) {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let location = response
        .headers()
        .get(header::LOCATION)
        .map(|location| location.to_str().unwrap().to_string());
    let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, location, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

fn post_request(uri: &str, body: &Value) -> Request<Body> {
    Request::post(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

async fn post(app: &Router, uri: &str, body: Value) -> (Option<String>, Value) {
    let (status, location, body) = send(app, post_request(uri, &body)).await;
    assert!(status.is_success(), "{uri}: {status} {body}");
    (location, body)
}

async fn get(app: &Router, uri: &str) -> Value {
    let (status, _, body) = send(app, Request::get(uri).body(Body::empty()).unwrap()).await;
    assert!(status.is_success(), "{uri}: {status} {body}");
    body
}

/// The configured ES256 key of the issuer, as policies name it.
const BUILT_IN_ES256: &str = "built-in-es256";

/// Creates a key of the in-memory provider, which adds it to the `did:web` document.
async fn create_key(app: &Router, algorithm: &str) -> Value {
    post(
        app,
        "/v0/add-key-provider",
        json!({ "providerType": "in_memory", "name": "Local keys" }),
    )
    .await;
    let (_, key) = post(
        app,
        "/v0/create-key",
        json!({ "providerType": "in_memory", "algorithm": algorithm }),
    )
    .await;
    key
}

async fn template(app: &Router, title: &str) -> String {
    let (_, template) = post(
        app,
        "/v0/create-new-template",
        json!({
            "title": title,
            "dataModel": "w3c_vc_data_model_v2-0",
            "holderType": "individual",
            "status": "published",
            "schema": { "type": "object", "properties": { "name": { "type": "string" } } }
        }),
    )
    .await;
    template["id"].as_str().unwrap().to_string()
}

/// An unsigned credential of the template with its offer, as it is before a wallet redeems the offer.
async fn offered_credential(app: &Router, template_id: &str, offer_id: &str) -> String {
    let (location, _) = post(
        app,
        "/v0/credentials",
        json!({
            "templateId": template_id,
            "offerId": offer_id,
            "credential": { "credentialSubject": { "name": "Ferris" } }
        }),
    )
    .await;
    location.unwrap().rsplit('/').next().unwrap().to_string()
}

/// Signs the credential with the command that redeeming its offer signs it with, without a holder to bind it to, and
/// gives it back as issued.
async fn redeem(application: &Application, credential_id: &str) -> String {
    sign_at_creation(&application.issuance, credential_id).await.unwrap();
    let credential = get(&application.app, &format!("/v0/credentials/{credential_id}")).await;
    credential["signed"].as_str().unwrap().to_string()
}

async fn issue(application: &Application, template_id: &str, offer_id: &str) -> String {
    let credential_id = offered_credential(&application.app, template_id, offer_id).await;
    redeem(application, &credential_id).await
}

/// The algorithm and `kid` of a signed JWT, after its signature is verified with the key the `did:web` document has
/// for that `kid`.
async fn verified(app: &Router, jwt: &str) -> (JwsAlgorithm, DidUrl) {
    let document: DidDocument = serde_json::from_value(get(app, "/.well-known/did.json").await).unwrap();
    let jws = CompactJws::decode(jwt).unwrap();
    let method: DidUrl = jws.kid().unwrap().parse().unwrap();
    let public_key = document.verification_method(&method).unwrap().public_key_jwk().unwrap();
    assert!(
        jws.verify(&DefaultVerifier, public_key).is_ok(),
        "{method} doesn't verify"
    );
    (jws.alg(), method)
}

/// The algorithm of a credential in compact serialization, verified.
async fn compact_algorithm(app: &Router, credential: &str) -> JwsAlgorithm {
    assert!(!SdJwtJson::is_json(credential), "expected compact serialization");
    verified(app, credential.split('~').next().unwrap()).await.0
}

#[tokio::test]
#[serial]
async fn a_fresh_deployment_is_seeded_and_signs_with_es256() {
    let application = application().await;
    let app = &application.app;

    let policies = get(app, "/v0/get-all-signature-policies").await;
    assert_eq!(policies.as_array().unwrap().len(), 1);
    assert_eq!(policies[0]["id"], "default");
    assert_eq!(policies[0]["isDefault"], true);
    assert_eq!(
        policies[0]["schedule"],
        json!([{ "effectiveFrom": T0, "keys": [{ "id": BUILT_IN_ES256, "algorithm": "ES256" }] }])
    );
    assert_eq!(
        get(app, "/v0/get-verification-policy").await["schedule"],
        json!([{ "effectiveFrom": T0, "algorithms": ["ES256", "EdDSA"] }])
    );

    // The configuration of the tests prefers EdDSA, which the policies ignore.
    let template_id = template(app, "Diploma").await;
    let credential = issue(&application, &template_id, "offer").await;
    assert_eq!(compact_algorithm(app, &credential).await, JwsAlgorithm::ES256);

    let issuer_signed_jwt = CompactJws::decode(credential.split('~').next().unwrap()).unwrap();
    let claims: Value = serde_json::from_slice(issuer_signed_jwt.payload()).unwrap();
    let status_list: axum::http::Uri = claims["status"]["status_list"]["uri"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let request = Request::get(status_list.path()).body(Body::empty()).unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let status_list_token = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let status_list_token = CompactJws::decode(std::str::from_utf8(&status_list_token).unwrap()).unwrap();
    assert_eq!(status_list_token.alg(), JwsAlgorithm::ES256);

    let metadata = get(app, "/.well-known/openid-credential-issuer").await;
    assert_eq!(
        metadata["credential_configurations_supported"][&template_id]["credential_signing_alg_values_supported"],
        json!(["ES256"])
    );
}

#[tokio::test]
#[serial]
async fn a_template_moves_from_es256_over_dual_signing_to_ml_dsa() {
    let application = application().await;
    let app = &application.app;
    let ml_dsa = create_key(app, "ML-DSA-65").await["id"].clone();
    let moving = template(app, "Diploma").await;
    let staying = template(app, "Membership").await;

    let (_, policy) = post(
        app,
        "/v0/create-signature-policy",
        json!({
            "name": "Diplomas",
            "templateIds": [moving],
            "schedule": [
                { "effectiveFrom": "now", "keyIds": [BUILT_IN_ES256] },
                { "effectiveFrom": T1, "keyIds": [BUILT_IN_ES256, ml_dsa] },
                { "effectiveFrom": T2, "keyIds": [ml_dsa] }
            ]
        }),
    )
    .await;
    let summary = get(
        app,
        &format!("/v0/get-signature-policy/{}", policy["id"].as_str().unwrap()),
    )
    .await;
    assert_eq!(summary["summary"]["warnings"], json!([]));

    // Until T1.
    let credential = issue(&application, &moving, "offer-1").await;
    assert_eq!(compact_algorithm(app, &credential).await, JwsAlgorithm::ES256);
    let offered_before_t2 = offered_credential(app, &moving, "offer-before-t2").await;

    // From T1: one credential with both signatures.
    application.clock.set(T1);
    let credential = issue(&application, &moving, "offer-2").await;
    let dual = SdJwtJson::parse(&credential).unwrap();
    assert_eq!(dual.signatures.len(), 2);
    let (first_algorithm, first_method) = verified(app, &dual.compact_jwt(0).unwrap()).await;
    let (second_algorithm, second_method) = verified(app, &dual.compact_jwt(1).unwrap()).await;
    assert_eq!(
        (first_algorithm, second_algorithm),
        (JwsAlgorithm::ES256, JwsAlgorithm::MlDsa65)
    );
    assert_eq!(first_method.did(), second_method.did());
    assert_ne!(first_method, second_method);
    assert_eq!(
        get(app, "/.well-known/openid-credential-issuer").await["credential_configurations_supported"][&moving]
            ["credential_signing_alg_values_supported"],
        json!(["ES256", "ML-DSA-65"])
    );
    let credential = issue(&application, &staying, "offer-3").await;
    assert_eq!(compact_algorithm(app, &credential).await, JwsAlgorithm::ES256);

    // From T2.
    application.clock.set(T2);
    let credential = issue(&application, &moving, "offer-4").await;
    assert_eq!(compact_algorithm(app, &credential).await, JwsAlgorithm::MlDsa65);
    let credential = redeem(&application, &offered_before_t2).await;
    assert_eq!(compact_algorithm(app, &credential).await, JwsAlgorithm::MlDsa65);
    let credential = issue(&application, &staying, "offer-5").await;
    assert_eq!(compact_algorithm(app, &credential).await, JwsAlgorithm::ES256);
}

#[tokio::test]
#[serial]
async fn a_key_that_cannot_sign_refuses_to_issue_until_it_is_replaced() {
    let application = application().await;
    let app = &application.app;
    let key = create_key(app, "ES256").await;
    let method: DidUrl = serde_json::from_value(key["verificationMethodId"].clone()).unwrap();
    let affected = template(app, "Diploma").await;
    let other = template(app, "Membership").await;
    let (_, policy) = post(
        app,
        "/v0/create-signature-policy",
        json!({
            "templateIds": [affected],
            "schedule": [{ "effectiveFrom": "now", "keyIds": [key["id"]] }]
        }),
    )
    .await;
    let policy_uri = format!("/v0/get-signature-policy/{}", policy["id"].as_str().unwrap());

    let credential = issue(&application, &affected, "offer-1").await;
    assert_eq!(verified(app, credential.split('~').next().unwrap()).await.1, method);

    // The provider of the key stops answering. The configured key of the same algorithm doesn't sign in its place.
    application
        .issuer
        .set_method_key(
            method.clone(),
            MethodKey::Unavailable("its provider is unreachable".into()),
        )
        .await;
    let warnings = get(app, &policy_uri).await["summary"]["warnings"].clone();
    assert_eq!(warnings.as_array().unwrap().len(), 1, "{warnings}");
    assert_eq!(
        (&warnings[0]["type"], &warnings[0]["keyId"]),
        (&json!("key-not-ready"), &key["id"])
    );
    let credential_id = offered_credential(app, &affected, "offer-2").await;
    let refusal = sign_at_creation(&application.issuance, &credential_id)
        .await
        .unwrap_err()
        .to_string();
    assert!(refusal.contains("its provider is unreachable"), "{refusal}");
    let unsigned = get(app, &format!("/v0/credentials/{credential_id}")).await;
    assert!(unsigned["signed"].is_null());
    let credential = issue(&application, &other, "offer-3").await;
    assert_eq!(compact_algorithm(app, &credential).await, JwsAlgorithm::ES256);

    // Replacing the key in every policy at once takes the template back to a key that signs.
    application.clock.set(T1);
    let (_, replacement) = post(
        app,
        "/v0/replace-signing-key",
        json!({ "keyId": key["id"], "replacementKeyId": BUILT_IN_ES256 }),
    )
    .await;
    assert_eq!(replacement, json!({ "effectiveFrom": T1, "policyIds": [policy["id"]] }));
    let credential = redeem(&application, &credential_id).await;
    assert_ne!(verified(app, credential.split('~').next().unwrap()).await.1, method);
    assert_eq!(get(app, &policy_uri).await["summary"]["warnings"], json!([]));
    let keys = get(app, "/v0/get-all-keys").await;
    let retired = keys.as_array().unwrap().iter().find(|listed| listed["id"] == key["id"]);
    assert_eq!(
        retired.map(|key| (&key["retired"], &key["usage"])),
        Some((&json!(true), &json!("past")))
    );
}

#[tokio::test]
#[serial]
async fn one_of_two_concurrent_policies_naming_a_template_is_refused() {
    let application = application().await;
    let app = &application.app;
    let template_id = template(app, "Diploma").await;
    let draft = json!({
        "templateIds": [template_id],
        "schedule": [{ "effectiveFrom": "now", "keyIds": [BUILT_IN_ES256] }]
    });

    let (first, second) = tokio::join!(
        send(app, post_request("/v0/create-signature-policy", &draft)),
        send(app, post_request("/v0/create-signature-policy", &draft)),
    );

    let mut statuses = [first.0, second.0];
    statuses.sort();
    assert_eq!(statuses, [StatusCode::CREATED, StatusCode::CONFLICT]);
    let refused = if first.0 == StatusCode::CONFLICT {
        first.2
    } else {
        second.2
    };
    assert_eq!(refused["title"], "Policy Conflict");
    assert_eq!(refused["errors"][0]["type"], "policy-conflict");
    assert_eq!(
        get(app, "/v0/get-all-signature-policies")
            .await
            .as_array()
            .unwrap()
            .len(),
        2
    );
}
