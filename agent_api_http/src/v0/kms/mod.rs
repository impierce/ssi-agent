//! Endpoints of the Key Management System. Only mounted when the `kms` feature flag is enabled.

pub mod error;
pub mod key_providers;
pub mod keys;
pub mod openapi;
pub mod policies;

use crate::API_VERSION;
use agent_kms::KmsState;
use axum::{
    routing::{get, post},
    Router,
};
use key_providers::{
    add_key_provider, get_all_key_providers, get_key_provider_keys, remove_key_provider, test_key_provider_connection,
};
use keys::{create_key, delete_key, get_all_keys, import_key};
use policies::{
    create_signature_policy, delete_signature_policy, get_all_signature_policies, get_signature_policy,
    get_signing_algorithms, get_template_signing_schedules, get_verification_policy, update_signature_policy,
    update_verification_policy, validate_signature_policy,
};
use std::sync::Arc;

pub fn router(kms_state: Arc<KmsState>) -> Router {
    Router::new()
        .nest(
            API_VERSION,
            Router::new()
                .route("/add-key-provider", post(add_key_provider))
                .route("/import-key", post(import_key))
                .route("/create-key", post(create_key))
                .route("/create-signature-policy", post(create_signature_policy))
                .route("/delete-key", post(delete_key))
                .route("/delete-signature-policy", post(delete_signature_policy))
                .route("/get-all-keys", get(get_all_keys))
                .route("/get-all-key-providers", get(get_all_key_providers))
                .route("/get-all-signature-policies", get(get_all_signature_policies))
                .route("/get-key-provider-keys/{provider_type}", get(get_key_provider_keys))
                .route("/get-signature-policy/{id}", get(get_signature_policy))
                .route("/get-signing-algorithms", get(get_signing_algorithms))
                .route("/get-template-signing-schedules", get(get_template_signing_schedules))
                .route("/get-verification-policy", get(get_verification_policy))
                .route("/remove-key-provider", post(remove_key_provider))
                .route("/test-key-provider-connection", post(test_key_provider_connection))
                .route("/update-signature-policy", post(update_signature_policy))
                .route("/update-verification-policy", post(update_verification_policy))
                .route("/validate-signature-policy", post(validate_signature_policy)),
        )
        .with_state(kms_state)
}

#[cfg(test)]
mod tests {
    use crate::{app_with_base_path, ApiState};
    use agent_kms::adapter::InMemoryKeyStore;
    use agent_kms::adapter::{KeyProviderAdapter, KeyProviderAdapters, UnreachableKeyProvider};
    use agent_kms::key::publication::{KeyPublication, NowherePublished, PublishedInMemory};
    use agent_kms::key_provider::aggregate::KeyProviderType;
    use agent_kms::kms_state;
    use agent_store::in_memory::InMemory;
    use axum::{body::Body, Router};
    use http::{Request, StatusCode};
    use http_body_util::BodyExt;
    use serde_json::{json, Value};
    use shared_kernel::authorization::NoActorExtractor;
    use shared_kernel::event_bus::EventBusHandle;
    use std::sync::Arc;
    use tower::ServiceExt;

    async fn app_with_kms() -> Router {
        app_publishing_in(Arc::new(NowherePublished)).await
    }

    /// An app whose keys are published in `publication`.
    async fn app_publishing_in(publication: Arc<dyn KeyPublication>) -> Router {
        let adapters: KeyProviderAdapters = [
            (
                KeyProviderType::InMemory,
                Arc::new(InMemoryKeyStore::new()) as Arc<dyn KeyProviderAdapter>,
            ),
            (
                KeyProviderType::AwsKmsAmbient,
                Arc::new(UnreachableKeyProvider("connection refused".to_string())),
            ),
        ]
        .into();
        let kms_state = kms_state(
            &InMemory,
            &EventBusHandle::default(),
            true,
            adapters,
            publication,
            agent_kms::policy::ports::PolicyPorts::default(),
        )
        .await;

        app_with_base_path(
            ApiState {
                kms_state: Some(Arc::new(kms_state)),
                ..Default::default()
            },
            Arc::new(NoActorExtractor),
            "/",
        )
    }

    pub(super) async fn send(app: &Router, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(body.map_or_else(Body::empty, |body| Body::from(body.to_string())))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let body = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap()
        };
        (status, body)
    }

    async fn add(app: &Router, provider_type: &str) {
        let body = json!({ "providerType": provider_type, "name": provider_type });
        assert_eq!(
            send(app, "POST", "/v0/add-key-provider", Some(body)).await.0,
            StatusCode::CREATED
        );
    }

    #[tokio::test]
    async fn kms_routes_do_not_exist_when_the_feature_is_disabled() {
        let app = app_with_base_path(ApiState::default(), Arc::new(NoActorExtractor), "/");

        for (method, uri) in [
            ("GET", "/v0/get-all-key-providers"),
            ("POST", "/v0/add-key-provider"),
            ("POST", "/v0/remove-key-provider"),
            ("POST", "/v0/test-key-provider-connection"),
            ("GET", "/v0/get-key-provider-keys/aws_kms_ambient"),
            ("POST", "/v0/create-key"),
            ("POST", "/v0/import-key"),
            ("POST", "/v0/delete-key"),
            ("GET", "/v0/get-all-keys"),
            ("GET", "/v0/get-all-signature-policies"),
            ("GET", "/v0/get-signature-policy/default"),
            ("POST", "/v0/create-signature-policy"),
            ("POST", "/v0/update-signature-policy"),
            ("POST", "/v0/delete-signature-policy"),
            ("POST", "/v0/validate-signature-policy"),
            ("GET", "/v0/get-template-signing-schedules"),
            ("GET", "/v0/get-signing-algorithms"),
            ("GET", "/v0/get-verification-policy"),
            ("POST", "/v0/update-verification-policy"),
        ] {
            assert_eq!(send(&app, method, uri, None).await.0, StatusCode::NOT_FOUND, "{uri}");
        }
    }

    #[tokio::test]
    async fn adding_a_provider_answers_with_the_trimmed_name() {
        let app = app_with_kms().await;

        let body = json!({ "providerType": "in_memory", "name": "  Local keys  " });
        let response = send(&app, "POST", "/v0/add-key-provider", Some(body)).await;

        assert_eq!(
            response,
            (
                StatusCode::CREATED,
                json!({ "providerType": "in_memory", "name": "Local keys" })
            )
        );
    }

    #[tokio::test]
    async fn lists_added_providers() {
        let app = app_with_kms().await;
        add(&app, "in_memory").await;

        let response = send(&app, "GET", "/v0/get-all-key-providers", None).await;

        assert_eq!(
            response,
            (
                StatusCode::OK,
                json!([{ "providerType": "in_memory", "name": "in_memory" }])
            )
        );
    }

    fn stackit_settings() -> Value {
        json!({
            "projectId": "4a1d2f6e-0f33-4c55-9b56-6f8e8a2b1c3d",
            "region": "eu01",
            "keyRingId": "9c0e7b52-5d2a-4f0e-8a51-3b6d1e2f4a7c",
            "serviceAccountEmail": "unicore-kms@sa.stackit.cloud"
        })
    }

    #[tokio::test]
    async fn adding_a_provider_answers_with_its_settings() {
        let app = app_with_kms().await;

        let body = json!({ "providerType": "stackit_kms", "name": "Customer keys", "settings": stackit_settings() });
        let response = send(&app, "POST", "/v0/add-key-provider", Some(body)).await;

        assert_eq!(
            response,
            (
                StatusCode::CREATED,
                json!({ "providerType": "stackit_kms", "name": "Customer keys", "settings": stackit_settings() })
            )
        );
    }

    #[tokio::test]
    async fn lists_a_provider_with_its_settings() {
        let app = app_with_kms().await;
        let body = json!({ "providerType": "stackit_kms", "name": "Customer keys", "settings": stackit_settings() });
        send(&app, "POST", "/v0/add-key-provider", Some(body)).await;

        let response = send(&app, "GET", "/v0/get-all-key-providers", None).await;

        assert_eq!(
            response,
            (
                StatusCode::OK,
                json!([{ "providerType": "stackit_kms", "name": "Customer keys", "settings": stackit_settings() }])
            )
        );
    }

    #[tokio::test]
    async fn names_what_is_wrong_with_settings() {
        let app = app_with_kms().await;
        let mut settings = stackit_settings();
        settings.as_object_mut().unwrap().remove("keyRingId");

        let body = json!({ "providerType": "stackit_kms", "name": "Customer keys", "settings": settings });
        let (status, problem) = send(&app, "POST", "/v0/add-key-provider", Some(body)).await;

        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert!(
            problem["detail"]
                .as_str()
                .unwrap()
                .contains("missing field `keyRingId`"),
            "{problem}"
        );
    }

    #[tokio::test]
    async fn refuses_settings_for_a_provider_type_without_settings() {
        let app = app_with_kms().await;

        let body =
            json!({ "providerType": "aws_kms_ambient", "name": "Production keys", "settings": stackit_settings() });
        let (status, problem) = send(&app, "POST", "/v0/add-key-provider", Some(body)).await;

        assert_eq!(
            (status, &problem["type"]),
            (
                StatusCode::BAD_REQUEST,
                &json!(crate::error::type_url("kms#wrong-key-provider-settings"))
            )
        );
    }

    #[tokio::test]
    async fn a_reachable_provider_is_reported_without_a_message() {
        let app = app_with_kms().await;
        add(&app, "in_memory").await;

        let body = json!({ "providerType": "in_memory" });
        let response = send(&app, "POST", "/v0/test-key-provider-connection", Some(body)).await;

        assert_eq!(response, (StatusCode::OK, json!({ "reachable": true })));
    }

    #[tokio::test]
    async fn an_unreachable_provider_is_reported_with_the_reason() {
        let app = app_with_kms().await;
        add(&app, "aws_kms_ambient").await;

        let body = json!({ "providerType": "aws_kms_ambient" });
        let response = send(&app, "POST", "/v0/test-key-provider-connection", Some(body)).await;

        assert_eq!(
            response,
            (
                StatusCode::OK,
                json!({ "reachable": false, "message": "connection refused" })
            )
        );
    }

    #[tokio::test]
    async fn listing_the_keys_of_an_unreachable_provider_is_a_bad_gateway() {
        let app = app_with_kms().await;
        add(&app, "aws_kms_ambient").await;

        let (status, body) = send(&app, "GET", "/v0/get-key-provider-keys/aws_kms_ambient", None).await;

        assert_eq!(
            (status, &body["detail"]),
            (StatusCode::BAD_GATEWAY, &json!("connection refused"))
        );
    }

    async fn create(app: &Router, label: &str) -> Value {
        let body = json!({ "providerType": "in_memory", "algorithm": "ES256", "label": label });
        let (status, key) = send(app, "POST", "/v0/create-key", Some(body)).await;
        assert_eq!(status, StatusCode::CREATED);
        key
    }

    #[tokio::test]
    async fn creating_a_key_answers_with_its_reference() {
        let app = app_with_kms().await;
        add(&app, "in_memory").await;

        let body = json!({ "providerType": "in_memory", "algorithm": "ES256", "label": "issuer" });
        let (status, key) = send(&app, "POST", "/v0/create-key", Some(body)).await;

        assert_eq!(
            (
                status,
                &key["providerType"],
                &key["providerKeyId"],
                &key["label"],
                &key["algorithm"],
                &key["publicKey"]["crv"]
            ),
            (
                StatusCode::CREATED,
                &json!("in_memory"),
                &json!("issuer"),
                &json!("issuer"),
                &json!("ES256"),
                &json!("P-256")
            )
        );
    }

    #[tokio::test]
    async fn create_key_accepts_ml_dsa() {
        let app = app_with_kms().await;
        add(&app, "in_memory").await;

        let body = json!({ "providerType": "in_memory", "algorithm": "ML-DSA-65" });
        let (status, key) = send(&app, "POST", "/v0/create-key", Some(body)).await;

        assert_eq!(
            (status, &key["algorithm"], &key["publicKey"]["alg"]),
            (StatusCode::CREATED, &json!("ML-DSA-65"), &json!("ML-DSA-65"))
        );
    }

    #[tokio::test]
    async fn creating_a_key_for_an_algorithm_keys_are_not_created_for_does_not_match_the_schema() {
        let app = app_with_kms().await;
        add(&app, "in_memory").await;

        let body = json!({ "providerType": "in_memory", "algorithm": "ES384" });
        let (status, _) = send(&app, "POST", "/v0/create-key", Some(body)).await;

        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    }

    #[tokio::test]
    async fn lists_created_keys() {
        let app = app_with_kms().await;
        add(&app, "in_memory").await;
        let key = create(&app, "issuer").await;

        let response = send(&app, "GET", "/v0/get-all-keys", None).await;

        assert_eq!(response, (StatusCode::OK, json!([key])));
    }

    #[tokio::test]
    async fn deleting_a_key_answers_without_content() {
        let app = app_with_kms().await;
        add(&app, "in_memory").await;
        let key = create(&app, "issuer").await;

        let response = send(&app, "POST", "/v0/delete-key", Some(json!({ "id": key["id"] }))).await;

        assert_eq!(response, (StatusCode::NO_CONTENT, Value::Null));
    }

    #[tokio::test]
    async fn a_created_key_is_answered_and_listed_with_its_verification_method() {
        let app = app_publishing_in(Arc::new(PublishedInMemory::default())).await;
        add(&app, "in_memory").await;

        let key = create(&app, "issuer").await;
        let (_, keys) = send(&app, "GET", "/v0/get-all-keys", None).await;

        let method = format!("did:web:example.org#{}", key["id"].as_str().unwrap());
        assert_eq!(
            (&key["verificationMethodId"], &key["selectedToSign"]),
            (&json!(method), &json!(false))
        );
        assert_eq!(keys, json!([key]));
    }

    #[tokio::test]
    async fn a_key_is_created_without_a_verification_method_where_there_is_no_document() {
        let app = app_with_kms().await;
        add(&app, "in_memory").await;

        let key = create(&app, "issuer").await;

        assert_eq!(
            (&key["verificationMethodId"], &key["selectedToSign"]),
            (&Value::Null, &json!(false))
        );
    }

    #[tokio::test]
    async fn deleting_a_key_removes_it_from_the_document_too() {
        let publication = Arc::new(PublishedInMemory::default());
        let app = app_publishing_in(publication.clone()).await;
        add(&app, "in_memory").await;
        let key = create(&app, "issuer").await;

        let response = send(&app, "POST", "/v0/delete-key", Some(json!({ "id": key["id"] }))).await;

        assert_eq!(response, (StatusCode::NO_CONTENT, Value::Null));
        assert!(publication.published_keys().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn deleting_a_key_that_is_selected_to_sign_is_a_conflict() {
        let publication = Arc::new(PublishedInMemory::default());
        let app = app_publishing_in(publication.clone()).await;
        add(&app, "in_memory").await;
        let key = create(&app, "issuer").await;
        publication.select_to_sign(key["id"].as_str().unwrap());

        let (status, problem) = send(&app, "POST", "/v0/delete-key", Some(json!({ "id": key["id"] }))).await;
        let (_, keys) = send(&app, "GET", "/v0/get-all-keys", None).await;

        assert_eq!(
            (status, &problem["type"]),
            (StatusCode::CONFLICT, &json!(crate::error::type_url("kms#key-in-use")))
        );
        assert_eq!(keys[0]["selectedToSign"], json!(true));
    }

    #[tokio::test]
    async fn importing_an_unknown_label_is_not_found() {
        let app = app_with_kms().await;
        add(&app, "in_memory").await;

        let body = json!({ "providerType": "in_memory", "label": "missing" });
        let (status, problem) = send(&app, "POST", "/v0/import-key", Some(body)).await;

        assert_eq!(
            (status, &problem["type"]),
            (
                StatusCode::NOT_FOUND,
                &json!(crate::error::type_url("kms#key-not-found"))
            )
        );
    }
}
