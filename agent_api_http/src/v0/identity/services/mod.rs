pub mod linked_domains;
pub mod linked_vp;

use crate::error::IntoApiErrorExt;
use crate::extractors::PathParams;
use crate::extractors::RequestActor;
use crate::handlers::caller;
use crate::v0::identity::IdentityState;
use axum::{
    extract::State,
    response::{IntoResponse, Response},
    Json,
};
use bc_identity::responses::ServiceDto;
use bc_identity::values::service::{LinkedVerifiablePresentation, ServiceResource};
use http_api_problem::ApiError;
use hyper::StatusCode;
use identity_kit::{did::Service as DidService, domain_linkage::DomainLinkageConfiguration};
use serde::Serialize;
use std::sync::Arc;
use url::Url;

#[derive(Serialize, utoipa::ToSchema)]
struct ServiceResponse {
    #[serde(rename = "id")]
    service_id: String,
    service: Option<DidService>,
    presentations: Vec<LinkedVerifiablePresentation>,
    #[schema(value_type = Option<ServiceResourceSchema>)]
    resource: Option<ServiceResource>,
    /// The origins this service links, sorted and deduplicated, or empty for a service that links
    /// none. Reported alongside `service`, whose `serviceEndpoint` carries the same origins in
    /// either of the specification's two shapes. This field is the one to read.
    #[schema(value_type = Vec<String>, example = json!(["https://example.org/"]))]
    origins: Vec<Url>,
}

// OpenAPI representation of `ServiceResource`, which serde tags externally by its variant name.
/// The resource published for a service, keyed by the service type.
#[allow(dead_code)]
#[derive(utoipa::ToSchema)]
#[schema(as = ServiceResource)]
enum ServiceResourceSchema {
    LinkedDomains(DomainLinkageConfiguration),
}

impl From<ServiceDto> for ServiceResponse {
    fn from(service: ServiceDto) -> Self {
        Self {
            service_id: service.service_id,
            service: service.service,
            presentations: service.presentations,
            resource: service.resource,
            origins: service.origins,
        }
    }
}

/// List identity services
#[utoipa::path(
    get,
    path = "/services",
    operation_id = "list_identity_services",
    tags = ["Identity"],
    responses(
        (status = 200, description = "Identity services", body = [ServiceResponse]),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn services(
    State(state): State<Arc<IdentityState>>,
    RequestActor(actor): RequestActor,
) -> Result<Response, ApiError> {
    let all_services = state
        .identity
        .services(&state.access(caller(actor)))
        .await
        .map_err(IntoApiErrorExt::into_api_error)?
        .into_iter()
        .map(ServiceResponse::from)
        .collect::<Vec<_>>();

    Ok((StatusCode::OK, Json(all_services)).into_response())
}

/// Get an identity service
#[utoipa::path(
    get,
    path = "/services/{service_id}",
    operation_id = "get_identity_service",
    tags = ["Identity"],
    params(
        ("service_id" = String, Path, description = "Identity service ID"),
    ),
    responses(
        (status = 200, description = "Identity service", body = ServiceResponse),
        (status = 400, description = "Invalid path parameter"),
        (status = 404, description = "Identity service not found"),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn service(
    State(state): State<Arc<IdentityState>>,
    RequestActor(actor): RequestActor,
    PathParams(service_id): PathParams<String>,
) -> Result<Response, ApiError> {
    state
        .identity
        .service(&state.access(caller(actor)), &service_id)
        .await
        .map_err(IntoApiErrorExt::into_api_error)?
        .map(|service_view| (StatusCode::OK, Json(ServiceResponse::from(service_view))).into_response())
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND))
}

#[cfg(test)]
#[allow(deprecated, reason = "VCDM 1.1 JWT profile")]
mod tests {
    use crate::v0::identity::IdentityState;
    use agent_secret_manager::subject::{StorageKey, Subject};
    use agent_shared::config::{config, ApplicationConfiguration, SupportedDidMethod, ToggleOptions};
    use axum::{
        body::{to_bytes, Body},
        extract::Request,
        Router,
    };
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use bc_identity::configuration::SubjectSigningCache;
    use bc_identity::dns::CnameResolver;
    use bc_identity::facade::{Identity, Settings};
    use bc_identity::key_source::NoKeys;
    use bc_identity::services::{IdentityServices, LinkedVerifiablePresentationSource};
    use bc_identity::test_database::Database;
    use bc_identity::values::document::Document;
    use identity_kit::{
        did::{Did, DidDocument, DidUrl, Uri},
        domain_linkage::{DomainLinkageConfiguration, DomainLinkageValidator},
        jose::{DefaultVerifier, Jwk, JwsAlgorithm},
        linked_vp::LinkedPresentationBuilder,
        resolver::{KeyReference, KeyResolutionError, KeyResolver, KeyRole},
        vc::{
            validation::{CredentialValidationOptions, TimeOptions},
            Credential, Jwt, Subject as CredentialSubject, Timestamp,
        },
    };
    use jsonwebtoken::Algorithm;
    use oid4vc_core::{Sign as _, Subject as _};
    use serde_json::{json, Value};
    use shared_kernel::authorization::{
        Actor, ActorExtractor, AuthorizationChecker, AuthorizationError, AuthorizationOperation, AuthorizationRequest,
        Caller, ToActor,
    };
    use std::{
        collections::HashMap,
        sync::{
            atomic::{AtomicBool, AtomicI64, Ordering},
            Arc, Mutex,
        },
    };
    use tower::ServiceExt;
    use url::Url;

    #[test]
    fn service_resource_schema_matches_its_serialization() {
        use bc_identity::values::service::ServiceResource;
        use utoipa::PartialSchema as _;

        let resource = ServiceResource::LinkedDomains(
            DomainLinkageConfiguration::new().with_credential("eyJhbGciOiJFZERTQSJ9.e30.c2lnbmF0dXJl".parse().unwrap()),
        );
        let serialized = serde_json::to_value(resource).unwrap();
        assert_eq!(
            serialized["LinkedDomains"]["linked_dids"],
            json!(["eyJhbGciOiJFZERTQSJ9.e30.c2lnbmF0dXJl"])
        );

        let schema = serde_json::to_value(super::ServiceResourceSchema::schema()).unwrap();
        assert_eq!(
            schema["oneOf"][0]["properties"]["LinkedDomains"]["$ref"],
            "#/components/schemas/DomainLinkageConfiguration",
            "unexpected schema: {schema}"
        );
    }

    /// Resolves keys from one DID document, as an external verifier that fetched it would.
    struct DocumentKeys(DidDocument);

    #[async_trait::async_trait]
    impl KeyResolver for DocumentKeys {
        async fn resolve_key(&self, key: &KeyReference, role: KeyRole) -> Result<Jwk, KeyResolutionError> {
            let KeyReference::DidUrl(id) = key else {
                return Err(KeyResolutionError::unsupported(key));
            };
            self.0
                .resolve_verification_method(id, Some(role.relationship()))
                .map_err(KeyResolutionError::new)?
                .public_key_jwk()
                .cloned()
                .ok_or_else(|| KeyResolutionError::msg(format!("`{id}` has no JWK")))
        }
    }

    #[derive(Default)]
    struct RecordingAuthorization {
        requests: Mutex<Vec<AuthorizationRequest>>,
        denied: AtomicBool,
    }

    #[async_trait::async_trait]
    impl AuthorizationChecker for RecordingAuthorization {
        async fn is_authorized(&self, request: &AuthorizationRequest) -> Result<(), AuthorizationError> {
            self.requests.lock().unwrap().push(request.clone());
            if matches!(request.caller, Caller::Anonymous) {
                return Err(AuthorizationError::Unauthorized);
            }
            if self.denied.load(Ordering::SeqCst) {
                return Err(AuthorizationError::Forbidden);
            }
            Ok(())
        }
    }

    struct HeaderActor;
    #[async_trait::async_trait]
    impl ActorExtractor for HeaderActor {
        async fn extract_actor(&self, input: &dyn ToActor) -> Option<Actor> {
            input
                .bearer_token()
                .filter(|token| *token == "test")
                .map(|_| Actor::user("administrator"))
        }
    }

    /// A stand-in for real DNS, so that verification tests can decide what a linked domain's `CNAME`
    /// chain looks like without touching the network.
    #[derive(Default)]
    struct StubCnameResolver {
        chain: Mutex<Vec<String>>,
    }

    #[async_trait::async_trait]
    impl CnameResolver for StubCnameResolver {
        async fn cname_chain(&self, _host: &str) -> Result<Vec<String>, String> {
            Ok(self.chain.lock().unwrap().clone())
        }
    }

    #[derive(Default)]
    struct TestLinkedVerifiablePresentationSource {
        presentations: Mutex<HashMap<String, Jwt>>,
    }

    #[async_trait::async_trait]
    impl LinkedVerifiablePresentationSource for TestLinkedVerifiablePresentationSource {
        async fn signed_presentation(&self, presentation_id: &str) -> anyhow::Result<Option<Jwt>> {
            Ok(self.presentations.lock().unwrap().get(presentation_id).cloned())
        }
    }

    /// The identity context on a database of its own, behind the routes, with the signing cache of its subject.
    struct Fixture {
        database: Database,
        services: Arc<IdentityServices>,
        /// The context and the routes, which a restart replaces.
        running: Mutex<(Arc<Identity>, Router)>,
        configuration: ApplicationConfiguration,
        clock: Arc<AtomicI64>,
        authorization: Arc<RecordingAuthorization>,
        cname: Arc<StubCnameResolver>,
        presentations: Arc<TestLinkedVerifiablePresentationSource>,
    }

    impl Fixture {
        async fn new() -> Self {
            Self::with_public_url("https://example.org/unicore/".parse().unwrap()).await
        }

        /// Like [`Fixture::new`], but the deployment identity and its published `.well-known`
        /// resources live at `public_url` instead of the fixed `https://example.org/unicore/`. Used
        /// to point linked-domain self-verification at a mock server it can actually reach.
        async fn with_public_url(public_url: Url) -> Self {
            let mut configuration = config().clone();
            configuration.application_url = "http://localhost:3033/unicore/".parse().unwrap();
            configuration.public_url = public_url;
            configuration.did_methods = [(
                SupportedDidMethod::Web,
                ToggleOptions {
                    enabled: true,
                    preferred: Some(true),
                },
            )]
            .into();
            let clock = Arc::new(AtomicI64::new(chrono::Utc::now().timestamp()));
            let cname = Arc::new(StubCnameResolver::default());
            let presentations = Arc::new(TestLinkedVerifiablePresentationSource::default());
            let mut services = IdentityServices::new(
                Arc::new(Subject::test_subject().await.with_local_network_resolver()),
                configuration.public_url.clone(),
            );
            services.allow_local_network_outbound = true;
            services.cname_resolver = cname.clone();
            services.linked_verifiable_presentations = presentations.clone();
            services.linkage_clock = {
                let clock = clock.clone();
                Arc::new(move || chrono::DateTime::from_timestamp(clock.load(Ordering::SeqCst), 0).unwrap())
            };
            let services = Arc::new(services);
            let database = Database::start().await;
            let authorization = Arc::new(RecordingAuthorization::default());
            let running = Self::start(&database, &services, &configuration, &authorization).await;
            Self {
                database,
                services,
                running: Mutex::new(running),
                configuration,
                clock,
                authorization,
                cname,
                presentations,
            }
        }

        /// Starts the context on `database` and brings its documents in line with `configuration`, as the start of
        /// the application does, and builds the routes on it.
        async fn start(
            database: &Database,
            services: &Arc<IdentityServices>,
            configuration: &ApplicationConfiguration,
            authorization: &Arc<RecordingAuthorization>,
        ) -> (Arc<Identity>, Router) {
            let settings = Settings {
                signing_cache: Arc::new(SubjectSigningCache(Arc::clone(&services.subject))),
                ..Settings::isolated(Arc::clone(services))
            };
            let identity = Arc::new(
                Identity::start(database.client(), "https://unicore.test", settings)
                    .await
                    .unwrap(),
            );
            identity.ensure_documents(configuration, &NoKeys).await.unwrap();
            let mut state = IdentityState::new(Arc::clone(&identity));
            state.authorization_checker = authorization.clone();
            let app = crate::app_with_base_path(
                crate::ApiState {
                    identity_state: Some(Arc::new(state)),
                    ..Default::default()
                },
                Arc::new(HeaderActor),
                configuration.application_url.path(),
            );
            (identity, app)
        }

        fn identity(&self) -> Arc<Identity> {
            Arc::clone(&self.running.lock().unwrap().0)
        }

        fn app(&self) -> Router {
            self.running.lock().unwrap().1.clone()
        }

        async fn create_presentation(&self, presentation_id: &str) {
            let holder = self
                .services
                .subject
                .identifier(
                    SupportedDidMethod::Web.to_string().as_str(),
                    jsonwebtoken::Algorithm::EdDSA,
                )
                .await
                .unwrap();
            self.create_presentation_for(presentation_id, &[&holder]).await;
        }

        /// Signs a presentation by the deployment's `did:web` holder with one credential per subject.
        async fn create_presentation_for(&self, presentation_id: &str, credential_subjects: &[&str]) {
            let method = SupportedDidMethod::Web.to_string();
            let algorithm = Algorithm::EdDSA;
            let subject = &self.services.subject;
            let holder: Did = subject.identifier(&method, algorithm).await.unwrap().parse().unwrap();
            let mut presentation = LinkedPresentationBuilder::new(holder.clone());
            for credential_subject in credential_subjects {
                let credential = Credential::new(
                    holder.clone(),
                    Timestamp::now(),
                    CredentialSubject::new(credential_subject.parse::<Uri>().unwrap()),
                );
                let claims = serde_json::to_vec(&credential.to_jwt_claims().unwrap()).unwrap();
                let unsigned_credential =
                    format!("eyJhbGciOiJFZERTQSJ9.{}.c2lnbmF0dXJl", URL_SAFE_NO_PAD.encode(claims));
                presentation = presentation.with_credential(unsigned_credential.parse().unwrap());
            }
            let kid: DidUrl = subject.key_id(&method, algorithm).await.unwrap().parse().unwrap();
            let signed_presentation = presentation
                .sign(&kid, &subject.issuer_signer(JwsAlgorithm::EdDSA).await.unwrap())
                .await
                .unwrap();
            self.presentations
                .presentations
                .lock()
                .unwrap()
                .insert(presentation_id.into(), signed_presentation);
        }

        async fn request(&self, method: &str, path: &str, body: Option<Value>) -> (u16, Vec<u8>) {
            let request = Request::builder()
                .method(method)
                .uri(path)
                .header("authorization", "Bearer test")
                .header("content-type", "application/json")
                .body(
                    body.map(|body| Body::from(body.to_string()))
                        .unwrap_or_else(Body::empty),
                )
                .unwrap();
            let response = self.app().oneshot(request).await.unwrap();
            (
                response.status().as_u16(),
                to_bytes(response.into_body(), usize::MAX).await.unwrap().to_vec(),
            )
        }

        async fn post(&self, command: &str, body: Option<Value>, expected: u16) {
            let (status, response) = self.request("POST", &format!("/unicore/v0/{command}"), body).await;
            assert_eq!(status, expected, "{}", String::from_utf8_lossy(&response));
        }

        /// Links `public_url`'s own origin, for the many tests that are not about *which* domain is
        /// linked and just need a linked one.
        async fn link_own_origin(&self, expected: u16) {
            self.add_linked_domains(&[self.configuration.public_url.as_str()], expected)
                .await;
        }

        async fn add_linked_domains(&self, origins: &[&str], expected: u16) {
            self.post("add-linked-domains", Some(json!({ "origins": origins })), expected)
                .await;
        }

        async fn remove_linked_domains(&self, origins: &[&str], expected: u16) {
            self.post("remove-linked-domains", Some(json!({ "origins": origins })), expected)
                .await;
        }

        /// Points the stubbed resolver at `target`, as a correctly configured `CNAME` would.
        fn cname_points_to(&self, target: &str) {
            *self.cname.chain.lock().unwrap() = vec![format!("{target}.")];
        }

        async fn verify(&self) -> Value {
            let (status, body) = self.request("GET", "/unicore/v0/verify-linked-domains", None).await;
            assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
            serde_json::from_slice(&body).unwrap()
        }

        /// Every origin currently named by the published `LinkedDomains` service entry.
        async fn published_origins(&self) -> Vec<String> {
            let document: Value = serde_json::from_slice(&self.did().await).unwrap();
            let endpoint = document["service"]
                .as_array()
                .unwrap()
                .iter()
                .find(|service| service["type"] == "LinkedDomains")
                .map(|service| service["serviceEndpoint"].clone())
                .expect("a LinkedDomains service is published");

            // The specification allows either form, and UniCore writes whichever fits.
            match endpoint {
                Value::String(origin) => vec![origin],
                Value::Object(map) => map["origins"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|origin| origin.as_str().unwrap().to_string())
                    .collect(),
                other => panic!("unexpected serviceEndpoint: {other}"),
            }
        }

        async fn did(&self) -> Vec<u8> {
            let (status, body) = self.request("GET", "/.well-known/did.json", None).await;
            assert_eq!(status, 200);
            body
        }

        async fn linkage(&self) -> Vec<u8> {
            let (status, body) = self.request("GET", "/.well-known/did-configuration.json", None).await;
            assert_eq!(status, 200);
            body
        }

        /// Starts the context again on the same database, as after a restart of the application: its read models
        /// are rebuilt from the events, the documents brought in line with the configuration and the services
        /// maintained, with a signing cache that starts empty.
        async fn restart(&self) {
            self.identity().stop().await;
            self.services.subject.verification_method_ids.lock().await.clear();
            let running = Self::start(&self.database, &self.services, &self.configuration, &self.authorization).await;
            running.0.maintain_services().await.unwrap();
            *self.running.lock().unwrap() = running;
        }

        /// Validates the published linkage exactly as an external verifier would, once per linked
        /// origin, and confirms an origin that was never linked is rejected.
        ///
        /// Both halves matter: `validate_linkage` succeeds as soon as *one* credential matches the
        /// origin it is given, so checking only the origins that should pass would not catch a
        /// configuration that quietly covers the wrong domains.
        async fn validate(&self, origins: &[&str]) {
            let document: DidDocument = serde_json::from_slice(&self.did().await).unwrap();
            let configuration: DomainLinkageConfiguration = serde_json::from_slice(&self.linkage().await).unwrap();
            let now = Timestamp::from_unix_seconds(self.clock.load(Ordering::SeqCst)).unwrap();
            let options = CredentialValidationOptions::new().with_time(TimeOptions::at(now));
            let did = document.id.clone();
            let validator = DomainLinkageValidator::new(DocumentKeys(document), DefaultVerifier);

            for origin in origins {
                validator
                    .validate_linkage(&configuration, &did, &origin.parse().unwrap(), &options)
                    .await
                    .unwrap_or_else(|error| panic!("expected '{origin}' to be linked: {error}"));
            }

            assert!(
                validator
                    .validate_linkage(
                        &configuration,
                        &did,
                        &"https://never-linked.example".parse().unwrap(),
                        &options,
                    )
                    .await
                    .is_err(),
                "an origin that was never linked must not validate"
            );
        }
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn runtime_services_preserve_identity_and_survive_restart() {
        let fixture = Fixture::new().await;
        let original = fixture.did().await;
        assert_eq!(fixture.request("GET", "/unicore/v0/documents", None).await.0, 200);
        assert_eq!(fixture.request("GET", "/v0/documents", None).await.0, 404);
        assert_eq!(
            fixture.request("GET", "/unicore/.well-known/did.json", None).await.0,
            404
        );
        assert_eq!(
            fixture
                .request("GET", "/.well-known/did-configuration.json", None)
                .await
                .0,
            404
        );
        // Unlinking a domain that is not linked is a no-op.
        fixture
            .remove_linked_domains(&[fixture.configuration.public_url.as_str()], 204)
            .await;
        fixture
            .post(
                "remove-linked-verifiable-presentations",
                Some(json!({"presentationIds": ["missing"]})),
                204,
            )
            .await;

        fixture.link_own_origin(204).await;
        // Linking the same origin again changes nothing.
        fixture.link_own_origin(204).await;
        fixture
            .validate(&[fixture.configuration.public_url.origin().ascii_serialization().as_str()])
            .await;
        fixture.create_presentation("presentation-1").await;
        fixture
            .post(
                "add-linked-verifiable-presentations",
                Some(json!({"presentationIds": ["presentation-1"]})),
                204,
            )
            .await;
        fixture
            .post(
                "add-linked-verifiable-presentations",
                Some(json!({"presentationIds": ["presentation-1"]})),
                204,
            )
            .await;
        let document = fixture.did().await;
        let value: Value = serde_json::from_slice(&document).unwrap();
        assert_eq!(value["id"], "did:web:example.org");
        assert!(String::from_utf8_lossy(&document)
            .contains("https://example.org/unicore/linked-verifiable-presentations/presentation-1"));
        let linkage = fixture.linkage().await;
        fixture.restart().await;
        assert_eq!(fixture.did().await, document);
        assert_eq!(fixture.linkage().await, linkage);
        assert!(fixture
            .services
            .subject
            .get_verification_method_id(StorageKey::new(SupportedDidMethod::Web, JwsAlgorithm::EdDSA))
            .await
            .is_some());

        fixture
            .remove_linked_domains(&[fixture.configuration.public_url.as_str()], 204)
            .await;
        assert_eq!(
            fixture
                .request("GET", "/.well-known/did-configuration.json", None)
                .await
                .0,
            404
        );
        let after_removal: Value = serde_json::from_slice(&fixture.did().await).unwrap();
        assert_eq!(after_removal["service"].as_array().unwrap().len(), 1);
        fixture
            .post(
                "remove-linked-verifiable-presentations",
                Some(json!({"presentationIds": ["presentation-1"]})),
                204,
            )
            .await;
        fixture.restart().await;
        assert_eq!(fixture.did().await, original);
        assert_eq!(
            fixture
                .request("GET", "/.well-known/did-configuration.json", None)
                .await
                .0,
            404
        );
        fixture.link_own_origin(204).await;
        fixture.create_presentation("presentation-2").await;
        fixture
            .post(
                "add-linked-verifiable-presentations",
                Some(json!({"presentationIds": ["presentation-2"]})),
                204,
            )
            .await;
        fixture
            .validate(&[fixture.configuration.public_url.origin().ascii_serialization().as_str()])
            .await;

        let requests = fixture.authorization.requests.lock().unwrap();
        for operation in [
            "identity.services.linked_domains.add",
            "identity.services.linked_domains.remove",
            "identity.services.linked_verifiable_presentations.add",
            "identity.services.linked_verifiable_presentations.remove",
        ] {
            assert!(requests.iter().any(|request| matches!(
                &request.caller,
                Caller::Actor(actor) if actor.subject == "administrator"
            ) && matches!(
                &request.operation,
                AuthorizationOperation::Command { operation_name, .. } if *operation_name == operation
            )));
        }
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn linked_verifiable_presentations_are_incremental_ordered_and_idempotent() {
        let fixture = Fixture::new().await;
        for id in ["c", "b", "a"] {
            fixture.create_presentation(id).await;
        }

        fixture
            .post(
                "add-linked-verifiable-presentations",
                Some(json!({"presentationIds": ["c"]})),
                204,
            )
            .await;
        fixture
            .post(
                "add-linked-verifiable-presentations",
                Some(json!({"presentationIds": ["b", "a", "b"]})),
                204,
            )
            .await;

        let document: Value = serde_json::from_slice(&fixture.did().await).unwrap();
        assert_eq!(
            document["service"][0]["serviceEndpoint"],
            json!([
                "https://example.org/unicore/linked-verifiable-presentations/c",
                "https://example.org/unicore/linked-verifiable-presentations/b",
                "https://example.org/unicore/linked-verifiable-presentations/a"
            ])
        );

        fixture
            .post(
                "remove-linked-verifiable-presentations",
                Some(json!({"presentationIds": ["b", "unknown"]})),
                204,
            )
            .await;
        let document: Value = serde_json::from_slice(&fixture.did().await).unwrap();
        assert_eq!(
            document["service"][0]["serviceEndpoint"],
            json!([
                "https://example.org/unicore/linked-verifiable-presentations/c",
                "https://example.org/unicore/linked-verifiable-presentations/a"
            ])
        );
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn linked_verifiable_presentations_are_only_served_while_published() {
        let fixture = Fixture::new().await;
        fixture.create_presentation("published").await;
        fixture.create_presentation("unpublished").await;
        let served = |presentation_id: &'static str| {
            let fixture = &fixture;
            async move {
                fixture
                    .request(
                        "GET",
                        &format!("/unicore/linked-verifiable-presentations/{presentation_id}"),
                        None,
                    )
                    .await
            }
        };

        assert_eq!(served("published").await.0, 404);
        fixture
            .post(
                "add-linked-verifiable-presentations",
                Some(json!({"presentationIds": ["published"]})),
                204,
            )
            .await;
        let (status, body) = served("published").await;
        assert_eq!(status, 200);
        let expected = fixture.presentations.presentations.lock().unwrap()["published"].clone();
        assert_eq!(String::from_utf8(body).unwrap(), expected.as_str());
        assert_eq!(served("unpublished").await.0, 404);

        fixture
            .post(
                "remove-linked-verifiable-presentations",
                Some(json!({"presentationIds": ["published"]})),
                204,
            )
            .await;
        assert_eq!(served("published").await.0, 404);
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn linked_verifiable_presentation_add_is_atomic_and_rejects_invalid_input() {
        let fixture = Fixture::new().await;
        fixture.create_presentation("valid").await;

        let (_, missing) = fixture
            .request(
                "POST",
                "/unicore/v0/add-linked-verifiable-presentations",
                Some(json!({"presentationIds": ["valid", "missing"]})),
            )
            .await;
        let missing: Value = serde_json::from_slice(&missing).unwrap();
        assert_eq!(missing["status"], 422);
        assert!(missing["type"]
            .as_str()
            .unwrap()
            .ends_with("identity#presentation-not-found"));
        let document: Value = serde_json::from_slice(&fixture.did().await).unwrap();
        assert!(document.get("service").is_none());

        fixture
            .create_presentation_for("wrong-subject", &["did:example:somebody-else"])
            .await;
        fixture.create_presentation_for("no-credentials", &[]).await;
        for presentation_id in ["wrong-subject", "no-credentials"] {
            let (_, invalid) = fixture
                .request(
                    "POST",
                    "/unicore/v0/add-linked-verifiable-presentations",
                    Some(json!({"presentationIds": [presentation_id]})),
                )
                .await;
            let invalid: Value = serde_json::from_slice(&invalid).unwrap();
            assert_eq!(invalid["status"], 422, "{presentation_id}");
            assert!(
                invalid["type"]
                    .as_str()
                    .unwrap()
                    .ends_with("identity#presentation-invalid"),
                "{presentation_id}"
            );
        }

        fixture
            .post(
                "add-linked-verifiable-presentations",
                Some(json!({"presentationIds": []})),
                422,
            )
            .await;
        fixture
            .post(
                "remove-linked-verifiable-presentations",
                Some(json!({"presentationIds": []})),
                422,
            )
            .await;
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn concurrent_linked_verifiable_presentation_adds_do_not_lose_updates() {
        let fixture = Fixture::new().await;
        fixture.create_presentation("first").await;
        fixture.create_presentation("second").await;
        let (first, second) = tokio::join!(
            fixture.request(
                "POST",
                "/unicore/v0/add-linked-verifiable-presentations",
                Some(json!({"presentationIds": ["first"]})),
            ),
            fixture.request(
                "POST",
                "/unicore/v0/add-linked-verifiable-presentations",
                Some(json!({"presentationIds": ["second"]})),
            ),
        );
        assert_eq!((first.0, second.0), (204, 204));

        let document: Value = serde_json::from_slice(&fixture.did().await).unwrap();
        let endpoints = document["service"][0]["serviceEndpoint"].as_array().unwrap();
        assert_eq!(endpoints.len(), 2);
        assert!(endpoints.iter().any(|url| url.as_str().unwrap().ends_with("/first")));
        assert!(endpoints.iter().any(|url| url.as_str().unwrap().ends_with("/second")));
    }

    /// The maintenance renews the credentials only near their expiry, keeps the DID document, and renews nothing after
    /// the domains were unlinked. The hourly task that runs it is tested in the application
    /// (`maintains_every_hour_and_logs_a_failure`).
    #[tokio::test]
    #[serial_test::serial]
    async fn maintenance_renews_only_near_expiry_and_stops_after_removal() {
        let fixture = Fixture::new().await;
        fixture.link_own_origin(204).await;
        let original_document = fixture.did().await;
        let initial_linkage = fixture.linkage().await;
        fixture.clock.fetch_add(334 * 86400, Ordering::SeqCst);
        fixture.identity().maintain_services().await.unwrap();
        assert_eq!(fixture.linkage().await, initial_linkage);
        fixture.clock.fetch_add(86400, Ordering::SeqCst);
        fixture.identity().maintain_services().await.unwrap();
        let renewed = fixture.linkage().await;
        assert_ne!(renewed, initial_linkage);
        assert_eq!(fixture.did().await, original_document);
        fixture
            .validate(&[fixture.configuration.public_url.origin().ascii_serialization().as_str()])
            .await;
        fixture.identity().maintain_services().await.unwrap();
        assert_eq!(fixture.linkage().await, renewed);

        fixture
            .remove_linked_domains(&[fixture.configuration.public_url.as_str()], 204)
            .await;
        fixture.clock.fetch_add(400 * 86400, Ordering::SeqCst);
        fixture.identity().maintain_services().await.unwrap();
        fixture.restart().await;
        assert_eq!(
            fixture
                .request("GET", "/.well-known/did-configuration.json", None)
                .await
                .0,
            404
        );
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn drift_without_overwrite_authorization_fails_and_preserves_identity() {
        let fixture = Fixture::new().await;
        let original = fixture.did().await;
        let mut configuration = fixture.configuration.clone();
        configuration.public_url = "https://new.example.org/".parse().unwrap();

        let error = fixture
            .identity()
            .ensure_documents(&configuration, &NoKeys)
            .await
            .unwrap_err();

        assert!(error.to_string().contains("did:web:example.org"));
        assert!(error.to_string().contains("new.example.org"));
        assert_eq!(fixture.did().await, original);
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn disabling_did_web_does_not_bypass_drift_protection() {
        let fixture = Fixture::new().await;
        let original = fixture.did().await;
        let mut configuration = fixture.configuration.clone();
        configuration.public_url = "https://new.example.org/".parse().unwrap();
        configuration
            .did_methods
            .get_mut(&SupportedDidMethod::Web)
            .unwrap()
            .enabled = false;

        let error = fixture
            .identity()
            .ensure_documents(&configuration, &NoKeys)
            .await
            .unwrap_err();

        assert!(error.to_string().contains("did:web:example.org"));
        assert!(error.to_string().contains("new.example.org"));
        assert_eq!(fixture.did().await, original);
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn matching_overwrite_authorization_replaces_identity_and_retains_keys() {
        let fixture = Fixture::new().await;
        let original: Value = serde_json::from_slice(&fixture.did().await).unwrap();
        let mut configuration = fixture.configuration.clone();
        configuration.public_url = "https://new.example.org/".parse().unwrap();
        configuration.overwrite_previous_did_web = Some("did:web:example.org".into());

        fixture
            .identity()
            .ensure_documents(&configuration, &NoKeys)
            .await
            .unwrap();

        let replacement: Value = serde_json::from_slice(&fixture.did().await).unwrap();
        assert_eq!(replacement["id"], "did:web:new.example.org");
        let keys = |document: &Value| {
            document["verificationMethod"]
                .as_array()
                .unwrap()
                .iter()
                .map(|method| method["publicKeyJwk"].clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(keys(&replacement), keys(&original));
        let documents: Vec<Document> =
            serde_json::from_slice(&fixture.request("GET", "/unicore/v0/documents", None).await.1).unwrap();
        assert_eq!(documents.len(), 1);
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn mismatched_overwrite_authorization_fails_and_preserves_identity() {
        let fixture = Fixture::new().await;
        let original = fixture.did().await;
        let mut configuration = fixture.configuration.clone();
        configuration.public_url = "https://new.example.org/".parse().unwrap();
        configuration.overwrite_previous_did_web = Some("did:web:somewhere-else.example".into());

        let error = fixture
            .identity()
            .ensure_documents(&configuration, &NoKeys)
            .await
            .unwrap_err();

        assert!(error.to_string().contains("did:web:somewhere-else.example"));
        assert!(error.to_string().contains("did:web:example.org"));
        assert_eq!(fixture.did().await, original);
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn unauthorized_service_commands_do_not_mutate_identity() {
        let fixture = Fixture::new().await;
        let original = fixture.did().await;
        // Authorization is checked inside the handler, after the request body is parsed, so a body
        // that doesn't match what the operation expects would be rejected for that reason instead —
        // each operation gets a body shaped like a real request would be, to prove it's specifically
        // the missing authorization being rejected.
        for (method, operation, body) in [
            ("POST", "add-linked-domains", r#"{"origins":["https://example.org"]}"#),
            (
                "POST",
                "remove-linked-domains",
                r#"{"origins":["https://example.org"]}"#,
            ),
            ("GET", "verify-linked-domains", "{}"),
            (
                "POST",
                "remove-linked-verifiable-presentations",
                r#"{"presentationIds":["presentation-1"]}"#,
            ),
            (
                "POST",
                "add-linked-verifiable-presentations",
                r#"{"presentationIds":["presentation-1"]}"#,
            ),
        ] {
            let response = fixture
                .app()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(format!("/unicore/v0/{operation}"))
                        .header("content-type", "application/json")
                        .body(Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status().as_u16(), 401, "operation: {operation}");
        }
        fixture.authorization.denied.store(true, Ordering::SeqCst);
        fixture.link_own_origin(403).await;
        fixture
            .remove_linked_domains(&[fixture.configuration.public_url.as_str()], 403)
            .await;
        assert_eq!(
            fixture
                .request("GET", "/unicore/v0/verify-linked-domains", None)
                .await
                .0,
            403
        );
        fixture
            .post(
                "add-linked-verifiable-presentations",
                Some(json!({"presentationIds": ["presentation-1"]})),
                403,
            )
            .await;
        fixture
            .post(
                "remove-linked-verifiable-presentations",
                Some(json!({"presentationIds": ["presentation-1"]})),
                403,
            )
            .await;
        assert_eq!(fixture.did().await, original);
        assert_eq!(
            fixture
                .request("GET", "/.well-known/did-configuration.json", None)
                .await
                .0,
            404
        );
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn competing_creates_and_renewal_removal_cannot_resurrect_linkage() {
        let fixture = Fixture::new().await;
        let original = fixture.did().await;
        let origins = Some(json!({"origins": [fixture.configuration.public_url.as_str()]}));
        let (first, second) = tokio::join!(
            fixture.request("POST", "/unicore/v0/add-linked-domains", origins.clone()),
            fixture.request("POST", "/unicore/v0/add-linked-domains", origins.clone()),
        );
        // Linking is idempotent, so racing requests both succeed.
        assert_eq!([first.0, second.0], [204, 204]);

        fixture.clock.fetch_add(365 * 86400, Ordering::SeqCst);
        let identity = fixture.identity();
        let (renewed, removed) = tokio::join!(
            identity.maintain_services(),
            fixture.request("POST", "/unicore/v0/remove-linked-domains", origins),
        );
        renewed.unwrap();
        assert_eq!(removed.0, 204);
        fixture.identity().maintain_services().await.unwrap();
        assert_eq!(fixture.did().await, original);
        assert_eq!(
            fixture
                .request("GET", "/.well-known/did-configuration.json", None)
                .await
                .0,
            404
        );
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn removals_also_strip_services_from_disabled_documents() {
        let fixture = Fixture::new().await;
        fixture.link_own_origin(204).await;
        fixture.create_presentation("presentation-1").await;
        fixture
            .post(
                "add-linked-verifiable-presentations",
                Some(json!({"presentationIds": ["presentation-1"]})),
                204,
            )
            .await;
        let mut configuration = fixture.configuration.clone();
        configuration
            .did_methods
            .get_mut(&SupportedDidMethod::Web)
            .unwrap()
            .enabled = false;
        fixture
            .identity()
            .ensure_documents(&configuration, &NoKeys)
            .await
            .unwrap();
        fixture
            .remove_linked_domains(&[fixture.configuration.public_url.as_str()], 204)
            .await;
        fixture
            .post(
                "remove-linked-verifiable-presentations",
                Some(json!({"presentationIds": ["presentation-1"]})),
                204,
            )
            .await;
        let documents: Vec<Document> =
            serde_json::from_slice(&fixture.request("GET", "/unicore/v0/documents", None).await.1).unwrap();
        assert!(documents[0].document.as_ref().unwrap().service.is_empty());
        fixture.link_own_origin(400).await;
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn verify_reports_failure_before_any_domain_is_linked() {
        let fixture = Fixture::new().await;

        let result = fixture.verify().await;

        assert_eq!(result["valid"], false);
        assert_eq!(result["message"], "No domains are linked.");
        assert_eq!(result["origins"].as_array().unwrap().len(), 0);
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn verify_reports_the_missing_cname_when_a_domain_publishes_nothing() {
        let mock_server = wiremock::MockServer::start().await;
        let public_url: Url = format!("http://localhost:{}/unicore/", mock_server.address().port())
            .parse()
            .unwrap();
        let fixture = Fixture::with_public_url(public_url).await;

        fixture.link_own_origin(204).await;

        // No mock is registered for `/.well-known/did-configuration.json`, so wiremock 404s it,
        // simulating a domain whose linkage was never actually published. The stubbed resolver
        // reports no CNAME, which is the usual underlying cause and is surfaced alongside it.
        let result = fixture.verify().await;

        assert_eq!(result["valid"], false);
        let origin = &result["origins"][0];
        assert_eq!(origin["valid"], false);
        assert_eq!(origin["linkage_valid"], false);
        assert_eq!(origin["dns"]["points_here"], false);
        let message = origin["message"].as_str().unwrap();
        assert!(
            message.contains("Failed to fetch the published domain linkage configuration"),
            "unexpected message: {message}"
        );
        assert!(
            message.contains("No CNAME record found"),
            "unexpected message: {message}"
        );
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn verify_reports_success_when_the_published_configuration_resolves() {
        let mock_server = wiremock::MockServer::start().await;
        let public_url: Url = format!("http://localhost:{}/unicore/", mock_server.address().port())
            .parse()
            .unwrap();
        let fixture = Fixture::with_public_url(public_url).await;

        fixture.link_own_origin(204).await;
        fixture.cname_points_to("localhost");

        let did_document = fixture.did().await;
        let linkage = fixture.linkage().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/.well-known/did.json"))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_bytes(did_document))
            .mount(&mock_server)
            .await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/.well-known/did-configuration.json"))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_bytes(linkage))
            .mount(&mock_server)
            .await;

        let result = fixture.verify().await;

        assert_eq!(result["valid"], true);
        let origin = &result["origins"][0];
        assert_eq!(origin["valid"], true);
        assert_eq!(origin["linkage_valid"], true);
        assert_eq!(origin["dns"]["points_here"], true);
        assert!(origin["message"].is_null());
    }

    /// A linked domain is verified even when its DNS has no `CNAME` — an apex domain cannot have one,
    /// so the cryptographic proof, not the DNS diagnostic, decides the outcome.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_working_domain_without_a_cname_still_verifies() {
        let mock_server = wiremock::MockServer::start().await;
        let public_url: Url = format!("http://localhost:{}/unicore/", mock_server.address().port())
            .parse()
            .unwrap();
        let fixture = Fixture::with_public_url(public_url).await;

        fixture.link_own_origin(204).await;
        // Left as the default empty chain: no CNAME record at all.

        let did_document = fixture.did().await;
        let linkage = fixture.linkage().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/.well-known/did.json"))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_bytes(did_document))
            .mount(&mock_server)
            .await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/.well-known/did-configuration.json"))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_bytes(linkage))
            .mount(&mock_server)
            .await;

        let result = fixture.verify().await;

        assert_eq!(result["valid"], true);
        assert_eq!(result["origins"][0]["valid"], true);
        assert_eq!(result["origins"][0]["dns"]["points_here"], false);
    }

    /// Which domains are linked is independent of the deployment's own identity: linking two domains
    /// that are both different from `public_url` publishes a credential for each, names both in the
    /// `LinkedDomains` service, and verifies each against its own host — the deployment server, which
    /// serves `did.json`, is never asked for a `did-configuration.json` at all.
    #[tokio::test]
    #[serial_test::serial]
    async fn linked_domains_are_independent_of_public_url() {
        let deployment_mock = wiremock::MockServer::start().await;
        let public_url: Url = format!("http://localhost:{}/unicore/", deployment_mock.address().port())
            .parse()
            .unwrap();
        let fixture = Fixture::with_public_url(public_url).await;

        let first_mock = wiremock::MockServer::start().await;
        let second_mock = wiremock::MockServer::start().await;
        let first = format!("http://localhost:{}", first_mock.address().port());
        let second = format!("http://localhost:{}", second_mock.address().port());

        fixture.add_linked_domains(&[&first, &second], 204).await;
        fixture.cname_points_to("localhost");

        // Both origins are named by the service entry, in the array form.
        let mut published = fixture.published_origins().await;
        published.sort();
        let mut expected = vec![first.clone(), second.clone()];
        expected.sort();
        assert_eq!(published, expected);

        // One credential per origin, each claiming its own — never `public_url`.
        let linkage: Value = serde_json::from_slice(&fixture.linkage().await).unwrap();
        let mut claimed: Vec<String> = linkage["linked_dids"]
            .as_array()
            .unwrap()
            .iter()
            .map(|jwt| {
                decode_unverified_jwt_claims(jwt.as_str().unwrap())["vc"]["credentialSubject"]["origin"]
                    .as_str()
                    .unwrap()
                    .to_string()
            })
            .collect();
        claimed.sort();
        claimed.dedup();
        assert_eq!(claimed, expected);

        // The DID still resolves through the deployment itself.
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/.well-known/did.json"))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_bytes(fixture.did().await))
            .mount(&deployment_mock)
            .await;

        // Each linked domain serves the same document, exactly as CNAMEd domains would.
        for mock in [&first_mock, &second_mock] {
            wiremock::Mock::given(wiremock::matchers::method("GET"))
                .and(wiremock::matchers::path("/.well-known/did-configuration.json"))
                .respond_with(wiremock::ResponseTemplate::new(200).set_body_bytes(fixture.linkage().await))
                .mount(mock)
                .await;
        }

        let result = fixture.verify().await;
        assert_eq!(result["valid"], true, "{result}");
        assert_eq!(result["origins"].as_array().unwrap().len(), 2);
        // A verifier of one origin accepts the shared document even though it also carries the other
        // origin's credential, and neither origin is left unverified.
        fixture.validate(&[&first, &second]).await;

        // Unlinking one leaves the other verifiable and returns the endpoint to the flattened form.
        fixture.remove_linked_domains(&[&second], 204).await;
        assert_eq!(fixture.published_origins().await, vec![first.clone()]);
        fixture.validate(&[&first]).await;

        let result = fixture.verify().await;
        assert_eq!(result["origins"].as_array().unwrap().len(), 1);
        assert_eq!(result["origins"][0]["origin"], format!("{first}/"));

        // Unlinking the last one withdraws the published configuration entirely.
        fixture.remove_linked_domains(&[&first], 204).await;
        assert_eq!(
            fixture
                .request("GET", "/.well-known/did-configuration.json", None)
                .await
                .0,
            404
        );
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn linking_rejects_unusable_origins() {
        let fixture = Fixture::new().await;

        for origin in [
            "https://127.0.0.1",
            "not a domain!!",
            "data:text/plain,hello",
            "ftp://example.org",
        ] {
            fixture.add_linked_domains(&[origin], 400).await;
        }
        // One bad entry rejects the whole request, rather than linking the good ones.
        fixture
            .add_linked_domains(&["https://good.example", "https://127.0.0.1"], 400)
            .await;
        assert_eq!(
            fixture
                .request("GET", "/.well-known/did-configuration.json", None)
                .await
                .0,
            404
        );
        // An empty list is not a way to link nothing.
        fixture.add_linked_domains(&[], 400).await;
        fixture.remove_linked_domains(&[], 400).await;
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn services_and_documents_are_listed_and_retrievable_by_id() {
        let fixture = &Fixture::new().await;
        let get = |path: String| async move {
            let (status, body) = fixture.request("GET", &path, None).await;
            let body = if body.is_empty() {
                Value::Null
            } else {
                serde_json::from_slice(&body).unwrap()
            };
            (status, body)
        };

        assert_eq!(get("/unicore/v0/services".into()).await, (200, json!([])));

        fixture.link_own_origin(204).await;
        let (status, services) = get("/unicore/v0/services".into()).await;
        assert_eq!(status, 200);
        let services = services.as_array().unwrap();
        assert_eq!(services.len(), 1, "{services:?}");
        let linked_domains = &services[0];
        assert_eq!(linked_domains["service"]["type"], "LinkedDomains");
        assert_eq!(linked_domains["origins"], json!(["https://example.org/"]));

        let service_id = linked_domains["id"].as_str().unwrap();
        assert_eq!(
            get(format!("/unicore/v0/services/{service_id}")).await,
            (200, linked_domains.clone())
        );
        assert_eq!(get("/unicore/v0/services/unknown".into()).await.0, 404);

        // A service without any origin left is deleted, and no longer listed or retrievable.
        fixture
            .remove_linked_domains(&[fixture.configuration.public_url.as_str()], 204)
            .await;
        assert_eq!(get("/unicore/v0/services".into()).await, (200, json!([])));
        assert_eq!(get(format!("/unicore/v0/services/{service_id}")).await.0, 404);

        let (status, documents) = get("/unicore/v0/documents".into()).await;
        assert_eq!(status, 200);
        let did_web = documents
            .as_array()
            .unwrap()
            .iter()
            .find(|document| document["did_method"] == "did:web")
            .unwrap_or_else(|| panic!("no did:web document in {documents}"));
        let document_id = did_web["id"].as_str().unwrap();
        assert_eq!(
            get(format!("/unicore/v0/documents/{document_id}")).await,
            (200, did_web.clone())
        );
        assert_eq!(get("/unicore/v0/documents/unknown".into()).await.0, 404);
    }

    fn decode_unverified_jwt_claims(jwt: &str) -> Value {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};

        let payload = jwt.split('.').nth(1).unwrap();
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap()
    }
}
