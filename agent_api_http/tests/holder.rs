//! The holder routes, against both adapters of the holder context from one test body each: `cqrs_es` on the
//! in-memory event store, and, with the feature `docker-tests`, `eventsourcingdb` on a real `EventSourcingDB` of each
//! test's own (`bc_holder::test_database`).

use agent_api_http::v0::holder::router;
#[cfg(feature = "docker-tests")]
use agent_holder::state::HolderState;
use agent_holder::{holder_state, services::HolderServices};
use agent_secret_manager::service::Service as _;
use agent_store::in_memory::InMemory;
use axum::{
    body::{to_bytes, Body},
    extract::Request,
    Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use http::StatusCode;
use serde_json::{json, Value};
use shared_kernel::authorization::{
    Actor, ActorSubject, AuthorizationChecker, AuthorizationError, AuthorizationOperation, AuthorizationRequest, Caller,
};
use std::ops::Deref;
use std::sync::{Arc, Mutex};
use tower::ServiceExt;
use wiremock::{
    matchers::{body_partial_json, body_string_contains, header, method, path},
    Mock, MockServer, ResponseTemplate,
};

const CREDENTIAL_CONFIGURATION_ID: &str = "badge";

/// The adapter of the holder context a test runs against.
#[derive(Clone, Copy)]
enum Backend {
    CqrsEs,
    #[cfg(feature = "docker-tests")]
    EventSourcingDb,
}

/// The holder routes, and what they run on for as long as the test runs.
struct TestApp {
    router: Router,
    #[cfg(feature = "docker-tests")]
    _database: Option<bc_holder::test_database::Database>,
}

impl Deref for TestApp {
    type Target = Router;

    fn deref(&self) -> &Router {
        &self.router
    }
}

/// The holder routes on `backend`, with every call authorized by `authorization_checker`, if any, and made by
/// `actor`, if any.
async fn setup_as(
    backend: Backend,
    authorization_checker: Option<Arc<dyn AuthorizationChecker>>,
    actor: Option<Actor>,
) -> TestApp {
    let services = HolderServices::default().await;
    #[cfg(feature = "docker-tests")]
    let mut database = None;
    let mut state = match backend {
        Backend::CqrsEs => holder_state(&InMemory, services, &Default::default()).await,
        #[cfg(feature = "docker-tests")]
        Backend::EventSourcingDb => {
            let started = bc_holder::test_database::Database::start().await;
            let holder = tokio::time::timeout(
                std::time::Duration::from_secs(30),
                bc_holder::facade::Holder::start(started.client(), "https://unicore.test", services),
            )
            .await
            .expect("the read models catch up in time")
            .expect("the holder context starts");
            database = Some(started);
            HolderState::new(Arc::new(holder))
        }
    };
    if let Some(authorization_checker) = authorization_checker {
        state.authorization_checker = authorization_checker;
    }

    let mut router = router(Arc::new(state));
    if let Some(actor) = actor {
        router = router.layer(axum::Extension(actor));
    }
    TestApp {
        router,
        #[cfg(feature = "docker-tests")]
        _database: database,
    }
}

/// The holder routes on `backend`, with every call authorized by `authorization_checker`, if any.
async fn setup_with(backend: Backend, authorization_checker: Option<Arc<dyn AuthorizationChecker>>) -> TestApp {
    setup_as(backend, authorization_checker, None).await
}

async fn setup(backend: Backend) -> TestApp {
    setup_with(backend, None).await
}

/// Runs each test body against both adapters: `cqrs_es::<test>` and `eventsourcingdb::<test>`.
macro_rules! on_both_adapters {
    ($($test:ident),* $(,)?) => {
        mod cqrs_es {
            $(
                #[tokio::test]
                #[serial_test::serial]
                async fn $test() {
                    super::$test(super::Backend::CqrsEs).await;
                }
            )*
        }

        #[cfg(feature = "docker-tests")]
        mod eventsourcingdb {
            $(
                #[tokio::test]
                #[serial_test::serial]
                async fn $test() {
                    super::$test(super::Backend::EventSourcingDb).await;
                }
            )*
        }
    };
}

on_both_adapters!(
    credentials_can_be_stored_and_presented,
    unknown_holder_resources_return_not_found,
    an_undecodable_credential_is_rejected,
    empty_collections_are_listed_as_empty_arrays,
    invalid_credential_offers_are_rejected,
    a_credential_offer_from_an_unreachable_issuer_is_not_stored,
    a_received_offer_can_be_rejected_once,
    accepting_an_offer_stores_the_issued_credential,
    accepting_an_offer_of_an_sd_jwt_credential_is_refused,
    every_call_is_authorized_as_before_the_port,
    accepting_a_rejected_offer,
    accepting_an_offer_of_several_configurations,
    adding_a_credential_too_large_for_an_event,
    accepting_an_offer_of_an_unlisted_configuration,
    accepting_an_unknown_offer_without_leave_to_accept,
    a_refused_internal_step_of_accepting_keeps_what_was_written,
    lists_are_newest_first,
);

/// An unsigned JWT: the holder only decodes a credential's claims when storing it.
fn credential_jwt(name: &str) -> String {
    let encode = |value: Value| URL_SAFE_NO_PAD.encode(value.to_string());

    // The signature is never checked, but it must be base64url like any JWS segment.
    format!(
        "{}.{}.c2lnbmF0dXJl",
        encode(json!({ "alg": "EdDSA", "typ": "JWT" })),
        encode(json!({
            "vc": {
                "@context": ["https://www.w3.org/2018/credentials/v1"],
                "type": ["VerifiableCredential"],
                "issuer": "did:example:issuer",
                "issuanceDate": "2010-01-01T00:00:00Z",
                "credentialSubject": { "name": name },
            }
        }))
    )
}

async fn send(app: &Router, request: Request<Body>) -> (StatusCode, Value) {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();

    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

async fn get(app: &Router, uri: &str) -> (StatusCode, Value) {
    send(app, Request::get(uri).body(Body::empty()).unwrap()).await
}

async fn post(app: &Router, uri: &str, body: Value) -> (StatusCode, Value) {
    send(
        app,
        Request::post(uri)
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap(),
    )
    .await
}

async fn mock_issuer() -> MockServer {
    mock_issuer_issuing(credential_jwt("Offered")).await
}

/// An issuer whose credential endpoint answers with `credential`.
async fn mock_issuer_issuing(credential: String) -> MockServer {
    mock_issuer_of(&[CREDENTIAL_CONFIGURATION_ID], credential).await
}

/// An issuer that supports the credential configurations `configuration_ids`, whose token endpoint redeems the
/// pre-authorized code `code` and whose credential endpoint answers a request with its access token for one of
/// them with `credential`. Any other request is answered `404`.
async fn mock_issuer_of(configuration_ids: &[&str], credential: String) -> MockServer {
    let mock_server = MockServer::start().await;
    let uri = mock_server.uri();
    let configurations: serde_json::Map<String, Value> = configuration_ids
        .iter()
        .map(|configuration_id| {
            (
                (*configuration_id).to_string(),
                json!({
                    "format": "jwt_vc_json",
                    "credential_definition": { "type": ["VerifiableCredential"] }
                }),
            )
        })
        .collect();

    Mock::given(method("GET"))
        .and(path("/.well-known/openid-credential-issuer"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "credential_issuer": uri,
            "credential_endpoint": format!("{uri}/credential"),
            "credential_configurations_supported": configurations
        })))
        .mount(&mock_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/.well-known/oauth-authorization-server"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "issuer": uri,
            "token_endpoint": format!("{uri}/token"),
            "pre-authorized_grant_anonymous_access_supported": true
        })))
        .mount(&mock_server)
        .await;

    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_string_contains("pre-authorized_code=code"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "access-token",
            "token_type": "bearer"
        })))
        .mount(&mock_server)
        .await;

    for configuration_id in configuration_ids {
        Mock::given(method("POST"))
            .and(path("/credential"))
            .and(header("authorization", "Bearer access-token"))
            .and(body_partial_json(
                json!({ "credential_configuration_id": configuration_id }),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "credentials": [{ "credential": credential }]
            })))
            .mount(&mock_server)
            .await;
    }

    mock_server
}

/// Receives a credential offer from `credential_issuer` and returns the ID of the received offer.
async fn receive_offer(app: &Router, credential_issuer: &str) -> String {
    receive_offer_of(app, credential_issuer, &[CREDENTIAL_CONFIGURATION_ID]).await
}

/// Receives a credential offer of `configuration_ids` from `credential_issuer` and returns the ID of the received
/// offer.
async fn receive_offer_of(app: &Router, credential_issuer: &str, configuration_ids: &[&str]) -> String {
    let credential_offer = json!({
        "credential_issuer": credential_issuer,
        "credential_configuration_ids": configuration_ids,
        "grants": {
            "urn:ietf:params:oauth:grant-type:pre-authorized_code": { "pre-authorized_code": "code" }
        }
    });
    let query = serde_urlencoded::to_string([("credential_offer", credential_offer.to_string())]).unwrap();

    let (status, _) = get(app, &format!("/credential_offer?{query}")).await;
    assert_eq!(status, StatusCode::OK);

    // The list is newest first, so the offer just received is the first.
    let (_, offers) = get(app, "/v0/holder/offers").await;
    offers.as_array().unwrap().first().unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string()
}

async fn credentials_can_be_stored_and_presented(backend: Backend) {
    let app = setup(backend).await;

    let (status, credential) = post(
        &app,
        "/v0/holder/credentials",
        json!({ "credential": credential_jwt("Ferris") }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let credential_id = credential["id"].as_str().unwrap().to_string();

    let (status, credentials) = get(&app, "/v0/holder/credentials").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(credentials.as_array().unwrap().len(), 1);

    let (status, credential) = get(&app, &format!("/v0/holder/credentials/{credential_id}")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(credential["data"]["raw"]["credentialSubject"]["name"], "Ferris");

    let (status, presentation) = post(
        &app,
        "/v0/holder/presentations",
        json!({ "credentialIds": [credential_id] }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let presentation_id = presentation["id"].as_str().unwrap().to_string();

    let (status, presentations) = get(&app, "/v0/holder/presentations").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(presentations.as_array().unwrap().len(), 1);

    let (status, presentation) = get(&app, &format!("/v0/holder/presentations/{presentation_id}")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(presentation["id"], presentation_id.as_str());
    assert!(presentation["signed"].is_string());

    let (status, _) = get(&app, &format!("/v0/holder/presentations/{presentation_id}/signed")).await;
    assert_eq!(status, StatusCode::OK);
}

async fn unknown_holder_resources_return_not_found(backend: Backend) {
    let app = setup(backend).await;

    for uri in [
        "/v0/holder/credentials/unknown",
        "/v0/holder/presentations/unknown",
        "/v0/holder/offers/unknown",
    ] {
        let (status, _) = get(&app, uri).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{uri}");
    }

    let (status, _) = post(
        &app,
        "/v0/holder/presentations",
        json!({ "credentialIds": ["unknown"] }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // An ID that is no segment of a subject, and one longer than a subject may be.
    let too_long = "a".repeat(1100);
    for id in ["unknown", "a.b", too_long.as_str()] {
        for uri in [
            format!("/v0/holder/offers/{id}/accept"),
            format!("/v0/holder/offers/{id}/reject"),
        ] {
            let (status, _) = post(&app, &uri, json!({})).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{uri}");
        }
        for uri in [
            format!("/v0/holder/offers/{id}"),
            format!("/v0/holder/credentials/{id}"),
            format!("/v0/holder/presentations/{id}"),
            format!("/v0/holder/presentations/{id}/signed"),
        ] {
            let (status, _) = get(&app, &uri).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{uri}");
        }
    }
}

async fn an_undecodable_credential_is_rejected(backend: Backend) {
    let app = setup(backend).await;

    let (status, _) = post(&app, "/v0/holder/credentials", json!({ "credential": "not-a-jwt" })).await;

    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
}

async fn empty_collections_are_listed_as_empty_arrays(backend: Backend) {
    let app = setup(backend).await;

    for uri in [
        "/v0/holder/credentials",
        "/v0/holder/presentations",
        "/v0/holder/offers",
    ] {
        let (status, body) = get(&app, uri).await;
        assert_eq!(status, StatusCode::OK, "{uri}");
        assert_eq!(body, json!([]), "{uri}");
    }
}

async fn invalid_credential_offers_are_rejected(backend: Backend) {
    let app = setup(backend).await;

    let (status, _) = get(&app, "/credential_offer").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _) = get(&app, "/credential_offer?credential_offer=not-json").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

async fn a_credential_offer_from_an_unreachable_issuer_is_not_stored(backend: Backend) {
    let app = setup(backend).await;
    let mock_server = MockServer::start().await;

    let credential_offer = json!({
        "credential_issuer": mock_server.uri(),
        "credential_configuration_ids": [CREDENTIAL_CONFIGURATION_ID],
    });
    let query = serde_urlencoded::to_string([("credential_offer", credential_offer.to_string())]).unwrap();

    let (status, _) = get(&app, &format!("/credential_offer?{query}")).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);

    let (_, offers) = get(&app, "/v0/holder/offers").await;
    assert_eq!(offers, json!([]));
}

async fn a_received_offer_can_be_rejected_once(backend: Backend) {
    let app = setup(backend).await;
    let mock_server = mock_issuer().await;
    let offer_id = receive_offer(&app, &mock_server.uri()).await;

    let (status, offer) = get(&app, &format!("/v0/holder/offers/{offer_id}")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(offer["status"], "Pending");

    let reject_uri = format!("/v0/holder/offers/{offer_id}/reject");
    let (status, _) = post(&app, &reject_uri, json!({})).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let (_, offer) = get(&app, &format!("/v0/holder/offers/{offer_id}")).await;
    assert_eq!(offer["status"], "Rejected");

    let (status, _) = post(&app, &reject_uri, json!({})).await;
    assert_eq!(status, StatusCode::CONFLICT);
}

async fn accepting_an_offer_stores_the_issued_credential(backend: Backend) {
    let app = setup(backend).await;
    let mock_server = mock_issuer().await;
    let offer_id = receive_offer(&app, &mock_server.uri()).await;

    let (status, offer) = post(&app, &format!("/v0/holder/offers/{offer_id}/accept"), json!({})).await;
    assert_eq!(status, StatusCode::CREATED, "{offer}");
    assert_eq!(offer["status"], "CredentialsReceived");

    let (_, credentials) = get(&app, "/v0/holder/credentials").await;
    assert_eq!(credentials.as_array().unwrap().len(), 1);
    assert_eq!(credentials[0]["received_offer_id"], offer_id.as_str());
    assert_eq!(credentials[0]["data"]["raw"]["credentialSubject"]["name"], "Offered");
}

async fn accepting_an_offer_of_an_sd_jwt_credential_is_refused(backend: Backend) {
    let app = setup(backend).await;
    let sd_jwt = format!("{}~", credential_jwt("Offered"));
    let mock_server = mock_issuer_issuing(sd_jwt).await;
    let offer_id = receive_offer(&app, &mock_server.uri()).await;

    let (status, problem) = post(&app, &format!("/v0/holder/offers/{offer_id}/accept"), json!({})).await;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED, "{problem}");
    assert!(
        problem["type"]
            .as_str()
            .is_some_and(|problem_type| problem_type.ends_with("holder#unsupported-credential-format")),
        "{problem}"
    );

    let (_, offers) = get(&app, "/v0/holder/offers").await;
    let offer = offers
        .as_array()
        .unwrap()
        .iter()
        .find(|offer| offer["id"] == offer_id.as_str())
        .unwrap();
    assert_eq!(offer["status"], "Accepted");

    let (_, credentials) = get(&app, "/v0/holder/credentials").await;
    assert!(credentials.as_array().unwrap().is_empty());
}

/// B-20: accepting a rejected offer obtains a credential on `cqrs-es`, and is refused on `EventSourcingDB`.
async fn accepting_a_rejected_offer(backend: Backend) {
    let app = setup(backend).await;
    let mock_server = mock_issuer().await;
    let offer_id = receive_offer(&app, &mock_server.uri()).await;
    let (status, _) = post(&app, &format!("/v0/holder/offers/{offer_id}/reject"), json!({})).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let (status, body) = post(&app, &format!("/v0/holder/offers/{offer_id}/accept"), json!({})).await;

    let (_, credentials) = get(&app, "/v0/holder/credentials").await;
    let (_, offer) = get(&app, &format!("/v0/holder/offers/{offer_id}")).await;
    match backend {
        Backend::CqrsEs => {
            assert_eq!(status, StatusCode::CREATED, "{body}");
            assert_eq!(offer["status"], "CredentialsReceived");
            assert_eq!(credentials.as_array().unwrap().len(), 1);
        }
        #[cfg(feature = "docker-tests")]
        Backend::EventSourcingDb => {
            assert_eq!(status, StatusCode::CONFLICT, "{body}");
            assert!(
                body["type"]
                    .as_str()
                    .is_some_and(|problem_type| problem_type.ends_with("holder#credential-offer-not-acceptable")),
                "{body}"
            );
            assert_eq!(offer["status"], "Rejected");
            assert_eq!(credentials, json!([]));
        }
    }
}

/// B-21: an offer of several credential configurations is refused with the same problem on both, after it was accepted
/// on `cqrs-es`, and before on `EventSourcingDB`.
async fn accepting_an_offer_of_several_configurations(backend: Backend) {
    let app = setup(backend).await;
    let configuration_ids = [CREDENTIAL_CONFIGURATION_ID, "certificate"];
    let mock_server = mock_issuer_of(&configuration_ids, credential_jwt("Offered")).await;
    let offer_id = receive_offer_of(&app, &mock_server.uri(), &configuration_ids).await;

    let (status, body) = post(&app, &format!("/v0/holder/offers/{offer_id}/accept"), json!({})).await;

    assert_eq!(status, StatusCode::NOT_IMPLEMENTED, "{body}");
    assert!(
        body["type"]
            .as_str()
            .is_some_and(|problem_type| problem_type.ends_with("holder#unsupported-batch-credential-request")),
        "{body}"
    );
    let (_, offer) = get(&app, &format!("/v0/holder/offers/{offer_id}")).await;
    match backend {
        Backend::CqrsEs => assert_eq!(offer["status"], "Accepted"),
        #[cfg(feature = "docker-tests")]
        Backend::EventSourcingDb => assert_eq!(offer["status"], "Pending"),
    }
}

/// B-28: an offer of a configuration the issuer's metadata does not list is refused with the same problem on both,
/// after it was accepted on `cqrs-es`, and before on `EventSourcingDB`.
async fn accepting_an_offer_of_an_unlisted_configuration(backend: Backend) {
    let app = setup(backend).await;
    let mock_server = mock_issuer().await;
    let offer_id = receive_offer_of(&app, &mock_server.uri(), &["certificate"]).await;

    let (status, body) = post(&app, &format!("/v0/holder/offers/{offer_id}/accept"), json!({})).await;

    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert!(
        body["type"]
            .as_str()
            .is_some_and(|problem_type| problem_type.ends_with("holder#missing-credential-configuration")),
        "{body}"
    );
    let (_, offer) = get(&app, &format!("/v0/holder/offers/{offer_id}")).await;
    match backend {
        Backend::CqrsEs => assert_eq!(offer["status"], "Accepted"),
        #[cfg(feature = "docker-tests")]
        Backend::EventSourcingDb => assert_eq!(offer["status"], "Pending"),
    }
}

/// B-27: a credential of about 40 KiB is kept on `cqrs-es`, and refused on `EventSourcingDB`, whose events may take at
/// most 64 KiB, before anything is written.
async fn adding_a_credential_too_large_for_an_event(backend: Backend) {
    let app = setup(backend).await;

    let (status, body) = post(
        &app,
        "/v0/holder/credentials",
        json!({ "credential": credential_jwt(&"a".repeat(30 * 1024)) }),
    )
    .await;

    let (_, credentials) = get(&app, "/v0/holder/credentials").await;
    match backend {
        Backend::CqrsEs => {
            assert_eq!(status, StatusCode::CREATED, "{body}");
            assert_eq!(credentials.as_array().unwrap().len(), 1);
        }
        #[cfg(feature = "docker-tests")]
        Backend::EventSourcingDb => {
            assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{body}");
            assert!(
                body["type"]
                    .as_str()
                    .is_some_and(|problem_type| problem_type.ends_with("holder#credential-too-large")),
                "{body}"
            );
            assert_eq!(credentials, json!([]));
        }
    }
}

/// Refuses the operations it names and allows the rest.
struct Refusing(&'static [&'static str]);

#[async_trait::async_trait]
impl AuthorizationChecker for Refusing {
    async fn is_authorized(&self, request: &AuthorizationRequest) -> Result<(), AuthorizationError> {
        let operation_name = match &request.operation {
            AuthorizationOperation::Command { operation_name, .. }
            | AuthorizationOperation::Query { operation_name, .. } => *operation_name,
        };
        if self.0.contains(&operation_name) {
            Err(AuthorizationError::Forbidden)
        } else {
            Ok(())
        }
    }
}

/// B-5: a caller who may read offers but not accept them, accepting an offer that does not exist, is answered `404`
/// on `cqrs-es`, which looks the offer up first, and `403` on `EventSourcingDB`, which leaves that to the decider and
/// authorizes the command before.
async fn accepting_an_unknown_offer_without_leave_to_accept(backend: Backend) {
    let app = setup_with(backend, Some(Arc::new(Refusing(&["holder.offers.accept"])))).await;

    let (status, body) = post(&app, "/v0/holder/offers/unknown/accept", json!({})).await;

    match backend {
        Backend::CqrsEs => assert_eq!(status, StatusCode::NOT_FOUND, "{body}"),
        #[cfg(feature = "docker-tests")]
        Backend::EventSourcingDb => assert_eq!(status, StatusCode::FORBIDDEN, "{body}"),
    }
}

/// Records what it was asked, and allows every call but the one it refuses, counted from 0, if any.
#[derive(Default)]
struct RecordingAuthorization {
    requests: Mutex<Vec<AuthorizationRequest>>,
    refuse: Option<usize>,
}

#[async_trait::async_trait]
impl AuthorizationChecker for RecordingAuthorization {
    async fn is_authorized(&self, request: &AuthorizationRequest) -> Result<(), AuthorizationError> {
        let mut requests = self.requests.lock().unwrap();
        requests.push(request.clone());
        if self.refuse == Some(requests.len() - 1) {
            Err(AuthorizationError::Forbidden)
        } else {
            Ok(())
        }
    }
}

fn actor() -> Actor {
    Actor::new(ActorSubject::User("ferris@example.org".to_string()))
}

fn command(caller: &Caller, aggregate_id: &str, operation_name: &'static str) -> AuthorizationRequest {
    AuthorizationRequest {
        caller: caller.clone(),
        operation: AuthorizationOperation::Command {
            aggregate_id: aggregate_id.to_string(),
            resource_id: None,
            operation_name,
        },
    }
}

fn query(caller: &Caller, resource_id: Option<&str>, operation_name: &'static str) -> AuthorizationRequest {
    AuthorizationRequest {
        caller: caller.clone(),
        operation: AuthorizationOperation::Query {
            resource_id: resource_id.map(str::to_string),
            operation_name,
        },
    }
}

/// Every route asks the authorization checker the same questions, in the same order, with the same operation names, as
/// the handlers did before the port: the steps of the accept flow and the reads after a command as internal
/// operations, and the public credential offer endpoint nothing.
async fn every_call_is_authorized_as_before_the_port(backend: Backend) {
    let authorization = Arc::new(RecordingAuthorization::default());
    let app = setup_as(backend, Some(authorization.clone()), Some(actor())).await;
    let mock_server = mock_issuer().await;

    let offer_id = receive_offer(&app, &mock_server.uri()).await;
    let (status, offer) = post(&app, &format!("/v0/holder/offers/{offer_id}/accept"), json!({})).await;
    assert_eq!(status, StatusCode::CREATED, "{offer}");
    let offered_credential_id = offer["credentials"][0]["holder_credential_id"]
        .as_str()
        .unwrap()
        .to_string();

    let (status, credential) = post(
        &app,
        "/v0/holder/credentials",
        json!({ "credential": credential_jwt("Ferris") }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let credential_id = credential["id"].as_str().unwrap().to_string();

    let (status, presentation) = post(
        &app,
        "/v0/holder/presentations",
        json!({ "credentialIds": [offered_credential_id] }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let presentation_id = presentation["id"].as_str().unwrap().to_string();

    for uri in [
        format!("/v0/holder/presentations/{presentation_id}/signed"),
        format!("/v0/holder/presentations/{presentation_id}"),
        "/v0/holder/presentations".to_string(),
        format!("/v0/holder/credentials/{credential_id}"),
        "/v0/holder/credentials".to_string(),
        format!("/v0/holder/offers/{offer_id}"),
    ] {
        let (status, _) = get(&app, &uri).await;
        assert_eq!(status, StatusCode::OK, "{uri}");
    }
    let (status, _) = post(&app, &format!("/v0/holder/offers/{offer_id}/reject"), json!({})).await;
    assert_eq!(status, StatusCode::CONFLICT);

    let (actor, internal) = (Caller::Actor(actor()), Caller::Internal);
    let offer_id = offer_id.as_str();
    let presentation_id = presentation_id.as_str();
    assert_eq!(
        *authorization.requests.lock().unwrap(),
        [
            query(&actor, None, "holder.offers.list"),
            // Accepting the offer.
            query(&actor, Some(offer_id), "holder.offers.get"),
            command(&actor, offer_id, "holder.offers.accept"),
            command(&internal, offer_id, "holder.offers.credential_request.send"),
            query(&internal, Some(offer_id), "holder.offers.get"),
            command(&internal, &offered_credential_id, "holder.credentials.add"),
            query(&internal, Some(offer_id), "holder.offers.get"),
            // Adding a credential.
            command(&actor, &credential_id, "holder.credentials.add"),
            query(&internal, Some(&credential_id), "holder.credentials.get"),
            // Creating a presentation.
            query(&actor, Some(&offered_credential_id), "holder.credentials.get"),
            command(&actor, presentation_id, "holder.presentations.create"),
            query(&internal, Some(presentation_id), "holder.presentations.get"),
            // Reading.
            query(&actor, Some(presentation_id), "holder.presentations.get"),
            query(&actor, Some(presentation_id), "holder.presentations.get"),
            query(&actor, None, "holder.presentations.list"),
            query(&actor, Some(&credential_id), "holder.credentials.get"),
            query(&actor, None, "holder.credentials.list"),
            query(&actor, Some(offer_id), "holder.offers.get"),
            // Rejecting the offer, which is refused.
            command(&actor, offer_id, "holder.offers.reject"),
        ]
    );
}

/// The checker refuses the internal step that adds the received credential. The request answers `403`; the offer has
/// been accepted and its credential received, and no credential is kept, the same on both adapters.
async fn a_refused_internal_step_of_accepting_keeps_what_was_written(backend: Backend) {
    // The questions: the list of offers (0), the offer (1), accepting it (2), the credential request (3), the offer
    // (4), adding the credential (5).
    let authorization = Arc::new(RecordingAuthorization {
        refuse: Some(5),
        ..RecordingAuthorization::default()
    });
    let app = setup_as(backend, Some(authorization.clone()), Some(actor())).await;
    let mock_server = mock_issuer().await;
    let offer_id = receive_offer(&app, &mock_server.uri()).await;

    let (status, body) = post(&app, &format!("/v0/holder/offers/{offer_id}/accept"), json!({})).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let refused = authorization.requests.lock().unwrap()[5].clone();
    assert_eq!(refused.caller, Caller::Internal);
    assert!(matches!(
        refused.operation,
        AuthorizationOperation::Command {
            operation_name: "holder.credentials.add",
            ..
        }
    ));

    let (_, offer) = get(&app, &format!("/v0/holder/offers/{offer_id}")).await;
    assert_eq!(offer["status"], "CredentialsReceived");
    assert_eq!(offer["credentials"].as_array().unwrap().len(), 1);
    let (_, credentials) = get(&app, "/v0/holder/credentials").await;
    assert_eq!(credentials, json!([]));
}

/// Every list answers newest first.
async fn lists_are_newest_first(backend: Backend) {
    let app = setup(backend).await;
    let mock_server = mock_issuer().await;
    let ids = |list: &Value| -> Vec<String> {
        list.as_array()
            .unwrap()
            .iter()
            .map(|item| item["id"].as_str().unwrap().to_string())
            .collect()
    };

    let older_offer = receive_offer(&app, &mock_server.uri()).await;
    let newer_offer = receive_offer(&app, &mock_server.uri()).await;
    assert_ne!(older_offer, newer_offer);
    let (_, offers) = get(&app, "/v0/holder/offers").await;
    assert_eq!(ids(&offers), [newer_offer, older_offer]);

    let mut credential_ids = vec![];
    for name in ["Older", "Newer"] {
        let (status, credential) = post(
            &app,
            "/v0/holder/credentials",
            json!({ "credential": credential_jwt(name) }),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        credential_ids.push(credential["id"].as_str().unwrap().to_string());
    }
    let (_, credentials) = get(&app, "/v0/holder/credentials").await;
    credential_ids.reverse();
    assert_eq!(ids(&credentials), credential_ids);

    let mut presentation_ids = vec![];
    for credential_id in &credential_ids {
        let (status, presentation) = post(
            &app,
            "/v0/holder/presentations",
            json!({ "credentialIds": [credential_id] }),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        presentation_ids.push(presentation["id"].as_str().unwrap().to_string());
    }
    let (_, presentations) = get(&app, "/v0/holder/presentations").await;
    presentation_ids.reverse();
    assert_eq!(ids(&presentations), presentation_ids);
}

/// A request that loses a race with another write to its offer answers `503` with
/// `persistence#aggregate-conflict`, as `cqrs-es` answers a conflict; the in-memory event store of `cqrs-es` detects
/// none (B-2), so this runs on `EventSourcingDB` only.
#[cfg(feature = "docker-tests")]
#[tokio::test]
#[serial_test::serial]
async fn eventsourcingdb_answers_a_conflict_with_503() {
    use agent_holder::test_utils::{serve_fake_issuer_with_token_gate, TokenGate, PRE_AUTHORIZED_CODE};

    let app = setup(Backend::EventSourcingDb).await;
    let gate = Arc::new(TokenGate::default());
    let issuer = serve_fake_issuer_with_token_gate(
        json!({ CREDENTIAL_CONFIGURATION_ID: { "format": "jwt_vc_json", "credential_definition": { "type": ["VerifiableCredential"] } } }),
        json!({ "access_token": "token-1", "token_type": "bearer" }),
        json!({ "credentials": [{ "credential": credential_jwt("Offered") }] }),
        Arc::clone(&gate),
    )
    .await;
    let credential_offer = json!({
        "credential_issuer": issuer.as_str().trim_end_matches('/'),
        "credential_configuration_ids": [CREDENTIAL_CONFIGURATION_ID],
        "grants": {
            "urn:ietf:params:oauth:grant-type:pre-authorized_code": { "pre-authorized_code": PRE_AUTHORIZED_CODE }
        }
    });
    let query = serde_urlencoded::to_string([("credential_offer", credential_offer.to_string())]).unwrap();
    let (status, _) = get(&app, &format!("/credential_offer?{query}")).await;
    assert_eq!(status, StatusCode::OK);
    let (_, offers) = get(&app, "/v0/holder/offers").await;
    let offer_id = offers[0]["id"].as_str().unwrap().to_string();

    let accepting = tokio::spawn({
        let (router, uri) = (app.router.clone(), format!("/v0/holder/offers/{offer_id}/accept"));
        async move { post(&router, &uri, json!({})).await }
    });
    gate.arrived().await;
    let (status, _) = post(&app, &format!("/v0/holder/offers/{offer_id}/reject"), json!({})).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    gate.release();

    let (status, body) = accepting.await.unwrap();
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert!(
        body["type"]
            .as_str()
            .is_some_and(|problem_type| problem_type.ends_with("persistence#aggregate-conflict")),
        "{body}"
    );
}

/// A command on a database that has stopped answers `500` with `persistence#database-connection-error`, as a failure
/// of the event store of `cqrs-es` does.
#[cfg(feature = "docker-tests")]
#[tokio::test]
#[serial_test::serial]
async fn eventsourcingdb_answers_a_stopped_database_with_500() {
    let mut app = setup(Backend::EventSourcingDb).await;
    drop(app._database.take());

    let (status, body) = post(
        &app,
        "/v0/holder/credentials",
        json!({ "credential": credential_jwt("Ferris") }),
    )
    .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert!(
        body["type"]
            .as_str()
            .is_some_and(|problem_type| problem_type.ends_with("persistence#database-connection-error")),
        "{body}"
    );
}
