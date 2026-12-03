//! End to end: the application's real router, with the holder context on a real EventSourcingDB
//! (`bc_holder::test_database`) and every other context on the in-memory event store, drives a holder flow over HTTP.

use agent_application::{router, state_with_holder_services};
use agent_secret_manager::{service::Service as _, subject::Subject};
use agent_shared::config::{config_mut, EventSourcingDbConfig, EventStoreConfig, EventStoreType};
use architecturekit::eventsourcingdb::event::EventCandidate;
use axum::{body::Body, extract::Request, http::StatusCode, Router};
use bc_holder::facade::Holder;
use bc_holder::services::HolderServices;
use bc_holder::test_database::Database;
use bc_holder::test_utils::{credential_jwt, serve_fake_issuer};
use serde_json::{json, Value};
use serial_test::serial;
use std::sync::Arc;
use std::time::Duration;
use tower::ServiceExt;

const SOURCE: &str = "https://unicore.test";

async fn send(app: &Router, request: Request<Body>) -> (StatusCode, Value) {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();

    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

async fn get(app: &Router, uri: &str) -> (StatusCode, Value) {
    send(app, Request::get(uri).body(Body::empty()).unwrap()).await
}

async fn post(app: &Router, uri: &str, body: Value) -> (StatusCode, Value) {
    send(
        app,
        Request::post(uri)
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap(),
    )
    .await
}

#[tokio::test]
#[serial]
async fn the_application_runs_the_holder_context_on_eventsourcingdb() {
    let database = Database::start().await;
    // Each file in `tests/` runs in its own process, so this only affects the configuration of this test binary.
    config_mut().event_store = EventStoreConfig {
        type_: EventStoreType::InMemory,
        connection_string: None,
    };
    config_mut().eventsourcingdb = Some(EventSourcingDbConfig {
        url: database.url().clone(),
        api_token: database.api_token().to_string(),
        source: Some(SOURCE.to_string()),
        start_timeout_ms: None,
    });

    let services = HolderServices::default().await;
    let credential = credential_jwt(&services.holder, None).await;
    let issuer = serve_fake_issuer(
        json!({
            "badge": {
                "format": "jwt_vc_json",
                "credential_definition": { "type": ["VerifiableCredential"] },
            }
        }),
        json!({ "access_token": "token-1", "token_type": "bearer" }),
        json!({ "credentials": [{ "credential": credential }] }),
    )
    .await;
    let state = state_with_holder_services(Arc::new(Subject::test_subject().await), services.clone())
        .await
        .unwrap();
    let app = router(state);

    // Receive an offer on the public credential offer endpoint.
    let credential_offer = json!({
        "credential_issuer": issuer.as_str().trim_end_matches('/'),
        "credential_configuration_ids": ["badge"],
        "grants": {
            "urn:ietf:params:oauth:grant-type:pre-authorized_code": { "pre-authorized_code": "code-1" }
        }
    });
    let mut uri = reqwest::Url::parse("http://unicore.test/credential_offer").unwrap();
    uri.query_pairs_mut()
        .append_pair("credential_offer", &credential_offer.to_string());
    let (status, _) = get(&app, &format!("/credential_offer?{}", uri.query().unwrap())).await;
    assert_eq!(status, StatusCode::OK);
    let (status, offers) = get(&app, "/v0/holder/offers").await;
    assert_eq!(status, StatusCode::OK);
    let offer_id = offers[0]["id"].as_str().unwrap().to_string();
    assert_eq!(offers[0]["status"], "Pending");

    // Accept it, which requests and keeps its credential.
    let (status, offer) = post(&app, &format!("/v0/holder/offers/{offer_id}/accept"), json!({})).await;
    assert_eq!(status, StatusCode::CREATED, "{offer}");
    assert_eq!(offer["status"], "CredentialsReceived");
    let holder_credential_id = offer["credentials"][0]["holder_credential_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Read the credential.
    let (status, holder_credential) = get(&app, &format!("/v0/holder/credentials/{holder_credential_id}")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(holder_credential["received_offer_id"], offer_id.as_str());
    assert_eq!(holder_credential["signed"], credential.as_str());

    // Create a presentation of it and read it back.
    let (status, presentation) = post(
        &app,
        "/v0/holder/presentations",
        json!({ "credentialIds": [holder_credential_id] }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{presentation}");
    let presentation_id = presentation["id"].as_str().unwrap().to_string();
    let (status, read) = get(&app, &format!("/v0/holder/presentations/{presentation_id}")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(read, presentation);
    let response = app
        .clone()
        .oneshot(
            Request::get(format!("/v0/holder/presentations/{presentation_id}/signed"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    // The other contexts run on the in-memory event store as before.
    let (status, profile) = get(&app, "/v0/profile").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(profile["source"], "Provisioned");

    // The holder's events are in the database: another start rebuilds the same read models from them.
    let again = tokio::time::timeout(
        Duration::from_secs(30),
        Holder::start(database.client(), SOURCE, services),
    )
    .await
    .expect("the read models catch up in time")
    .expect("the holder context starts");
    let Ok(offer) = bc_holder::queries::received_offer(again.received_offers_view(), &offer_id).await;
    assert!(offer.is_some());
    let Ok(presentations) = bc_holder::queries::presentations(again.presentations_view()).await;
    assert_eq!(presentations.len(), 1);
}

/// An EventSourcingDB that cannot be reached stops the start, with the cause in the error.
#[tokio::test]
#[serial]
async fn the_application_does_not_start_without_its_eventsourcingdb() {
    config_mut().event_store = EventStoreConfig {
        type_: EventStoreType::InMemory,
        connection_string: None,
    };
    let unreachable = bc_holder::test_utils::unreachable_url().await;
    config_mut().eventsourcingdb = Some(EventSourcingDbConfig {
        url: unreachable,
        api_token: "test-token-of-an-unreachable-eventsourcingdb".to_string(),
        source: Some(SOURCE.to_string()),
        start_timeout_ms: Some(10_000),
    });

    let services = HolderServices::default().await;
    let Err(error) = state_with_holder_services(Arc::new(Subject::test_subject().await), services).await else {
        panic!("the application starts without its EventSourcingDB");
    };
    let message = error.to_string();
    assert!(
        message.starts_with(
            "Failed to start the holder context on EventSourcingDB: the schemas of the holder's event types could \
             not be registered: "
        ),
        "{message}"
    );
    assert!(message.len() > 120, "the cause is missing: {message}");
}

/// Without an `eventsourcingdb` section, the application does not start, and says which settings it needs.
#[tokio::test]
#[serial]
async fn the_application_does_not_start_without_an_eventsourcingdb_section() {
    config_mut().event_store = EventStoreConfig {
        type_: EventStoreType::InMemory,
        connection_string: None,
    };
    config_mut().eventsourcingdb = None;

    let services = HolderServices::default().await;
    let Err(error) = state_with_holder_services(Arc::new(Subject::test_subject().await), services).await else {
        panic!("the application starts without an `eventsourcingdb` section");
    };
    let message = error.to_string();
    assert!(
        message.contains("the configuration has no `eventsourcingdb` section"),
        "{message}"
    );
    assert!(message.contains("UNICORE__EVENTSOURCINGDB__URL"), "{message}");
}

/// The library context on EventSourcingDB, with the reaction of issuance and the bridge to the event bus: a template
/// published over HTTP is advertised by the issuer as soon as the request is answered, and its integration event
/// reaches the event bus. A new start on the same database advertises it again from its events, publishes none of the
/// events before the start, and goes on numbering the events of the template.
#[tokio::test]
#[serial]
async fn the_application_runs_the_library_context_on_eventsourcingdb() {
    use futures::StreamExt as _;
    use shared_kernel::event_bus::{EventBus as _, EventFilter};

    let database = Database::start().await;
    config_mut().event_store = EventStoreConfig {
        type_: EventStoreType::InMemory,
        connection_string: None,
    };
    config_mut().eventsourcingdb = Some(EventSourcingDbConfig {
        url: database.url().clone(),
        api_token: database.api_token().to_string(),
        source: Some(SOURCE.to_string()),
        start_timeout_ms: None,
    });
    let templates = || EventFilter {
        sources: vec!["/services/template".to_string()],
        ..EventFilter::default()
    };
    let advertised = async |app: &Router, template_id: &str| {
        let (status, metadata) = get(app, "/.well-known/openid-credential-issuer").await;
        assert_eq!(status, StatusCode::OK);
        metadata["credential_configurations_supported"]
            .get(template_id)
            .is_some()
    };

    let state = state_with_holder_services(Arc::new(Subject::test_subject().await), HolderServices::default().await)
        .await
        .unwrap();
    let mut events = state.event_bus().subscribe(templates());
    let app = router(state);
    let (status, template) = post(
        &app,
        "/v0/create-new-template",
        json!({ "title": "Diploma", "status": "published", "dataModel": "w3c_vc_data_model_v2-0" }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{template}");
    let template_id = template["id"].as_str().unwrap().to_string();
    assert!(advertised(&app, &template_id).await);
    let created = tokio::time::timeout(Duration::from_secs(10), events.next())
        .await
        .expect("the integration event reaches the event bus")
        .unwrap()
        .unwrap();
    assert_eq!(created.event_type, "com.impierce.unicore.template.created");
    assert_eq!(created.id, format!("template:{template_id}:1"));
    assert_eq!(created.subject.as_deref(), Some(template_id.as_str()));
    drop(app);

    // A new start: the issuance context on the in-memory event store starts empty, and derives the configuration of
    // the published template from its events.
    let state = state_with_holder_services(Arc::new(Subject::test_subject().await), HolderServices::default().await)
        .await
        .unwrap();
    // The bridge had caught up when the state was built: whatever it published is in the history of the bus.
    assert!(
        state.event_bus().history(&templates(), 100).is_empty(),
        "no event from before the start is published"
    );
    let mut events = state.event_bus().subscribe(templates());
    let app = router(state);
    // The reaction had converged the configurations before the application serves.
    assert!(advertised(&app, &template_id).await);
    let (status, _) = post(
        &app,
        "/v0/update-template",
        json!({ "id": template_id, "title": "Master diploma" }),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let updated = tokio::time::timeout(Duration::from_secs(10), events.next())
        .await
        .expect("the integration event reaches the event bus")
        .unwrap()
        .unwrap();
    assert_eq!(updated.event_type, "com.impierce.unicore.template.title_updated");
    assert_eq!(updated.id, format!("template:{template_id}:2"));

    // An event written to EventSourcingDB by other means than the routes is reacted to and bridged as well.
    database
        .client()
        .write_events(
            vec![EventCandidate::builder()
                .source(SOURCE.to_string())
                .subject(format!("/library/template/{template_id}"))
                .ty("com.impierce.unicore.library.template.status-updated".to_string())
                .data(json!({ "template_id": template_id, "status": "archived" }))
                .build()],
            vec![],
        )
        .await
        .unwrap();
    let archived = tokio::time::timeout(Duration::from_secs(10), events.next())
        .await
        .expect("the integration event of the written event reaches the event bus")
        .unwrap()
        .unwrap();
    assert_eq!(archived.id, format!("template:{template_id}:3"));
    let withdrawn = async {
        while advertised(&app, &template_id).await {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), withdrawn)
        .await
        .expect("the archived template is no longer advertised");
}

/// With an `eventsourcingdb` section without an API token, the application does not start, and names the setting.
#[tokio::test]
#[serial]
async fn the_application_does_not_start_without_an_api_token() {
    config_mut().event_store = EventStoreConfig {
        type_: EventStoreType::InMemory,
        connection_string: None,
    };
    config_mut().eventsourcingdb = Some(EventSourcingDbConfig {
        url: "http://localhost:3000".parse().unwrap(),
        api_token: String::new(),
        source: None,
        start_timeout_ms: None,
    });

    let services = HolderServices::default().await;
    let Err(error) = state_with_holder_services(Arc::new(Subject::test_subject().await), services).await else {
        panic!("the application starts without an API token");
    };
    let message = error.to_string();
    assert!(message.contains("has no API token"), "{message}");
    assert!(message.contains("UNICORE__EVENTSOURCINGDB__API_TOKEN"), "{message}");
}

/// The identity context on EventSourcingDB, with the bridge to the event bus: a connection event committed before the
/// start is not published, one written after it is, with the type of the event store before and the ID of the event
/// counted from the first event of the connection; a removal has no integration event. The routes serve the context.
#[tokio::test]
#[serial]
async fn the_application_bridges_the_connection_events_after_its_start() {
    use futures::StreamExt as _;
    use shared_kernel::event_bus::{EventBus as _, EventFilter};

    let database = Database::start().await;
    config_mut().event_store = EventStoreConfig {
        type_: EventStoreType::InMemory,
        connection_string: None,
    };
    config_mut().eventsourcingdb = Some(EventSourcingDbConfig {
        url: database.url().clone(),
        api_token: database.api_token().to_string(),
        source: Some(SOURCE.to_string()),
        start_timeout_ms: None,
    });
    let connections = || EventFilter {
        sources: vec!["/services/connection".to_string()],
        ..EventFilter::default()
    };
    let write = async |ty: &str, data: Value| {
        database
            .client()
            .write_events(
                vec![EventCandidate::builder()
                    .source(SOURCE.to_string())
                    .subject("/identity/connection/conn-1".to_string())
                    .ty(format!("com.impierce.unicore.identity.connection.{ty}"))
                    .data(data)
                    .build()],
                vec![],
            )
            .await
            .unwrap();
    };
    write(
        "added",
        json!({
            "connection_id": "conn-1",
            "display": null,
            "url": "https://issuer.example/",
            "dids": [],
            "first_interacted_at": null,
            "last_interacted_at": null,
            "validations": [],
        }),
    )
    .await;

    let state = state_with_holder_services(Arc::new(Subject::test_subject().await), HolderServices::default().await)
        .await
        .unwrap();
    // The bridge had caught up when the state was built: whatever it published is in the history of the bus.
    assert!(
        state.event_bus().history(&connections(), 100).is_empty(),
        "no event from before the start is published"
    );
    let mut events = state.event_bus().subscribe(connections());
    state.verify_persisted_events().await;
    let app = router(state);
    let (status, connection) = get(&app, "/v0/connections/conn-1").await;
    assert_eq!(
        (status, &connection["url"]),
        (StatusCode::OK, &json!("https://issuer.example/"))
    );

    write(
        "synced",
        json!({
            "connection_id": "conn-1",
            "validations": [],
            "pending_changes": null,
            "last_interacted_at": null,
        }),
    )
    .await;
    write("removed", json!({ "connection_id": "conn-1" })).await;
    let established = tokio::time::timeout(Duration::from_secs(10), events.next())
        .await
        .expect("the integration event reaches the event bus")
        .unwrap()
        .unwrap();
    assert_eq!(established.event_type, "com.impierce.unicore.connection.established");
    assert_eq!(established.id, "connection:conn-1:2");
    assert_eq!(established.subject.as_deref(), Some("conn-1"));

    let (status, _) = get(&app, "/readyz").await;
    assert_eq!(status, StatusCode::OK);
}

/// The verification context on EventSourcingDB, with the bridge to the event bus: a request created before the start
/// is not published, one created after it is, through the routes, as `presentation.requested`, and its verified
/// response as `presentation.verified`, with the IDs of the event store before, counted from the first event of the
/// request. The routes serve the context, and `/readyz` shows its projections.
#[tokio::test]
#[serial]
async fn the_application_bridges_the_verification_events_after_its_start() {
    use futures::StreamExt as _;
    use shared_kernel::event_bus::{EventBus as _, EventFilter};

    let database = Database::start().await;
    config_mut().event_store = EventStoreConfig {
        type_: EventStoreType::InMemory,
        connection_string: None,
    };
    config_mut().eventsourcingdb = Some(EventSourcingDbConfig {
        url: database.url().clone(),
        api_token: database.api_token().to_string(),
        source: Some(SOURCE.to_string()),
        start_timeout_ms: None,
    });
    let presentations = || EventFilter {
        sources: vec!["/services/verification".to_string()],
        ..EventFilter::default()
    };
    database
        .client()
        .write_events(
            vec![EventCandidate::builder()
                .source(SOURCE.to_string())
                .subject(bc_verification::subjects::of("before").as_str().to_string())
                .ty("com.impierce.unicore.verification.authorization-request.created".to_string())
                .data(json!({ "authorization_request": {
                    "client_id": "did:example:verifier",
                    "redirect_uri": "https://my-domain.example.org/redirect",
                    "state": "before",
                    "response_type": "id_token",
                    "scope": "openid",
                    "response_mode": "direct_post",
                    "nonce": "example-nonce",
                    "client_metadata": { "subject_syntax_types_supported": ["did:key"] }
                } }))
                .build()],
            vec![],
        )
        .await
        .unwrap();

    let state = state_with_holder_services(Arc::new(Subject::test_subject().await), HolderServices::default().await)
        .await
        .unwrap();
    assert!(
        state.event_bus().history(&presentations(), 100).is_empty(),
        "no event from before the start is published"
    );
    let mut events = state.event_bus().subscribe(presentations());
    state.verify_persisted_events().await;
    let app = router(state);
    let (status, before) = get(&app, "/v0/authorization_requests/before").await;
    assert_eq!(
        (status, &before["authorization_request"]["state"]),
        (StatusCode::OK, &json!("before"))
    );

    let (status, _) = post(&app, "/v0/authorization_requests", json!({ "state": "after" })).await;
    assert_eq!(status, StatusCode::CREATED);
    let (_, after) = get(&app, "/v0/authorization_requests/after").await;
    let request = &after["authorization_request"];
    let id_token = bc_verification::test_utils::Wallet::new()
        .await
        .id_token(
            request["client_id"].as_str().unwrap(),
            request["nonce"].as_str().unwrap(),
        )
        .await;
    let response = app
        .clone()
        .oneshot(
            Request::post("/redirect")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(format!("id_token={id_token}&state=after")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let mut published = Vec::new();
    for _ in 0..2 {
        let event = tokio::time::timeout(Duration::from_secs(10), events.next())
            .await
            .expect("the integration event reaches the event bus")
            .unwrap()
            .unwrap();
        published.push((event.id, event.event_type, event.subject));
    }
    assert_eq!(
        published,
        [
            (
                "authorization_request:after:1".to_string(),
                "com.impierce.unicore.verification.presentation.requested".to_string(),
                Some("after".to_string())
            ),
            (
                "authorization_request:after:4".to_string(),
                "com.impierce.unicore.verification.presentation.verified".to_string(),
                Some("after".to_string())
            ),
        ]
    );

    let (status, _) = get(&app, "/readyz").await;
    assert_eq!(status, StatusCode::OK);
}

/// A key proof of the test holder's EdDSA key of `did:key` for `nonce`.
async fn key_proof(nonce: &str) -> String {
    use oid4vc_core::Subject as _;

    let audience = agent_shared::config::config().public_url.to_string();
    let holder = Arc::new(Subject::test_subject().await);
    let iss = holder
        .identifier("did:key", jsonwebtoken::Algorithm::EdDSA)
        .await
        .unwrap();
    let oid4vci::Proof::Jwt { jwt } = oid4vci::Proof::builder()
        .proof_type(oid4vci::proof::ProofType::Jwt)
        .algorithm(jsonwebtoken::Algorithm::EdDSA)
        .signer(holder)
        .aud(audience)
        .iat(chrono::Utc::now().timestamp())
        .nonce(nonce.to_string())
        .subject_syntax_type("did:key")
        .iss(iss)
        .build()
        .await
        .unwrap();
    jwt
}

/// The integration events of the issuance context, as a subscriber of the event bus sees them: the types, the IDs,
/// the subjects and the payloads of an offer created with a credential and emailed, the credential issued to the
/// holder and revoked, and a reissuance of it with its new offer, published by the bridge of the application. Random
/// values (codes, the IDs the instance generates) are replaced by placeholders.
#[tokio::test]
#[serial]
async fn the_application_publishes_the_issuance_integration_events() {
    use futures::StreamExt as _;
    use shared_kernel::event_bus::{EventBus as _, EventFilter};

    let database = Database::start().await;
    config_mut().event_store = EventStoreConfig {
        type_: EventStoreType::InMemory,
        connection_string: None,
    };
    config_mut().eventsourcingdb = Some(EventSourcingDbConfig {
        url: database.url().clone(),
        api_token: database.api_token().to_string(),
        source: Some(SOURCE.to_string()),
        start_timeout_ms: None,
    });
    let state = state_with_holder_services(Arc::new(Subject::test_subject().await), HolderServices::default().await)
        .await
        .unwrap();
    let mut events = state.event_bus().subscribe(EventFilter {
        sources: vec!["/services/issuance".to_string()],
        ..EventFilter::default()
    });
    state.verify_persisted_events().await;
    let issuance = &state.api.issuance_state.as_ref().unwrap().issuance;
    let watched: Vec<&str> = issuance
        .supervision()
        .runs()
        .iter()
        .chain(state.issuance_tasks.supervision().runs())
        .chain(state.library_tasks.supervision().runs())
        .filter_map(|run| run.name())
        .collect();
    for name in [
        "issuance-public-offers",
        "issuance-reissuances",
        "issuance-status-lists",
        "issuance-credentials",
        "issuance-offers",
        "issuance-server-configs",
        "issuance-template-reaction",
        "event-bus-issuance-offer-bridge",
        "event-bus-issuance-credential-bridge",
        "event-bus-issuance-reissuance-bridge",
    ] {
        assert!(watched.contains(&name), "`/readyz` watches {name}: {watched:?}");
    }
    let app = router(state);

    let (status, template) = post(
        &app,
        "/v0/create-new-template",
        json!({
            "title": "SD-JWT Template",
            "display": { "name": "SD-JWT Credential" },
            "dataModel": "w3c_vc_data_model_v2-0",
            "holderType": "individual",
            "status": "published",
            "visibility": "private",
            "type": ["VerifiableCredential"],
            "schema": {
                "type": "object",
                "properties": { "first_name": { "type": "string" } },
                "required": ["first_name"]
            },
            "holderAuthorization": { "pre_authorized": true }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{template}");
    let template_id = template["id"].as_str().unwrap().to_string();

    let response = app
        .clone()
        .oneshot(
            Request::post("/v0/credentials")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "templateId": template_id,
                        "offerId": "offer-1",
                        "credential": { "credentialSubject": { "first_name": "Ferris" } }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    if response.status() != StatusCode::CREATED {
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        panic!("{}", String::from_utf8_lossy(&body));
    }
    let credential_id = response.headers()["location"]
        .to_str()
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();
    let response = app
        .clone()
        .oneshot(
            Request::post("/v0/offers")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "offerId": "offer-1", "templateIds": [template_id] }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let credential_offer = String::from_utf8(
        axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    let oid4vci::credential_offer::CredentialOffer::CredentialOffer(parameters) =
        <oid4vci::credential_offer::CredentialOffer as std::str::FromStr>::from_str(&credential_offer).unwrap()
    else {
        panic!("an offer by value");
    };
    let code = parameters
        .grants
        .unwrap()
        .pre_authorized_code
        .unwrap()
        .pre_authorized_code;
    let (status, _) = post(
        &app,
        "/v0/offers/send-offer-to-individual",
        json!({ "offerId": "offer-1", "recipientEmail": "holder@example.org" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, token) = send(
        &app,
        Request::post("/auth/token")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Apre-authorized_code&pre-authorized_code={}",
                url::form_urlencoded::byte_serialize(code.as_bytes()).collect::<String>()
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{token}");
    let (_, nonce) = post(&app, "/openid4vci/nonce", json!({})).await;
    let proof = key_proof(nonce["c_nonce"].as_str().unwrap()).await;
    let (status, issued) = send(
        &app,
        Request::post("/openid4vci/credential")
            .header("content-type", "application/json")
            .header(
                "authorization",
                format!("Bearer {}", token["access_token"].as_str().unwrap()),
            )
            .body(Body::from(
                json!({ "credential_configuration_id": template_id, "proofs": { "jwt": [proof] } }).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{issued}");

    let (status, _) = send(
        &app,
        Request::patch(format!("/v0/credentials/{credential_id}"))
            .header("content-type", "application/json")
            .body(Body::from(json!({ "credentialStatus": 1 }).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, reissued) = post(
        &app,
        "/v0/reissue-credential",
        json!({
            "originalCredentialId": credential_id,
            "credentialConfigurationId": template_id,
            "credential": { "credentialSubject": { "first_name": "Ferris" } },
            "reason": "Name changed",
            "triggerType": "manual",
            "triggeredBy": "example-operator"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{reissued}");
    let reissuance_id = reissued["id"].as_str().unwrap().to_string();
    let new_credential_id = reissued["newCredentialId"].as_str().unwrap().to_string();
    let new_offer_id = reissued["offerId"].as_str().unwrap().to_string();

    let mut published = Vec::new();
    for _ in 0..7 {
        let event = tokio::time::timeout(Duration::from_secs(10), events.next())
            .await
            .expect("the integration event reaches the event bus")
            .unwrap()
            .unwrap();
        let shown = serde_json::to_string(&event)
            .unwrap()
            .replace(&credential_id, "<credential ID>")
            .replace(&new_credential_id, "<new credential ID>")
            .replace(&new_offer_id, "<new offer ID>")
            .replace(&reissuance_id, "<reissuance ID>")
            .replace(&template_id, "<template ID>");
        let mut shown: Value = serde_json::from_str(&shown).unwrap();
        let object = shown.as_object_mut().unwrap();
        assert!(object.remove("time").is_some_and(|time| time.is_string()), "{event:?}");
        if let Some(data) = object.get_mut("data").and_then(Value::as_object_mut) {
            for (member, placeholder) in [
                ("pre_authorized_code", "<pre-authorized code>"),
                ("form_url_encoded_credential_offer", "<credential offer>"),
            ] {
                if let Some(value) = data.get_mut(member) {
                    assert!(value.is_string(), "{member}");
                    *value = json!(placeholder);
                }
            }
        }
        published.push(shown);
    }
    published.sort_by_key(|event| event["id"].as_str().unwrap().to_string());
    let (status, _) = get(&app, "/readyz").await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the projections and the bridge of issuance are ready"
    );
    let event = |id: &str, ty: &str, subject: &str, data: Value| {
        json!({
            "specversion": "1.0",
            "id": id,
            "type": ty,
            "source": "/services/issuance",
            "subject": subject,
            "datacontenttype": "application/json",
            // `agent_issuance` added the caller, `callertype` `anonymous`; the bridge publishes none
            // (`model/issuance/BEHAVIOUR-CHANGES.md`, S-B-26).
            "data": data
        })
    };
    assert_eq!(
        published,
        [
            event(
                "credential:<credential ID>:2",
                "com.impierce.unicore.issuance.credential.issued",
                "<credential ID>",
                json!({ "credential_id": "<credential ID>", "status": "issued" })
            ),
            event(
                "credential:<credential ID>:3",
                "com.impierce.unicore.issuance.credential.revoked",
                "<credential ID>",
                json!({ "credential_id": "<credential ID>" })
            ),
            event(
                "offer:<new offer ID>:1",
                "com.impierce.unicore.issuance.credential.offered",
                "<new offer ID>",
                json!({
                    "offer_id": "<new offer ID>",
                    "credential_configuration_ids": ["<template ID>"],
                    "pre_authorized_code": "<pre-authorized code>"
                })
            ),
            event(
                "offer:offer-1:1",
                "com.impierce.unicore.issuance.credential.offered",
                "offer-1",
                json!({
                    "offer_id": "offer-1",
                    "credential_configuration_ids": ["<template ID>"],
                    "pre_authorized_code": "<pre-authorized code>"
                })
            ),
            event(
                "offer:offer-1:5",
                "com.impierce.unicore.issuance.offer.email_sent",
                "offer-1",
                json!({
                    "offer_id": "offer-1",
                    "recipient_email": "holder@example.org",
                    "form_url_encoded_credential_offer": "<credential offer>",
                    "offer_link": "https://my-domain.example.org/public/offers/offer-1"
                })
            ),
            event(
                "offer:offer-1:6",
                "com.impierce.unicore.issuance.credential.request_verified",
                "offer-1",
                json!({ "offer_id": "offer-1", "subject_id": "did:key:z6MkgE84NCMpMeAx9jK9cf5W4G8gcZ9xuwJvG1e7wNk8KCgt" })
            ),
            event(
                "reissuance:<reissuance ID>:1",
                "com.impierce.unicore.issuance.credential.reissued",
                "<reissuance ID>",
                json!({
                    "reissuance_id": "<reissuance ID>",
                    "original_credential_id": "<credential ID>",
                    "new_credential_id": "<new credential ID>",
                    "offer_id": "<new offer ID>"
                })
            ),
        ]
    );
}
