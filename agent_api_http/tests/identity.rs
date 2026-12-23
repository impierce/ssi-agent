//! The read-model scenarios of the model of the identity context (`model/identity`), answered through the HTTP API on
//! `bc-identity`: the `given` events of each scenario are written to an `EventSourcingDB` of its own, the context
//! starts on it, and the query is a request to its route. An answer `404` is `null`. `get-verification-method-of-key`
//! has no route; it is answered by the facade, as the key management context asks it.
//!
//! The profile's events carry no ID and are written to `/identity/profile`; the events of the other aggregates to the
//! subject of the ID their data carry.

use agent_api_http::v0::identity::{document_keys_router, router, well_known_router, IdentityState};
use architecturekit::eventsourcingdb::EventCandidate;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use bc_identity::configuration::SubjectSigningCache;
use bc_identity::event_types;
use bc_identity::facade::{Identity, Settings};
use bc_identity::key_source::{KeySource, NoKeys};
use bc_identity::services::IdentityServices;
use bc_identity::test_database::Database;
use bc_identity::test_fakes::{unsigned_credential, HolderPresentations, HOLDER_PRESENTATION, ORIGINS};
use model_conformance::{run_read_model_features, Fixtures, Message, Model, ReadModelAdapter, ScopedMessage};
use serde_json::Value;
use std::sync::Arc;
use tower::ServiceExt as _;

const IDENTITY: &str = "identity";
const SOURCE: &str = "https://unicore.test";

struct HttpAdapter;

/// The subject an event of `aggregate` is written to.
fn subject(aggregate: &str, event: &Message) -> Result<String, String> {
    let id_field = match aggregate {
        "profile" => return Ok("/identity/profile".to_string()),
        "connection" => "connection_id",
        "document" => "document_id",
        "service" => "service_id",
        other => {
            return Err(format!(
                "event `{}` of `{other}` is no event of this context",
                event.name
            ))
        }
    };
    let id = event.data[id_field]
        .as_str()
        .ok_or_else(|| format!("event `{}` has no `{id_field}`", event.name))?;
    Ok(format!("/identity/{aggregate}/{id}"))
}

/// The value of the string parameter `name` of `query`.
fn parameter(query: &Message, name: &str) -> Result<String, String> {
    query.data[name]
        .as_str()
        .map(ToString::to_string)
        .ok_or_else(|| format!("query `{}` without the parameter `{name}`", query.name))
}

impl ReadModelAdapter for HttpAdapter {
    async fn query(&self, given: Vec<ScopedMessage>, query: Message) -> Result<Value, String> {
        let database = Database::start().await;
        let client = database.client();
        for scoped in given {
            let aggregate = scoped
                .aggregate
                .ok_or_else(|| format!("event `{}` names no aggregate", scoped.event.name))?;
            let candidate = EventCandidate::builder()
                .source(SOURCE)
                .subject(subject(&aggregate, &scoped.event)?)
                .ty(event_types::of(&aggregate, &scoped.event.name))
                .data(scoped.event.data)
                .build();
            client
                .write_events(vec![candidate], vec![])
                .await
                .map_err(|error| error.to_string())?;
        }

        let defaults = IdentityServices::default();
        let services = Arc::new(IdentityServices {
            subject: Arc::clone(&defaults.subject),
            public_url: defaults.public_url.clone(),
            linkage_clock: Arc::clone(&defaults.linkage_clock),
            cname_resolver: Arc::clone(&defaults.cname_resolver),
            client: defaults.client.clone(),
            allow_local_network_outbound: defaults.allow_local_network_outbound,
            linked_verifiable_presentations: Arc::new(HolderPresentations),
        });
        let settings = Settings {
            signing_cache: Arc::new(SubjectSigningCache(Arc::clone(&services.subject))),
            ..Settings::isolated(services)
        };
        let identity = Arc::new(
            Identity::start(client, SOURCE, settings)
                .await
                .map_err(|error| error.to_string())?,
        );
        let state = Arc::new(IdentityState::new(Arc::clone(&identity)));
        let routes = || router(Arc::clone(&state));
        match query.name.as_str() {
            "get-profile" => get(routes(), "/v0/profile").await,
            "get-all-documents" => {
                let filter = match query.data.get("did_method").and_then(Value::as_str) {
                    Some(did_method) => format!("?did_method={did_method}"),
                    None => String::new(),
                };
                get(routes(), &format!("/v0/documents{filter}")).await
            }
            "get-document-by-id" => {
                let document_id = parameter(&query, "document_id")?;
                get(routes(), &format!("/v0/documents/{document_id}")).await
            }
            "get-did-web-document" => get(well_known_router(Arc::clone(&state)), "/.well-known/did.json").await,
            "get-signing-keys" => {
                identity.load_signing_keys(&NoKeys).await;
                let keys: Arc<dyn KeySource> = Arc::new(NoKeys);
                get(document_keys_router((Arc::clone(&state), keys)), "/v0/get-signing-keys").await
            }
            "get-verification-method-of-key" => {
                let method = identity
                    .verification_method_of_key(&parameter(&query, "key_id")?)
                    .await
                    .map_err(|error| error.to_string())?;
                serde_json::to_value(method).map_err(|error| error.to_string())
            }
            "get-all-connections" => {
                let mut filters = url::form_urlencoded::Serializer::new(String::new());
                for name in ["url", "did"] {
                    if let Some(value) = query.data.get(name).and_then(Value::as_str) {
                        filters.append_pair(name, value);
                    }
                }
                get(routes(), &format!("/v0/connections?{}", filters.finish())).await
            }
            "get-connection-by-id" => {
                let connection_id = parameter(&query, "connection_id")?;
                get(routes(), &format!("/v0/connections/{connection_id}")).await
            }
            "list-identity-services" => get(routes(), "/v0/services").await,
            "get-identity-service" => {
                let service_id = parameter(&query, "service_id")?;
                get(routes(), &format!("/v0/services/{service_id}")).await
            }
            "get-did-configuration" => {
                get(
                    well_known_router(Arc::clone(&state)),
                    "/.well-known/did-configuration.json",
                )
                .await
            }
            "get-linked-verifiable-presentation" => {
                let presentation_id = parameter(&query, "presentation_id")?;
                get(routes(), &format!("/linked-verifiable-presentations/{presentation_id}")).await
            }
            other => Err(format!("no query `{other}`")),
        }
    }
}

/// The answer of `router` to `GET path`: the JSON of the body, or the body as a string for `application/jwt`; `404`
/// is `null`.
async fn get(router: axum::Router, path: &str) -> Result<Value, String> {
    let response = router
        .oneshot(
            Request::get(path)
                .body(Body::empty())
                .map_err(|error| error.to_string())?,
        )
        .await
        .map_err(|error| error.to_string())?;
    let status = response.status();
    let jwt = response
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .is_some_and(|content_type| content_type == "application/jwt");
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .map_err(|error| error.to_string())?;
    match status {
        StatusCode::OK if jwt => Ok(Value::String(String::from_utf8_lossy(&body).into_owned())),
        StatusCode::OK => serde_json::from_slice(&body).map_err(|error| error.to_string()),
        StatusCode::NOT_FOUND => Ok(Value::Null),
        other => Err(format!(
            "`GET {path}` answered {other}: {}",
            String::from_utf8_lossy(&body)
        )),
    }
}

async fn read_model_answers_as_modelled(read_model: &str, fixtures: &Fixtures) {
    run_read_model_features(
        &Model::load().unwrap(),
        IDENTITY,
        read_model,
        fixtures,
        &[],
        &HttpAdapter,
    )
    .await
    .assert_conforms();
}

#[tokio::test]
async fn profiles_answer_as_modelled_through_the_http_api() {
    read_model_answers_as_modelled("profiles", &Fixtures::new()).await;
}

#[tokio::test]
async fn connections_answer_as_modelled_through_the_http_api() {
    read_model_answers_as_modelled("connections", &Fixtures::new()).await;
}

#[tokio::test]
async fn services_answer_as_modelled_through_the_http_api() {
    let epoch = chrono::DateTime::UNIX_EPOCH;
    let year = chrono::TimeDelta::days(365);
    let mut fixtures = Fixtures::new().value("<signed presentation of presentation-1>", HOLDER_PRESENTATION);
    for origin in ORIGINS {
        fixtures = fixtures.value(
            &format!("<unsigned credential for {origin}>"),
            unsigned_credential(origin, epoch, epoch + year),
        );
    }
    read_model_answers_as_modelled("services", &fixtures).await;
}

#[tokio::test]
#[serial_test::serial]
async fn documents_answer_as_modelled_through_the_http_api() {
    read_model_answers_as_modelled("documents", &Fixtures::new()).await;
}
