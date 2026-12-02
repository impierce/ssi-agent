//! The read-model scenarios of the model of the key management context (`model/key-management`), answered through the
//! HTTP API on `bc-key-management`: the `given` events of each scenario are written to an `EventSourcingDB` of its own,
//! the context starts on it under the profile of the feature, and the query is a request to its route. `get-key-by-id`
//! has no route; it is answered by the facade, as the context reads it. A missing key (`404`) is `null`.
//!
//! The given events carry no key ID: `created` and `adopted` each begin a new key, `key-1`, `key-2`, ... in the order
//! given, and `deleted` ends the key begun last.

use agent_api_http::v0::kms::KmsState;
use architecturekit::eventsourcingdb::EventCandidate;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use bc_key_management::event_types;
use bc_key_management::facade::{KeyManagement, Settings};
use bc_key_management::test_database::Database;
use bc_key_management::usage::Unused;
use bc_key_management::values::KeyProviderAdapters;
use model_conformance::{run_read_model_features, Fixtures, Message, Model, ReadModelAdapter, ScopedMessage};
use serde_json::Value;
use std::sync::Arc;
use tower::ServiceExt as _;

const KEY_MANAGEMENT: &str = "key-management";
const SOURCE: &str = "https://unicore.test";

/// The features of the read model `key-providers`, by name, with whether they are run under the `development` profile.
const KEY_PROVIDERS_READ_MODEL_FEATURES: [(&str, bool); 2] = [
    ("key-providers-read-model", false),
    ("key-providers-read-model-in-development", true),
];

struct HttpAdapter {
    development: bool,
}

impl ReadModelAdapter for HttpAdapter {
    async fn query(&self, given: Vec<ScopedMessage>, query: Message) -> Result<Value, String> {
        let database = Database::start().await;
        let client = database.client();
        let mut keys = 0;
        for scoped in given {
            let aggregate = scoped
                .aggregate
                .ok_or_else(|| format!("event `{}` names no aggregate", scoped.event.name))?;
            let subject = if aggregate == "key" {
                if scoped.event.name != "deleted" {
                    keys += 1;
                }
                format!("/key-management/key/key-{keys}")
            } else {
                "/key-management/key-providers".to_string()
            };
            let candidate = EventCandidate::builder()
                .source(SOURCE)
                .subject(subject)
                .ty(event_types::of(&aggregate, &scoped.event.name))
                .data(scoped.event.data)
                .build();
            client
                .write_events(vec![candidate], vec![])
                .await
                .map_err(|error| error.to_string())?;
        }

        let key_management = KeyManagement::start(
            client,
            SOURCE,
            Settings {
                development_providers_allowed: self.development,
                adapters: KeyProviderAdapters::default(),
                key_usage: Arc::new(Unused),
            },
        )
        .await
        .map_err(|error| error.to_string())?;
        let path = match query.name.as_str() {
            "get-all-key-providers" => "/v0/get-all-key-providers",
            "get-all-keys" => "/v0/get-all-keys",
            "get-key-by-id" => {
                let id = query.data["id"]
                    .as_str()
                    .ok_or_else(|| "query `get-key-by-id` without the parameter `id`".to_string())?;
                return serde_json::to_value(key_management.key(id).await).map_err(|error| error.to_string());
            }
            other => return Err(format!("no query `{other}`")),
        };
        let router = agent_api_http::v0::kms::router(Arc::new(KmsState::new(Arc::new(key_management))));
        let response = router
            .oneshot(
                Request::get(path)
                    .body(Body::empty())
                    .map_err(|error| error.to_string())?,
            )
            .await
            .map_err(|error| error.to_string())?;
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .map_err(|error| error.to_string())?;
        match status {
            StatusCode::OK => serde_json::from_slice(&body).map_err(|error| error.to_string()),
            StatusCode::NOT_FOUND => Ok(Value::Null),
            other => Err(format!(
                "`GET {path}` answered {other}: {}",
                String::from_utf8_lossy(&body)
            )),
        }
    }
}

/// The model with only the feature `feature` among the read-model features of this bounded context.
fn with_only_feature(feature: &str) -> Model {
    let mut model = Model::load().unwrap();
    model.read_model_features.retain(|candidate| {
        candidate.scope.bounded_context.as_deref() != Some(KEY_MANAGEMENT) || candidate.name == feature
    });
    model
}

#[tokio::test]
async fn key_providers_answer_as_modelled_through_the_http_api() {
    for (feature, development) in KEY_PROVIDERS_READ_MODEL_FEATURES {
        run_read_model_features(
            &with_only_feature(feature),
            KEY_MANAGEMENT,
            "key-providers",
            &Fixtures::new(),
            &[],
            &HttpAdapter { development },
        )
        .await
        .assert_conforms();
    }
}

#[tokio::test]
async fn keys_answer_as_modelled_through_the_http_api() {
    run_read_model_features(
        &Model::load().unwrap(),
        KEY_MANAGEMENT,
        "keys",
        &Fixtures::new(),
        &[],
        &HttpAdapter { development: false },
    )
    .await
    .assert_conforms();
}
