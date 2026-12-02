//! The read-model scenarios of the model of the verification context (`model/verification`), answered through the
//! routes on `bc-verification`: the `given` events of each scenario are written to an `EventSourcingDB` of its own, the
//! events after a `created` on the subject of the request its `state` names, and the context starts on it.

use agent_api_http::v0::verification::{router, VerificationState};
use agent_secret_manager::service::Service as _;
use architecturekit::eventsourcingdb::EventCandidate;
use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use bc_verification::event_types;
use bc_verification::facade::{Settings, Verification};
use bc_verification::relying_party::ServicesRelyingParty;
use bc_verification::services::VerificationServices;
use bc_verification::subjects;
use bc_verification::test_database::Database;
use model_conformance::{run_read_model_features, Fixtures, Message, Model, ReadModelAdapter, ScopedMessage};
use serde_json::Value;
use std::sync::Arc;
use tower::ServiceExt as _;

const VERIFICATION: &str = "verification";
const SOURCE: &str = "https://unicore.test";

/// The value of the string parameter `name` of `query`, percent-encoded for a path.
fn path_parameter(query: &Message, name: &str) -> Result<String, String> {
    query.data[name]
        .as_str()
        .map(|value| url::form_urlencoded::byte_serialize(value.as_bytes()).collect::<String>())
        .ok_or_else(|| format!("query `{}` without the parameter `{name}`", query.name))
}

struct HttpAdapter;

impl ReadModelAdapter for HttpAdapter {
    async fn query(&self, given: Vec<ScopedMessage>, query: Message) -> Result<Value, String> {
        let database = Database::start().await;
        let client = database.client();
        let mut current: Option<String> = None;
        for ScopedMessage { aggregate, event, .. } in given {
            let aggregate = aggregate.ok_or_else(|| format!("event `{}` names no aggregate", event.name))?;
            if event.name == "created" {
                current = event.data["authorization_request"]["state"]
                    .as_str()
                    .map(ToString::to_string);
            }
            let state = current
                .clone()
                .ok_or_else(|| format!("event `{}` before any `created`", event.name))?;
            let candidate = EventCandidate::builder()
                .source(SOURCE)
                .subject(subjects::of(&state).as_str().to_string())
                .ty(event_types::of(&aggregate, &event.name))
                .data(event.data.clone())
                .build();
            client
                .write_events(vec![candidate], vec![])
                .await
                .map_err(|error| error.to_string())?;
        }
        let verification = Verification::start(
            client,
            SOURCE,
            Settings {
                relying_party: Arc::new(ServicesRelyingParty(VerificationServices::default().await)),
            },
        )
        .await
        .map_err(|error| error.to_string())?;
        let path = match query.name.as_str() {
            "get-authorization-request" => format!(
                "/v0/authorization_requests/{}",
                path_parameter(&query, "authorization_request_id")?
            ),
            "list-authorization-requests" => "/v0/authorization_requests".to_string(),
            "get-request-object" => format!("/request/{}", path_parameter(&query, "request_id")?),
            other => return Err(format!("no query `{other}`")),
        };
        let response = router(Arc::new(VerificationState::new(Arc::new(verification))))
            .oneshot(
                Request::get(&path)
                    .body(Body::empty())
                    .map_err(|error| error.to_string())?,
            )
            .await
            .map_err(|error| error.to_string())?;
        let status = response.status();
        let jwt = response
            .headers()
            .get(header::CONTENT_TYPE)
            .is_some_and(|content_type| content_type == "application/oauth-authz-req+jwt");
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
}

#[tokio::test]
async fn authorization_requests_answer_as_modelled_through_the_http_api() {
    run_read_model_features(
        &Model::load().unwrap(),
        VERIFICATION,
        "authorization-requests",
        &Fixtures::new(),
        &[],
        &HttpAdapter,
    )
    .await
    .assert_conforms();
}
