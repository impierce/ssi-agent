//! The read-model scenarios of the model of the library context (`model/library`), answered through the HTTP API on
//! `bc-library`: the `given` events of each scenario are written to an `EventSourcingDB` of its own, the library
//! context starts on it, and the query is a request to its route. A missing template or catalog (`404`) is `null`.
//!
//! The features give the n-th event the time 2024-01-01 plus n - 1 days; the database gives it the time it stored it
//! at. The answer has each stored time replaced by the time the features give its event, in the form the route writes
//! times in, so that a time and the order by time compare.

use agent_api_http::v0::library::LibraryState;
use architecturekit::eventsourcingdb::EventCandidate;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use bc_library::event_types;
use bc_library::facade::Library;
use bc_library::test_database::Database;
use chrono::{DateTime, Days, Utc};
use model_conformance::{run_read_model_features, Fixtures, Message, Model, ReadModelAdapter, ScopedMessage};
use serde_json::Value;
use std::sync::Arc;
use tower::ServiceExt as _;

const LIBRARY: &str = "library";
const SOURCE: &str = "https://unicore.test";

/// The time at which the n-th event of the `given` of a read-model scenario, counting from 1, was stored, as the
/// features of the read models say.
fn time_of_event(n: usize) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2024-01-01T00:00:00Z").unwrap().to_utc() + Days::new(u64::try_from(n - 1).unwrap())
}

/// The forms a route writes a time in: `modifiedAt` of a template (RFC 3339), `modified_at` of a catalog (as `serde`
/// writes it).
fn forms(time: DateTime<Utc>) -> [String; 2] {
    [
        time.to_rfc3339(),
        serde_json::to_value(time).unwrap().as_str().unwrap().to_string(),
    ]
}

/// Replaces in `value` every string that is a stored time by the time the features give its event.
fn replace_times(value: &mut Value, times: &[(String, String)]) {
    match value {
        Value::String(text) => {
            if let Some((_, given)) = times.iter().find(|(stored, _)| stored == text) {
                given.clone_into(text);
            }
        }
        Value::Array(items) => items.iter_mut().for_each(|item| replace_times(item, times)),
        Value::Object(members) => members.values_mut().for_each(|member| replace_times(member, times)),
        _ => {}
    }
}

struct HttpAdapter;

impl ReadModelAdapter for HttpAdapter {
    async fn query(&self, given: Vec<ScopedMessage>, query: Message) -> Result<Value, String> {
        let database = Database::start().await;
        let client = database.client();
        let mut times = Vec::new();
        for (index, scoped) in given.into_iter().enumerate() {
            let aggregate = scoped
                .aggregate
                .ok_or_else(|| format!("event `{}` names no aggregate", scoped.event.name))?;
            let id_field = if aggregate == "template" { "template_id" } else { "id" };
            let id = scoped.event.data[id_field]
                .as_str()
                .ok_or_else(|| format!("event `{}` has no `{id_field}`", scoped.event.name))?
                .to_string();
            let candidate = EventCandidate::builder()
                .source(SOURCE)
                .subject(format!("/library/{aggregate}/{id}"))
                .ty(event_types::of(&aggregate, &scoped.event.name))
                .data(scoped.event.data)
                .build();
            let written = client
                .write_events(vec![candidate], vec![])
                .await
                .map_err(|error| error.to_string())?;
            let stored = *written[0].time();
            for (stored, given) in forms(stored).into_iter().zip(forms(time_of_event(index + 1))) {
                times.push((stored, given));
            }
        }

        let library = Library::start(client, SOURCE)
            .await
            .map_err(|error| error.to_string())?;
        let state = Arc::new(LibraryState::new(Arc::new(library)));
        let parameter = |name: &str| {
            query.data[name]
                .as_str()
                .map(ToString::to_string)
                .ok_or_else(|| format!("query `{}` without the parameter `{name}`", query.name))
        };
        let path = match query.name.as_str() {
            "get-template-by-id" => format!("/v0/get-template-by-id/{}", parameter("id")?),
            "get-all-templates" => "/v0/list-all-templates".to_string(),
            "get-public-templates" => "/public/templates".to_string(),
            "get-catalog-by-id" => format!("/v0/get-catalog-by-id/{}", parameter("catalog_id")?),
            "get-all-catalogs" => "/v0/get-all-catalogs".to_string(),
            other => return Err(format!("no query `{other}`")),
        };
        let router =
            agent_api_http::v0::library::router(Arc::clone(&state)).merge(agent_api_http::public::router(Some(state)));
        let response = router
            .oneshot(
                Request::get(&path)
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
            StatusCode::OK => {
                let mut answer: Value = serde_json::from_slice(&body).map_err(|error| error.to_string())?;
                replace_times(&mut answer, &times);
                Ok(answer)
            }
            StatusCode::NOT_FOUND => Ok(Value::Null),
            other => Err(format!(
                "`GET {path}` answered {other}: {}",
                String::from_utf8_lossy(&body)
            )),
        }
    }
}

async fn read_model_answers_as_modelled(read_model: &str) {
    run_read_model_features(
        &Model::load().unwrap(),
        LIBRARY,
        read_model,
        &Fixtures::new(),
        &[],
        &HttpAdapter,
    )
    .await
    .assert_conforms();
}

#[tokio::test]
async fn catalogs_answer_as_modelled_through_the_http_api() {
    read_model_answers_as_modelled("catalogs").await;
}

#[tokio::test]
async fn templates_answer_as_modelled_through_the_http_api() {
    read_model_answers_as_modelled("templates").await;
}
