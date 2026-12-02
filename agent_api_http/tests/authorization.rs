//! The read-model scenarios of the model of the authorization context (`model/authorization`), answered on
//! `bc-authorization`: the `given` events of each scenario are written to an `EventSourcingDB` of its own, on the
//! subject of the ID their data carry, and the context starts on it. The consent page is a request to `GET
//! /auth/consent`: its `400` is answered with the error body; its `200`, an HTML page, with the data the facade gives
//! the page. The queries by ID have no route; they are answered by the facade, as the routes' use cases read them.

use agent_api_http::v0::authorization::{router, AuthorizationState};
use architecturekit::eventsourcingdb::EventCandidate;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use bc_authorization::event_types;
use bc_authorization::facade::{Authorization, Settings};
use bc_authorization::subjects::{self, Aggregate};
use bc_authorization::test_database::Database;
use bc_authorization::test_utils::{FakeOffers, FakeSigner, FakeVerifier, ManualClock};
use bc_authorization::values::ConsentPageViewModel;
use model_conformance::{run_read_model_features, Fixtures, Message, Model, ReadModelAdapter, ScopedMessage};
use serde_json::Value;
use std::sync::Arc;
use tower::ServiceExt as _;

const AUTHORIZATION: &str = "authorization";
const SOURCE: &str = "https://unicore.test";

/// The aggregate of the model and the field of its events that carries the ID.
fn aggregate_of(name: &str) -> Result<(Aggregate, &'static str), String> {
    match name {
        "client" => Ok((Aggregate::Client, "client_id")),
        "oauth2-authorization-request" => {
            Ok((Aggregate::OAuth2AuthorizationRequest, "oauth2_authorization_request_id"))
        }
        "authorization-code" => Ok((Aggregate::AuthorizationCode, "authorization_code_id")),
        "access-token" => Ok((Aggregate::AccessToken, "access_token_id")),
        other => Err(format!("no aggregate `{other}`")),
    }
}

fn parameter(query: &Message, name: &str) -> Result<String, String> {
    query.data[name]
        .as_str()
        .map(ToString::to_string)
        .ok_or_else(|| format!("query `{}` without the parameter `{name}`", query.name))
}

fn to_json(value: impl serde::Serialize) -> Result<Value, String> {
    serde_json::to_value(value).map_err(|error| error.to_string())
}

/// Checks that `html` shows what the consent page shows of `page`: the client ID, each credential configuration of
/// the authorization details or, without them, that the client asks for access to the data, and the client ID and
/// request URI the form sends back. The page does not show `client_name`.
fn shows(html: &str, page: &ConsentPageViewModel) -> Result<(), String> {
    let mut expected = vec![
        format!("<strong>{}</strong>", page.client_id),
        format!(r#"name="client_id" value="{}""#, page.client_id),
        format!(r#"name="request_uri" value="{}""#, page.request_uri),
    ];
    match &page.authorization_details {
        Some(details) => {
            expected.push("Credentials to be Shared".to_string());
            expected.extend(
                details
                    .iter()
                    .map(|detail| format!("<strong>{}</strong>", detail.credential_configuration_id)),
            );
        }
        None => expected.push("is requesting access to your data.".to_string()),
    }
    match expected.iter().find(|shown| !html.contains(shown.as_str())) {
        Some(missing) => Err(format!("the page does not show `{missing}`")),
        None => Ok(()),
    }
}

struct HttpAdapter;

impl ReadModelAdapter for HttpAdapter {
    async fn query(&self, given: Vec<ScopedMessage>, query: Message) -> Result<Value, String> {
        let database = Database::start().await;
        let client = database.client();
        for scoped in given {
            let name = scoped
                .aggregate
                .ok_or_else(|| format!("event `{}` names no aggregate", scoped.event.name))?;
            let (aggregate, id_field) = aggregate_of(&name)?;
            let id = scoped.event.data[id_field]
                .as_str()
                .ok_or_else(|| format!("event `{}` without `{id_field}`", scoped.event.name))?;
            let candidate = EventCandidate::builder()
                .source(SOURCE)
                .subject(subjects::of(aggregate, id).as_str().to_string())
                .ty(event_types::of(&name, &scoped.event.name))
                .data(scoped.event.data.clone())
                .build();
            client
                .write_events(vec![candidate], vec![])
                .await
                .map_err(|error| error.to_string())?;
        }
        let authorization = Arc::new(
            Authorization::start(
                client,
                SOURCE,
                Settings {
                    presentations: Arc::new(FakeVerifier::default()),
                    offers: Arc::new(FakeOffers::default()),
                    signer: Arc::new(FakeSigner::default()),
                    clock: ManualClock::default().clock(),
                },
            )
            .await
            .map_err(|error| error.to_string())?,
        );
        match query.name.as_str() {
            "get-client-by-id" => to_json(authorization.client(&parameter(&query, "client_id")?).await),
            "get-oauth2-authorization-request-by-id" => to_json(
                authorization
                    .request(&parameter(&query, "oauth2_authorization_request_id")?)
                    .await,
            ),
            "get-authorization-code-by-id" => {
                to_json(authorization.code(&parameter(&query, "authorization_code_id")?).await)
            }
            "get-access-token-by-id" => {
                to_json(authorization.access_token(&parameter(&query, "access_token_id")?).await)
            }
            "get-consent-page" => {
                let request_uri = parameter(&query, "request_uri")?;
                let path = format!(
                    "/auth/consent?request_uri={}",
                    url::form_urlencoded::byte_serialize(request_uri.as_bytes()).collect::<String>()
                );
                let response = router(Arc::new(AuthorizationState::new(Arc::clone(&authorization))))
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
                        let html = String::from_utf8_lossy(&body);
                        let page = authorization
                            .consent_page(&request_uri)
                            .await
                            .map_err(|error| error.to_string())?;
                        shows(&html, &page)?;
                        to_json(page)
                    }
                    StatusCode::BAD_REQUEST => serde_json::from_slice(&body).map_err(|error| error.to_string()),
                    other => Err(format!(
                        "`GET {path}` answered {other}: {}",
                        String::from_utf8_lossy(&body)
                    )),
                }
            }
            other => Err(format!("no query `{other}`")),
        }
    }
}

async fn answers_as_modelled(read_model: &str) {
    run_read_model_features(
        &Model::load().unwrap(),
        AUTHORIZATION,
        read_model,
        &Fixtures::new(),
        &[],
        &HttpAdapter,
    )
    .await
    .assert_conforms();
}

#[tokio::test]
async fn clients_answer_as_modelled_through_the_context() {
    answers_as_modelled("clients").await;
}

#[tokio::test]
async fn oauth2_authorization_requests_answer_as_modelled_through_the_http_api() {
    answers_as_modelled("oauth2-authorization-requests").await;
}

#[tokio::test]
async fn authorization_codes_answer_as_modelled_through_the_context() {
    answers_as_modelled("authorization-codes").await;
}

#[tokio::test]
async fn access_tokens_answer_as_modelled_through_the_context() {
    answers_as_modelled("access-tokens").await;
}
