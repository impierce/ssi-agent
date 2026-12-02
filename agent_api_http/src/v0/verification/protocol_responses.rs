//! The responses of the protocol routes of the verification context, `GET /request/<request_id>` and `POST /redirect`:
//! their status codes, content types and bodies, pinned case by case, so that a change of the implementation behind
//! the routes keeps them. The requests are created through the management route, as an API client creates them; the
//! wallet is that of the tests of `bc-verification`.

use crate::v0::verification::authorization_requests::tests;
use axum::body::Body;
use axum::http::{self, Request, StatusCode};
use axum::Router;
use bc_verification::test_database::Database;
use bc_verification::test_utils::Wallet;
use serde_json::{json, Value};
use tower::ServiceExt as _;

/// The routes of the verification context, as the application serves them, on a database of their own.
async fn verification_app() -> (Router, Database) {
    let database = Database::start().await;
    (tests::verification_app(&database).await, database)
}

/// The answer to a request: its status, its content type, and its body as JSON, as a string if it is no JSON, `null`
/// if it is empty.
#[derive(Debug, PartialEq)]
struct Answer {
    status: StatusCode,
    content_type: Option<String>,
    body: Value,
}

async fn call(app: &Router, request: Request<Body>) -> Answer {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let content_type = response
        .headers()
        .get(http::header::CONTENT_TYPE)
        .map(|value| value.to_str().unwrap().to_string());
    let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let body = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&body).unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&body).into_owned()))
    };
    Answer {
        status,
        content_type,
        body,
    }
}

async fn redirect(app: &Router, form: &str) -> Answer {
    call(
        app,
        Request::post("/redirect")
            .header(
                http::header::CONTENT_TYPE,
                mime::APPLICATION_WWW_FORM_URLENCODED.as_ref(),
            )
            .body(Body::from(form.to_string()))
            .unwrap(),
    )
    .await
}

async fn request_object(app: &Router, state: &str) -> Answer {
    call(
        app,
        Request::get(format!("/request/{state}")).body(Body::empty()).unwrap(),
    )
    .await
}

/// Creates the request `state` through the management route, an `OpenID4VP` request with a DCQL query for
/// `example-credential`, or a `SIOPv2` request, and answers with the request as the route shows it.
async fn create(app: &Router, state: &str, openid4vp: bool) -> Value {
    let body = json!({
        "state": state,
        "dcql_query": openid4vp.then(|| bc_verification::test_utils::dcql_query(&["example-credential"])),
    });
    let answer = call(
        app,
        Request::post("/v0/authorization_requests")
            .header(http::header::CONTENT_TYPE, mime::APPLICATION_JSON.as_ref())
            .body(Body::from(body.to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(answer.status, StatusCode::CREATED, "{answer:?}");
    let answer = call(
        app,
        Request::get(format!("/v0/authorization_requests/{state}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    answer.body["authorization_request"].clone()
}

fn encode(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

/// The holder's `SIOPv2` response to `request`, form-URL-encoded.
async fn siopv2_form(wallet: &Wallet, request: &Value, state: &str) -> String {
    let client_id = request["client_id"]
        .as_str()
        .unwrap()
        .trim_start_matches("decentralized_identifier:");
    let id_token = wallet.id_token(client_id, request["nonce"].as_str().unwrap()).await;
    format!("id_token={}&state={}", encode(&id_token), encode(state))
}

/// The holder's `OpenID4VP` response to `request` with `nonce`, form-URL-encoded.
async fn oid4vp_form(wallet: &Wallet, request: &Value, nonce: &str, state: &str) -> String {
    let vp_token = wallet.vp_token(nonce, request["client_id"].as_str().unwrap()).await;
    format!("vp_token={}&state={}", encode(&vp_token.to_string()), encode(state))
}

/// The answer without body of a refusal at `/redirect`, as `http_api_problem` writes it.
fn bare(status: StatusCode) -> Answer {
    Answer {
        status,
        content_type: Some("application/problem+json".to_string()),
        body: json!({
            "type": format!("https://httpstatuses.com/{}", status.as_u16()),
            "status": status.as_u16(),
            "title": status.canonical_reason().unwrap(),
        }),
    }
}

fn ok() -> Answer {
    Answer {
        status: StatusCode::OK,
        content_type: None,
        body: Value::Null,
    }
}

/// Checks that `answer` is a request object of the request `state` with `response_type`.
fn assert_request_object(answer: &Answer, state: &str, response_type: &str) {
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(answer.content_type.as_deref(), Some("application/oauth-authz-req+jwt"));
    let jwt = answer.body.as_str().unwrap();
    let header = jsonwebtoken::decode_header(jwt).unwrap();
    assert_eq!(header.typ.as_deref(), Some("oauth-authz-req+jwt"));
    let claims: Value = {
        use base64::Engine as _;
        let payload = jwt.split('.').nth(1).unwrap();
        serde_json::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(payload)
                .unwrap(),
        )
        .unwrap()
    };
    assert_eq!(
        (claims["state"].as_str(), claims["response_type"].as_str()),
        (Some(state), Some(response_type))
    );
}

#[tokio::test]
async fn the_protocol_routes_answer_as_before() {
    let (app, _database) = verification_app().await;
    let wallet = Wallet::new().await;
    let siopv2 = create(&app, "siopv2", false).await;
    let oid4vp = create(&app, "oid4vp", true).await;
    let nonce = oid4vp["nonce"].as_str().unwrap().to_string();

    // `GET /request/<request_id>`.
    assert_eq!(request_object(&app, "unknown").await, bare(StatusCode::NOT_FOUND));
    assert_request_object(&request_object(&app, "siopv2").await, "siopv2", "id_token");
    assert_request_object(&request_object(&app, "oid4vp").await, "oid4vp", "vp_token");

    // `POST /redirect`, refused before a request is looked at.
    assert_eq!(redirect(&app, "").await, bare(StatusCode::BAD_REQUEST));
    assert_eq!(redirect(&app, "foo=bar").await, bare(StatusCode::BAD_REQUEST));
    assert_eq!(redirect(&app, "id_token=x").await, bare(StatusCode::BAD_REQUEST));
    assert_eq!(
        redirect(&app, "id_token=&state=unknown").await,
        bare(StatusCode::NOT_FOUND)
    );
    assert_eq!(
        redirect(&app, "vp_token=%7B%7D&state=unknown").await,
        bare(StatusCode::NOT_FOUND)
    );
    let unknown = siopv2_form(&wallet, &siopv2, "unknown").await;
    assert_eq!(redirect(&app, &unknown).await, bare(StatusCode::NOT_FOUND));

    // Refused responses.
    assert_eq!(
        redirect(&app, "id_token=&state=siopv2").await,
        bare(StatusCode::BAD_REQUEST)
    );
    assert_eq!(
        redirect(&app, "vp_token=%7B%7D&state=oid4vp").await,
        bare(StatusCode::BAD_REQUEST)
    );
    let other_nonce = oid4vp_form(&wallet, &oid4vp, "example-other-nonce", "oid4vp").await;
    assert_eq!(redirect(&app, &other_nonce).await, bare(StatusCode::BAD_REQUEST));
    let oid4vp_to_siopv2 = oid4vp_form(&wallet, &oid4vp, &nonce, "siopv2").await;
    assert_eq!(redirect(&app, &oid4vp_to_siopv2).await, bare(StatusCode::BAD_REQUEST));

    // Verified responses, and a second one.
    let response = siopv2_form(&wallet, &siopv2, "siopv2").await;
    assert_eq!(redirect(&app, &response).await, ok());
    assert_eq!(redirect(&app, &response).await, bare(StatusCode::BAD_REQUEST));
    let response = oid4vp_form(&wallet, &oid4vp, &nonce, "oid4vp").await;
    assert_eq!(redirect(&app, &response).await, ok());
    assert_eq!(redirect(&app, &response).await, bare(StatusCode::BAD_REQUEST));

    // The request object is served after a response was verified.
    assert_request_object(&request_object(&app, "siopv2").await, "siopv2", "id_token");
}

/// The outcomes the recorded bug fixes change. `agent_verification` answered `200` to the SIOPv2 response to an
/// OpenID4VP request, and `400` to the response to a request created again after a verified one.
#[tokio::test]
async fn the_protocol_routes_answer_the_recorded_bug_fixes() {
    let (app, _database) = verification_app().await;
    let wallet = Wallet::new().await;

    // V-B-3: a SIOPv2 response to an OpenID4VP request.
    let oid4vp = create(&app, "oid4vp", true).await;
    let siopv2_to_oid4vp = siopv2_form(&wallet, &oid4vp, "oid4vp").await;
    assert_eq!(redirect(&app, &siopv2_to_oid4vp).await, bare(StatusCode::BAD_REQUEST));

    // V-B-1: a response to a request created again after a verified response.
    let siopv2 = create(&app, "again", false).await;
    let response = siopv2_form(&wallet, &siopv2, "again").await;
    assert_eq!(redirect(&app, &response).await, ok());
    let siopv2 = create(&app, "again", false).await;
    let response = siopv2_form(&wallet, &siopv2, "again").await;
    assert_eq!(redirect(&app, &response).await, ok());
}
