//! The error responses of the protocol routes under `/auth`: their status codes and bodies, pinned case by case, so
//! that a change of the implementation behind the routes keeps them.

use super::tests::authorization_app;
use agent_issuance::issuance_state;
use agent_issuance::services::IssuanceServices;
use agent_secret_manager::service::Service as _;
use agent_store::in_memory::InMemory;
use axum::body::Body;
use axum::http::{self, Request, StatusCode};
use axum::Router;
use oid4vc_core::utils::form_urlencoded::to_form_urlencoded_string;
use serde_json::{json, Value};
use std::sync::Arc;
use tower::ServiceExt as _;

/// A request of a case, and the status and body it is answered with.
type Case = (&'static str, http::Method, String, Option<String>, StatusCode, Value);

const CODE_VERIFIER: &str = "example-code-verifier-of-the-protocol-error-tests-0123456789abcdef";

/// A request to `app`, answered by its status, its `Location` and its body as JSON (`null` if it is none).
async fn call(app: &Router, method: http::Method, uri: &str, form: Option<String>) -> (StatusCode, String, Value) {
    let request = Request::builder().method(method).uri(uri);
    let request = match form {
        Some(form) => request
            .header(
                http::header::CONTENT_TYPE,
                mime::APPLICATION_WWW_FORM_URLENCODED.as_ref(),
            )
            .body(Body::from(form)),
        None => request.body(Body::empty()),
    }
    .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let location = response
        .headers()
        .get(http::header::LOCATION)
        .map(|location| location.to_str().unwrap().to_string())
        .unwrap_or_default();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, location, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

fn form(value: &Value) -> Option<String> {
    Some(to_form_urlencoded_string(value).unwrap())
}

fn unime_request() -> Value {
    json!({
        "response_type": "code",
        "client_id": "unime",
        "redirect_uri": "unime://callback",
        "state": "example-client-state",
        "code_challenge": oid4vci::pkce::code_challenge(CODE_VERIFIER.as_bytes()),
        "code_challenge_method": "S256",
        "issuer_state": "offer-1"
    })
}

fn with(mut value: Value, key: &str, replacement: Value) -> Value {
    if replacement.is_null() {
        value.as_object_mut().unwrap().remove(key);
    } else {
        value[key] = replacement;
    }
    value
}

fn consent(client_id: &str, request_uri: &str, consent_given: bool) -> Option<String> {
    Some(
        serde_urlencoded::to_string([
            ("client_id", client_id),
            ("request_uri", request_uri),
            ("consent_given", if consent_given { "true" } else { "false" }),
        ])
        .unwrap(),
    )
}

fn token(code: &str, client_id: &str, code_verifier: &str) -> Option<String> {
    Some(
        serde_urlencoded::to_string([
            ("grant_type", "authorization_code"),
            ("client_id", client_id),
            ("code", code),
            ("code_verifier", code_verifier),
            ("redirect_uri", "unime://callback"),
        ])
        .unwrap(),
    )
}

fn authorize(client_id: &str, request_uri: &str) -> String {
    format!(
        "/auth/authorize?client_id={client_id}&request_uri={}",
        urlencoding::encode(request_uri)
    )
}

#[tokio::test]
async fn the_protocol_routes_answer_their_errors_as_before() {
    use http::Method;

    let issuance_state =
        Arc::new(issuance_state(&InMemory, IssuanceServices::default().await, &Default::default()).await);
    agent_issuance::state::initialize(&issuance_state).await.unwrap();
    let (app, _database) = authorization_app(&issuance_state).await;

    let pushed = call(&app, Method::POST, "/auth/par", form(&unime_request())).await;
    assert_eq!(pushed.0, StatusCode::CREATED, "{}", pushed.2);
    let request_uri = pushed.2["request_uri"].as_str().unwrap().to_string();
    let other = call(
        &app,
        Method::POST,
        "/auth/par",
        form(&json!({
            "response_type": "code",
            "client_id": "example-client",
            "redirect_uri": "https://client.example/cb"
        })),
    )
    .await;
    let other_request_uri = other.2["request_uri"].as_str().unwrap().to_string();
    let decided = call(&app, Method::POST, "/auth/par", form(&unime_request())).await.2["request_uri"]
        .as_str()
        .unwrap()
        .to_string();
    let granted = call(&app, Method::POST, "/auth/consent", consent("unime", &decided, true)).await;
    assert_eq!(granted.0, StatusCode::FOUND);
    let redirect = call(&app, Method::GET, &authorize("unime", &decided), None).await;
    assert_eq!(redirect.0, StatusCode::FOUND);
    let code = url::Url::parse(&redirect.1)
        .unwrap()
        .query_pairs()
        .find(|(key, _)| key == "code")
        .unwrap()
        .1
        .to_string();

    let interactive = |request: Value, types: &str| {
        let mut request = request;
        request["interaction_types_supported"] = json!(types);
        form(&request)
    };
    let invalid_request = json!({ "error": "invalid_request" });
    let cases: Vec<Case> = vec![
        (
            "par: redirect URI not registered",
            Method::POST,
            "/auth/par".into(),
            form(&with(unime_request(), "redirect_uri", json!("unime://other"))),
            StatusCode::BAD_REQUEST,
            invalid_request.clone(),
        ),
        (
            "par: no redirect URI",
            Method::POST,
            "/auth/par".into(),
            form(&with(unime_request(), "redirect_uri", Value::Null)),
            StatusCode::BAD_REQUEST,
            invalid_request.clone(),
        ),
        (
            "par: response type not registered",
            Method::POST,
            "/auth/par".into(),
            form(&with(unime_request(), "response_type", json!("token"))),
            StatusCode::BAD_REQUEST,
            invalid_request.clone(),
        ),
        (
            "par: no code challenge method",
            Method::POST,
            "/auth/par".into(),
            form(&with(unime_request(), "code_challenge_method", Value::Null)),
            StatusCode::BAD_REQUEST,
            invalid_request.clone(),
        ),
        (
            "par: code challenge method not supported",
            Method::POST,
            "/auth/par".into(),
            form(&with(unime_request(), "code_challenge_method", json!("plain"))),
            StatusCode::BAD_REQUEST,
            invalid_request.clone(),
        ),
        (
            "par: interaction type not supported",
            Method::POST,
            "/auth/par".into(),
            interactive(unime_request(), "urn:example:unsupported"),
            StatusCode::BAD_REQUEST,
            invalid_request.clone(),
        ),
        (
            "par: interactive, redirect URI not registered",
            Method::POST,
            "/auth/par".into(),
            interactive(
                with(unime_request(), "redirect_uri", json!("unime://other")),
                "urn:openid:dcp:iae:openid4vp_presentation",
            ),
            StatusCode::BAD_REQUEST,
            invalid_request.clone(),
        ),
        (
            "par: follow-up without response",
            Method::POST,
            "/auth/par".into(),
            form(&json!({ "auth_session": request_uri })),
            StatusCode::BAD_REQUEST,
            invalid_request.clone(),
        ),
        (
            "par: follow-up of unknown session",
            Method::POST,
            "/auth/par".into(),
            form(&json!({ "auth_session": "urn:uuid:unknown", "openid4vp_response": {} })),
            StatusCode::BAD_REQUEST,
            invalid_request.clone(),
        ),
        (
            "authorize: unknown request",
            Method::GET,
            authorize("unime", "urn:uuid:unknown"),
            None,
            StatusCode::BAD_REQUEST,
            invalid_request.clone(),
        ),
        (
            "authorize: other client",
            Method::GET,
            authorize("example-client", &request_uri),
            None,
            StatusCode::BAD_REQUEST,
            invalid_request.clone(),
        ),
        (
            "consent page: unknown request",
            Method::GET,
            format!("/auth/consent?request_uri={}", urlencoding::encode("urn:uuid:unknown")),
            None,
            StatusCode::BAD_REQUEST,
            invalid_request.clone(),
        ),
        (
            "consent page: client not registered",
            Method::GET,
            format!("/auth/consent?request_uri={}", urlencoding::encode(&other_request_uri)),
            None,
            StatusCode::BAD_REQUEST,
            json!({ "error": "unauthorized_client" }),
        ),
        (
            "consent: unknown request",
            Method::POST,
            "/auth/consent".into(),
            consent("unime", "urn:uuid:unknown", true),
            StatusCode::BAD_REQUEST,
            invalid_request.clone(),
        ),
        (
            "consent: other client",
            Method::POST,
            "/auth/consent".into(),
            consent("example-client", &request_uri, true),
            StatusCode::BAD_REQUEST,
            invalid_request.clone(),
        ),
        (
            "consent: client not registered",
            Method::POST,
            "/auth/consent".into(),
            consent("example-client", &other_request_uri, false),
            StatusCode::BAD_REQUEST,
            json!({ "error": "unauthorized_client" }),
        ),
        (
            "consent: decided already",
            Method::POST,
            "/auth/consent".into(),
            consent("unime", &decided, false),
            StatusCode::BAD_REQUEST,
            invalid_request.clone(),
        ),
        (
            "token: client not registered",
            Method::POST,
            "/auth/token".into(),
            token(&code, "example-client", CODE_VERIFIER),
            StatusCode::UNAUTHORIZED,
            json!({ "error": "invalid_client" }),
        ),
        (
            "token: unknown code",
            Method::POST,
            "/auth/token".into(),
            token("example-unknown-code", "unime", CODE_VERIFIER),
            StatusCode::BAD_REQUEST,
            json!({ "error": "invalid_grant" }),
        ),
        (
            "token: other code verifier",
            Method::POST,
            "/auth/token".into(),
            token(&code, "unime", "example-unrelated-code-verifier"),
            StatusCode::BAD_REQUEST,
            json!({ "error": "invalid_grant" }),
        ),
        (
            "token: unknown pre-authorized code",
            Method::POST,
            "/auth/token".into(),
            Some(
                serde_urlencoded::to_string([
                    ("grant_type", "urn:ietf:params:oauth:grant-type:pre-authorized_code"),
                    ("pre-authorized_code", "example-unknown-pre-authorized-code"),
                ])
                .unwrap(),
            ),
            StatusCode::BAD_REQUEST,
            json!({ "error": "invalid_grant" }),
        ),
    ];

    let mut actual = Vec::new();
    let mut expected = Vec::new();
    for (case, method, uri, form, status, body) in cases {
        let (answered, _, answer) = call(&app, method, &uri, form).await;
        actual.push((case, answered, answer));
        expected.push((case, status, body));
    }
    assert_eq!(actual, expected);

    let redeemed = call(&app, Method::POST, "/auth/token", token(&code, "unime", CODE_VERIFIER)).await;
    assert_eq!(redeemed.0, StatusCode::OK, "{}", redeemed.2);
    let again = call(&app, Method::POST, "/auth/token", token(&code, "unime", CODE_VERIFIER)).await;
    assert_eq!(
        (again.0, again.2),
        (StatusCode::BAD_REQUEST, json!({ "error": "invalid_grant" })),
        "a code redeemed already"
    );
}
