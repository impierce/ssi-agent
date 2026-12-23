//! The error responses of the protocol routes under `/auth`: their status codes and bodies, pinned case by case, so
//! that a change of the implementation behind the routes keeps them.

use super::tests::authorization_app;
use crate::v0::issuance::test_utils::{initialize, issuance_state};
use axum::body::Body;
use axum::http::{self, Request, StatusCode};
use axum::Router;
use bc_authorization::access::Access;
use bc_authorization::facade::{Authorization, Settings};
use bc_authorization::test_database::Database;
use bc_authorization::test_utils::{
    CreationFailure, FakeOffers, FakeSigner, FakeVerifier, ManualClock, VERIFIED_PRESENTATION,
};
use bc_authorization::values::{ClientRegistration, INTERACTION_TYPE_OPENID4VP};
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

    let issuance_state = issuance_state().await;
    initialize(&issuance_state).await;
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
            "par: no code challenge",
            Method::POST,
            "/auth/par".into(),
            form(&with(unime_request(), "code_challenge", Value::Null)),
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

/// The routes on the facade with a clock the test moves and offers it sets, `unime` registered; the verifier and the
/// signer are the fakes of `bc-authorization`.
async fn app_with(clock: &ManualClock, offers: FakeOffers) -> (Router, Database, Arc<FakeVerifier>) {
    let database = Database::start().await;
    let verifier = Arc::new(FakeVerifier::default());
    let authorization = Authorization::start(
        database.client(),
        "https://unicore.test",
        Settings {
            presentations: Arc::clone(&verifier) as _,
            offers: Arc::new(offers),
            signer: Arc::new(FakeSigner::default()),
            clock: clock.clock(),
        },
    )
    .await
    .unwrap();
    authorization
        .register_client_unless_registered(&Access::internal(), ClientRegistration::unime())
        .await
        .unwrap();
    (
        super::router(Arc::new(super::AuthorizationState::new(Arc::new(authorization)))),
        database,
        verifier,
    )
}

fn pre_authorized(code: &str, tx_code: Option<&str>) -> Option<String> {
    let mut fields = vec![
        ("grant_type", "urn:ietf:params:oauth:grant-type:pre-authorized_code"),
        ("pre-authorized_code", code),
    ];
    fields.extend(tx_code.map(|tx_code| ("tx_code", tx_code)));
    Some(serde_urlencoded::to_string(fields).unwrap())
}

/// The follow-up of the interactive authorization `started` answered, with a response to its `OpenID4VP` request.
fn follow_up(started: &Value, vp_token: &str) -> Option<String> {
    form(&json!({
        "auth_session": started["auth_session"],
        "openid4vp_response": { "vp_token": vp_token, "state": started["openid4vp_request"]["state"] }
    }))
}

fn interactive(request: Value) -> Option<String> {
    form(&with(
        request,
        "interaction_types_supported",
        json!(INTERACTION_TYPE_OPENID4VP),
    ))
}

/// The keys of a JSON object, sorted.
fn keys(value: &Value) -> Vec<&str> {
    let mut keys: Vec<&str> = value.as_object().unwrap().keys().map(String::as_str).collect();
    keys.sort_unstable();
    keys
}

/// The cases of the review of the cut-over, each answered as `agent_authorization` and its routes answered it at
/// `9abe0cea`, read from that code: the `Location` of the redirects, refusals that depend on the time, on the
/// verification of an `OpenID4VP` response or on the offers of the issuance context, and the bodies of the answers
/// that succeed. The consent page of an expired request is answered as since A-B-23.
#[tokio::test]
async fn the_protocol_routes_answer_redirects_expiries_and_successes_as_before() {
    use http::Method;

    let clock = ManualClock::default();
    let offers = FakeOffers::default()
        .with_offer("example-pre-authorized-code", "offer-2", None)
        .with_offer("example-pre-authorized-code-with-tx-code", "offer-3", Some("1234"))
        .with_offer("example-pre-authorized-code-of-inactive-offer", "offer-4", None)
        .with_public_offer("offer-4", false, false);
    let (app, _database, verifier) = app_with(&clock, offers).await;
    let invalid_request = json!({ "error": "invalid_request" });
    let invalid_grant = json!({ "error": "invalid_grant" });

    // A pushed request: `201` with its `request_uri` and lifetime; pending, `GET /auth/authorize` sends the user agent
    // to the consent page.
    let pushed = call(&app, Method::POST, "/auth/par", form(&unime_request())).await;
    assert_eq!(
        (pushed.0, keys(&pushed.2)),
        (StatusCode::CREATED, vec!["expires_in", "request_uri"])
    );
    assert_eq!(pushed.2["expires_in"], json!(3600));
    let request_uri = pushed.2["request_uri"].as_str().unwrap().to_string();
    let pending = call(&app, Method::GET, &authorize("unime", &request_uri), None).await;
    assert_eq!(
        (pending.0, pending.1.as_str()),
        (
            StatusCode::SEE_OTHER,
            format!("/auth/consent?request_uri={}", urlencoding::encode(&request_uri)).as_str()
        )
    );

    // Consent given: `302` to `/auth/authorize`, then to the client with the code and the `state` of the request.
    let granted = call(
        &app,
        Method::POST,
        "/auth/consent",
        consent("unime", &request_uri, true),
    )
    .await;
    assert_eq!(
        (granted.0, granted.1.as_str()),
        (
            StatusCode::FOUND,
            format!(
                "/auth/authorize?client_id=unime&request_uri={}",
                urlencoding::encode(&request_uri)
            )
            .as_str()
        )
    );
    let to_client = call(&app, Method::GET, &authorize("unime", &request_uri), None).await;
    assert_eq!(to_client.0, StatusCode::FOUND);
    let location = url::Url::parse(&to_client.1).unwrap();
    let parameters: Vec<(String, String)> = location.query_pairs().into_owned().collect();
    assert_eq!(location.as_str().split('?').next(), Some("unime://callback"));
    assert_eq!(
        parameters.iter().map(|(key, _)| key.as_str()).collect::<Vec<_>>(),
        ["code", "state"]
    );
    assert_eq!(parameters[1].1, "example-client-state");
    let code = parameters[0].1.clone();

    // Consent denied: to the client with `access_denied` and the `state`; without `state`, none is echoed.
    let denied = call(&app, Method::POST, "/auth/par", form(&unime_request())).await.2["request_uri"]
        .as_str()
        .unwrap()
        .to_string();
    call(&app, Method::POST, "/auth/consent", consent("unime", &denied, false)).await;
    let access_denied = call(&app, Method::GET, &authorize("unime", &denied), None).await;
    assert_eq!(
        (access_denied.0, access_denied.1.as_str()),
        (
            StatusCode::FOUND,
            "unime://callback?error=access_denied&state=example-client-state"
        )
    );
    let stateless = call(
        &app,
        Method::POST,
        "/auth/par",
        form(&with(unime_request(), "state", Value::Null)),
    )
    .await
    .2["request_uri"]
        .as_str()
        .unwrap()
        .to_string();
    call(&app, Method::POST, "/auth/consent", consent("unime", &stateless, false)).await;
    let without_state = call(&app, Method::GET, &authorize("unime", &stateless), None).await;
    assert_eq!(
        (without_state.0, without_state.1.as_str()),
        (StatusCode::FOUND, "unime://callback?error=access_denied")
    );

    // The interactive flow: `200` with the `OpenID4VP` request; the follow-up with a response the verifier does not
    // verify, then with one it verifies (`200` with a code), then again for the decided request.
    let started = call(&app, Method::POST, "/auth/par", interactive(unime_request())).await;
    assert_eq!(
        (started.0, keys(&started.2)),
        (
            StatusCode::OK,
            vec!["auth_session", "openid4vp_request", "status", "type"]
        )
    );
    assert_eq!(
        (
            &started.2["status"],
            &started.2["type"],
            &started.2["openid4vp_request"]
        ),
        (
            &json!("require_interaction"),
            &json!("urn:openid:dcp:iae:openid4vp_presentation"),
            &json!({ "response_mode": "iae_post", "state": verifier.created().last().unwrap() })
        )
    );
    // The `state` of the `OpenID4VP` request is a UUID of its own, no longer the issuer state.
    assert!(uuid::Uuid::parse_str(started.2["openid4vp_request"]["state"].as_str().unwrap()).is_ok());
    let unverified = call(
        &app,
        Method::POST,
        "/auth/par",
        follow_up(&started.2, "example-unverified-presentation"),
    )
    .await;
    let verified = call(
        &app,
        Method::POST,
        "/auth/par",
        follow_up(&started.2, VERIFIED_PRESENTATION),
    )
    .await;
    assert_eq!(
        (verified.0, keys(&verified.2)),
        (StatusCode::OK, vec!["code", "expires_in", "status"])
    );
    assert_eq!(
        (&verified.2["status"], &verified.2["expires_in"]),
        (&json!("ok"), &json!(600))
    );
    let decided = call(
        &app,
        Method::POST,
        "/auth/par",
        follow_up(&started.2, VERIFIED_PRESENTATION),
    )
    .await;
    verifier.fail_creations(Some(CreationFailure::Unavailable));
    let without_verifier = call(&app, Method::POST, "/auth/par", interactive(unime_request())).await;
    verifier.fail_creations(None);

    // A request of a client that is not registered, granted by a verified response: `GET /auth/authorize` refuses to
    // redirect to it, with or without redirect URI.
    let other_client = json!({
        "response_type": "code",
        "client_id": "example-client",
        "redirect_uri": "https://client.example/cb"
    });
    let mut granted_of_other_clients = Vec::new();
    for request in [other_client.clone(), with(other_client, "redirect_uri", Value::Null)] {
        let started = call(&app, Method::POST, "/auth/par", interactive(request)).await.2;
        let auth_session = started["auth_session"].as_str().unwrap().to_string();
        let verified = call(
            &app,
            Method::POST,
            "/auth/par",
            follow_up(&started, VERIFIED_PRESENTATION),
        )
        .await;
        assert_eq!(verified.0, StatusCode::OK, "{}", verified.2);
        granted_of_other_clients.push(auth_session);
    }

    let token = |code: &str, fields: &[(&str, &str)]| {
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("client_id", "unime"),
            ("code", code),
        ];
        form.extend_from_slice(fields);
        Some(serde_urlencoded::to_string(form).unwrap())
    };
    let cases: Vec<Case> = vec![
        (
            "authorize: granted, client not registered",
            Method::GET,
            authorize("example-client", &granted_of_other_clients[0]),
            None,
            StatusCode::BAD_REQUEST,
            json!({ "error": "unauthorized_client" }),
        ),
        (
            "authorize: granted, no redirect URI",
            Method::GET,
            authorize("example-client", &granted_of_other_clients[1]),
            None,
            StatusCode::BAD_REQUEST,
            invalid_request.clone(),
        ),
        (
            "token: no code verifier",
            Method::POST,
            "/auth/token".into(),
            token(&code, &[("redirect_uri", "unime://callback")]),
            StatusCode::BAD_REQUEST,
            invalid_grant.clone(),
        ),
        (
            "token: other redirect URI",
            Method::POST,
            "/auth/token".into(),
            token(
                &code,
                &[("code_verifier", CODE_VERIFIER), ("redirect_uri", "unime://other")],
            ),
            StatusCode::BAD_REQUEST,
            invalid_grant.clone(),
        ),
        (
            "token: transaction code missing",
            Method::POST,
            "/auth/token".into(),
            pre_authorized("example-pre-authorized-code-with-tx-code", None),
            StatusCode::BAD_REQUEST,
            invalid_request.clone(),
        ),
        (
            "token: transaction code wrong",
            Method::POST,
            "/auth/token".into(),
            pre_authorized("example-pre-authorized-code-with-tx-code", Some("0000")),
            StatusCode::BAD_REQUEST,
            invalid_grant.clone(),
        ),
        (
            "token: transaction code not requested",
            Method::POST,
            "/auth/token".into(),
            pre_authorized("example-pre-authorized-code", Some("1234")),
            StatusCode::BAD_REQUEST,
            invalid_request.clone(),
        ),
        (
            "token: public offer inactive",
            Method::POST,
            "/auth/token".into(),
            pre_authorized("example-pre-authorized-code-of-inactive-offer", None),
            StatusCode::BAD_REQUEST,
            invalid_grant.clone(),
        ),
    ];
    let mut actual = vec![
        (
            "par: follow-up with a response not verified",
            unverified.0,
            unverified.2,
        ),
        ("par: follow-up of a decided request", decided.0, decided.2),
        (
            "par: interactive, verifier failing",
            without_verifier.0,
            without_verifier.2,
        ),
    ];
    let mut expected = vec![
        (
            "par: follow-up with a response not verified",
            StatusCode::BAD_REQUEST,
            invalid_request.clone(),
        ),
        (
            "par: follow-up of a decided request",
            StatusCode::BAD_REQUEST,
            invalid_request.clone(),
        ),
        (
            "par: interactive, verifier failing",
            StatusCode::INTERNAL_SERVER_ERROR,
            Value::Null,
        ),
    ];
    for (case, method, uri, form, status, body) in cases {
        let (answered, _, answer) = call(&app, method, &uri, form).await;
        actual.push((case, answered, answer));
        expected.push((case, status, body));
    }
    assert_eq!(actual, expected);

    // Success bodies of the token endpoint, for both grants.
    let issued = call(
        &app,
        Method::POST,
        "/auth/token",
        token(
            &code,
            &[("code_verifier", CODE_VERIFIER), ("redirect_uri", "unime://callback")],
        ),
    )
    .await;
    assert_eq!(
        (issued.0, keys(&issued.2)),
        (StatusCode::OK, vec!["access_token", "expires_in", "token_type"])
    );
    assert_eq!(
        (&issued.2["token_type"], &issued.2["expires_in"]),
        (&json!("bearer"), &json!(3600))
    );
    let pre = call(
        &app,
        Method::POST,
        "/auth/token",
        pre_authorized("example-pre-authorized-code", None),
    )
    .await;
    assert_eq!(
        (pre.0, keys(&pre.2)),
        (StatusCode::OK, vec!["access_token", "expires_in", "token_type"])
    );

    // After the code's ten minutes, a code is refused; after the request's hour, `GET /auth/authorize`, the consent
    // page and a verified follow-up refuse the request.
    let late_code = {
        let request_uri = call(&app, Method::POST, "/auth/par", form(&unime_request())).await.2["request_uri"]
            .as_str()
            .unwrap()
            .to_string();
        call(
            &app,
            Method::POST,
            "/auth/consent",
            consent("unime", &request_uri, true),
        )
        .await;
        let redirect = call(&app, Method::GET, &authorize("unime", &request_uri), None).await;
        url::Url::parse(&redirect.1)
            .unwrap()
            .query_pairs()
            .find(|(key, _)| key == "code")
            .unwrap()
            .1
            .to_string()
    };
    let expiring = call(&app, Method::POST, "/auth/par", form(&unime_request())).await.2["request_uri"]
        .as_str()
        .unwrap()
        .to_string();
    let expiring_session = call(&app, Method::POST, "/auth/par", interactive(unime_request()))
        .await
        .2;
    clock.advance(601);
    let expired_code = call(
        &app,
        Method::POST,
        "/auth/token",
        token(
            &late_code,
            &[("code_verifier", CODE_VERIFIER), ("redirect_uri", "unime://callback")],
        ),
    )
    .await;
    clock.advance(3000);
    let expired_authorize = call(&app, Method::GET, &authorize("unime", &expiring), None).await;
    let expired_page = call(
        &app,
        Method::GET,
        &format!("/auth/consent?request_uri={}", urlencoding::encode(&expiring)),
        None,
    )
    .await;
    let expired_follow_up = call(
        &app,
        Method::POST,
        "/auth/par",
        follow_up(&expiring_session, VERIFIED_PRESENTATION),
    )
    .await;
    assert_eq!(
        [
            ("token: code expired", expired_code.0, expired_code.2),
            ("authorize: request expired", expired_authorize.0, expired_authorize.2),
            ("consent page: request expired", expired_page.0, expired_page.2),
            ("par: follow-up after expiry", expired_follow_up.0, expired_follow_up.2),
        ],
        [
            ("token: code expired", StatusCode::BAD_REQUEST, invalid_grant),
            (
                "authorize: request expired",
                StatusCode::BAD_REQUEST,
                invalid_request.clone()
            ),
            (
                "consent page: request expired",
                StatusCode::BAD_REQUEST,
                invalid_request.clone()
            ),
            ("par: follow-up after expiry", StatusCode::BAD_REQUEST, invalid_request),
        ]
    );
}
