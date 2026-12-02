//! The routes of the profile on the identity context, on an EventSourcingDB of their own per test.

use agent_api_http::v0::identity::{router, IdentityState};
use agent_shared::config::{config, Display};
use axum::{
    body::{to_bytes, Body},
    extract::Request,
    Router,
};
use bc_identity::facade::{Identity, Settings};
use bc_identity::services::IdentityServices;
use bc_identity::test_database::Database;
use http::StatusCode;
use serde_json::{json, Value};
use std::sync::Arc;
use tower::ServiceExt;

/// The identity context on a database of its own, which lives as long as the returned value, and its routes. The
/// profile is not copied into the global configuration.
async fn setup() -> (Database, Arc<Identity>, Router) {
    let database = Database::start().await;
    let identity = Arc::new(
        Identity::start(
            database.client(),
            "https://unicore.test",
            Settings::isolated(IdentityServices::default()),
        )
        .await
        .unwrap(),
    );
    let app = router(Arc::new(IdentityState::new(Arc::clone(&identity))));

    (database, identity, app)
}

/// The configured display, without a country.
fn display() -> Display {
    Display {
        country: None,
        ..config().display.first().cloned().unwrap()
    }
}

/// Creates a profile from the configured display, provisioned or not, as the start of the application does.
async fn create_profile(identity: &Identity, provisioned: bool) {
    identity.ensure_profile(Some(&display()), provisioned).await.unwrap();
}

async fn get(app: &Router) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(Request::get("/v0/profile").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();

    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

async fn patch(app: &Router, body: Value) -> StatusCode {
    app.clone()
        .oneshot(
            Request::patch("/v0/profile")
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap()
        .status()
}

#[tokio::test]
async fn get_profile_returns_not_found_without_a_profile() {
    let (_database, _identity, app) = setup().await;

    let (status, _) = get(&app).await;

    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn patch_profile_updates_every_given_field() {
    let (_database, identity, app) = setup().await;
    create_profile(&identity, false).await;
    let display = display();

    let status = patch(
        &app,
        json!({
            "displayName": display.name,
            "description": null,
            "logo": display.logo,
            "country": "NL",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, profile) = get(&app).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        profile,
        json!({
            "displayName": display.name,
            "logo": display.logo,
            "country": "NL",
            "source": "Runtime",
        })
    );
}

#[tokio::test]
async fn patch_profile_without_fields_leaves_the_profile_unchanged() {
    let (_database, identity, app) = setup().await;
    create_profile(&identity, false).await;

    assert_eq!(patch(&app, json!({})).await, StatusCode::OK);

    let (_, profile) = get(&app).await;
    assert_eq!(profile["source"], "Default");
}

#[tokio::test]
async fn patch_profile_is_rejected_for_a_provisioned_profile() {
    let (_database, identity, app) = setup().await;
    create_profile(&identity, true).await;

    let status = patch(&app, json!({ "country": "NL" })).await;
    assert_eq!(status, StatusCode::CONFLICT);

    let (_, profile) = get(&app).await;
    assert_eq!(profile["source"], "Provisioned");
    assert!(profile.get("country").is_none());
}

/// Without a profile, which the start of the application always creates, a change is refused: the profile is created
/// once, by the start, and changed only once created (`model/identity/BEHAVIOUR-CHANGES.md`, I-B-2).
#[tokio::test]
async fn patch_profile_without_a_profile_answers_not_found() {
    let (_database, _identity, app) = setup().await;

    assert_eq!(patch(&app, json!({ "country": "NL" })).await, StatusCode::NOT_FOUND);

    let (status, _) = get(&app).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}
