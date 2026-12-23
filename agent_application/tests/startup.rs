//! Smoke tests: the complete application state and router start up on an EventSourcingDB of their own and serve
//! requests on every surface (probes, metadata, configuration, API and protocol endpoints).

use agent_application::{router, state, ApplicationState};
use agent_secret_manager::subject::Subject;
use axum::{body::Body, extract::Request, http::StatusCode, Router};
use bc_holder::test_database::Database;
use bc_holder::test_utils::configure_test_database;
use serde_json::Value;
use serial_test::serial;
use std::sync::{Arc, Once};
use tower::ServiceExt;

/// Each file in `tests/` runs in its own process, so this only affects the configuration of this test binary.
fn use_development_profile() {
    static DEVELOPMENT: Once = Once::new();
    DEVELOPMENT.call_once(|| {
        std::env::set_var("UNICORE__PROFILE", "development");
    });
}

/// The application state, on an EventSourcingDB of the test's own, which the caller keeps until the test ends. The
/// tests run one at a time, since each names its database in the configuration of this test binary.
async fn application_state() -> (ApplicationState, Database) {
    use_development_profile();
    let database = configure_test_database().await;
    (state(Arc::new(Subject::test_subject().await)).await.unwrap(), database)
}

async fn get(app: &Router, uri: &str) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(Request::get(uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();

    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

#[tokio::test]
#[serial]
async fn the_application_starts_and_serves_every_surface() {
    let (state, _database) = application_state().await;
    state.mark_ready();
    let app = router(state);

    for uri in [
        "/healthz",
        "/livez",
        "/readyz",
        "/version",
        "/info",
        "/v0/configuration",
        "/.well-known/openid-credential-issuer",
        "/.well-known/oauth-authorization-server",
    ] {
        let (status, _) = get(&app, uri).await;
        assert_eq!(status, StatusCode::OK, "{uri}");
    }

    // Startup initializes the organisation profile from the configured display.
    let (status, profile) = get(&app, "/v0/profile").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(profile["source"], "Provisioned");

    let (_, info) = get(&app, "/info").await;
    assert_eq!(info["app"], "UniCore");
}

#[tokio::test]
#[serial]
async fn the_application_is_not_ready_until_it_is_marked_ready() {
    let (state, _database) = application_state().await;
    let app = router(state);

    let (status, _) = get(&app, "/readyz").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);

    // Liveness does not depend on readiness.
    let (status, _) = get(&app, "/livez").await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
#[serial]
async fn readiness_is_granted_explicitly() {
    let (state, _database) = application_state().await;
    state.mark_ready();
    let (status, _) = get(&router(state), "/readyz").await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
#[serial]
async fn the_application_is_not_ready_while_the_projections_of_the_holder_do_not_run() {
    let (state, _database) = application_state().await;
    state.mark_ready();
    let holder = state.api.holder_state.clone().unwrap().holder.clone();
    let app = router(state);
    let (status, _) = get(&app, "/readyz").await;
    assert_eq!(status, StatusCode::OK);

    holder.stop().await;

    let (status, _) = get(&app, "/readyz").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let (status, _) = get(&app, "/healthz").await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
#[serial]
async fn the_application_is_not_ready_while_the_projections_of_the_library_do_not_run() {
    let (state, _database) = application_state().await;
    state.mark_ready();
    let library = state.api.library_state.clone().unwrap().library.clone();
    let app = router(state);
    let (status, _) = get(&app, "/readyz").await;
    assert_eq!(status, StatusCode::OK);

    library.stop().await;

    let (status, _) = get(&app, "/readyz").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
#[serial]
async fn the_application_is_not_ready_while_the_projections_of_the_identity_context_do_not_run() {
    let (state, _database) = application_state().await;
    state.mark_ready();
    let identity = state.api.identity_state.clone().unwrap().identity.clone();
    let app = router(state);
    let (status, _) = get(&app, "/readyz").await;
    assert_eq!(status, StatusCode::OK);

    identity.stop().await;

    let (status, _) = get(&app, "/readyz").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
}

/// The supervisions of what `Contexts::stop` stops: the projections of every context, the reaction of issuance, the
/// integration event stream and the workers of the event publishers.
fn supervisions(state: &ApplicationState) -> Vec<eventsourcingdb::Supervision> {
    let api = &state.api;
    vec![
        api.holder_state.as_ref().unwrap().holder.supervision().clone(),
        api.verification_state
            .as_ref()
            .unwrap()
            .verification
            .supervision()
            .clone(),
        api.authorization_state
            .as_ref()
            .unwrap()
            .authorization
            .supervision()
            .clone(),
        api.identity_state.as_ref().unwrap().identity.supervision().clone(),
        api.library_state.as_ref().unwrap().library.supervision().clone(),
        api.issuance_state.as_ref().unwrap().issuance.supervision().clone(),
        api.events_state
            .as_ref()
            .unwrap()
            .event_publishing
            .as_ref()
            .unwrap()
            .supervision()
            .clone(),
        state.library_tasks.supervision().clone(),
        state.integration_events.supervision().clone(),
        state.publisher_workers.supervision().clone(),
    ]
}

/// What `run` stops once its server has shut down: the projections of every context, the reaction of issuance, the
/// integration event stream and the workers of the event publishers. They end without a failure.
#[tokio::test]
#[serial]
async fn stopping_the_contexts_stops_every_projection() {
    let (state, _database) = application_state().await;
    state.mark_ready();
    let contexts = state.contexts();
    let supervisions = supervisions(&state);
    let app = router(state);
    let (status, _) = get(&app, "/readyz").await;
    assert_eq!(status, StatusCode::OK);

    tokio::time::timeout(std::time::Duration::from_secs(10), contexts.stop())
        .await
        .expect("the contexts stop");

    for supervision in &supervisions {
        assert!(!supervision.runs().is_empty(), "{}", supervision.context());
        for run in supervision.runs() {
            assert_eq!(
                run.status().phase,
                architecturekit::Phase::Stopped,
                "{} {:?}",
                supervision.context(),
                run.name()
            );
            assert!(run.error().is_none(), "{} {:?}", supervision.context(), run.name());
        }
    }
    let (status, _) = get(&app, "/readyz").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
}

/// Every context is told to stop before any of them is waited for: after the first poll of the stop, which waits for
/// none, the projections of every context stop, so that one that takes long to stop keeps none of the others running.
#[tokio::test]
#[serial]
async fn stopping_the_contexts_tells_every_context_to_stop_before_it_waits_for_one() {
    let (state, _database) = application_state().await;
    let contexts = state.contexts();
    let supervisions = supervisions(&state);

    let mut stop = Box::pin(contexts.stop());
    assert!(futures::poll!(&mut stop).is_pending(), "nothing has stopped yet");

    let every_run_stopped = || {
        supervisions.iter().all(|supervision| {
            supervision
                .runs()
                .iter()
                .all(|run| run.status().phase == architecturekit::Phase::Stopped)
        })
    };
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    while !every_run_stopped() {
        let running: Vec<_> = supervisions
            .iter()
            .filter(|supervision| {
                supervision
                    .runs()
                    .iter()
                    .any(|run| run.status().phase != architecturekit::Phase::Stopped)
            })
            .map(|supervision| supervision.context())
            .collect();
        assert!(
            tokio::time::Instant::now() < deadline,
            "not told to stop by the first poll: {running:?}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    drop(stop);
    drop(state);
}
