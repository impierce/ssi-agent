//! The process of UniCore ends on `SIGTERM` and on `SIGINT`, also while a subscriber of `GET /v0/events` is connected,
//! whose response does not end by itself: the server shuts down, the tasks and projections stop, and `main` returns.
//! A signal that arrives while the application starts ends the start.
#![cfg(unix)]

use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncReadExt as _;

/// Starts the binary on an EventSourcingDB of the test's own, connects a subscriber of the events, sends `signal` to
/// the process and answers what it logged, once it has ended successfully.
async fn logged_until_ended_by(signal: &str) -> String {
    // A free port, since the default port `3033` may be taken by a locally running instance.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let database = bc_holder::test_database::Database::start().await;
    let mut unicore = tokio::process::Command::new(env!("CARGO_BIN_EXE_agent_application"))
        .env("UNICORE__PROFILE", "development")
        .env("UNICORE__APPLICATION_URL", format!("http://localhost:{port}"))
        .env("UNICORE__EVENTSOURCINGDB__URL", database.url().as_str())
        .env("UNICORE__EVENTSOURCINGDB__API_TOKEN", database.api_token())
        // Keep OpenTelemetry export disabled, regardless of the environment this test runs in.
        .env("OTEL_SDK_DISABLED", "true")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut stdout = unicore.stdout.take().unwrap();
    let logged = tokio::spawn(async move {
        let mut logged = String::new();
        stdout.read_to_string(&mut logged).await.unwrap();
        logged
    });

    let client = reqwest::Client::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    while client
        .get(format!("http://127.0.0.1:{port}/readyz"))
        .send()
        .await
        .map_or(true, |response| response.status() != reqwest::StatusCode::OK)
    {
        assert!(
            unicore.try_wait().unwrap().is_none(),
            "the process ended before it was ready"
        );
        assert!(
            tokio::time::Instant::now() < deadline,
            "the HTTP API was not ready within 60 seconds"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let subscriber = client
        .get(format!("http://127.0.0.1:{port}/v0/events"))
        .send()
        .await
        .unwrap();
    assert_eq!(subscriber.status(), reqwest::StatusCode::OK);

    let process_id = unicore.id().unwrap().to_string();
    let sent = std::process::Command::new("kill")
        .args([&format!("-{signal}"), &process_id])
        .status()
        .unwrap();
    assert!(sent.success());

    // The grace period for the open response, the time the contexts may take to stop, and a margin.
    let ended = tokio::time::timeout(Duration::from_secs(30), unicore.wait())
        .await
        .expect("the process ends although a subscriber is connected")
        .unwrap();
    assert!(ended.success(), "{ended}");
    drop(subscriber);
    logged.await.unwrap()
}

#[tokio::test]
async fn the_process_ends_on_sigterm_with_a_subscriber_connected() {
    let logged = logged_until_ended_by("TERM").await;
    let started = logged
        .find("Shutdown started")
        .expect("the start of the shutdown is logged");
    assert!(logged[started..].contains("SIGTERM"), "{logged}");
    assert!(logged[started..].contains("Shutdown complete"), "{logged}");
}

#[tokio::test]
async fn the_process_ends_on_sigint() {
    let logged = logged_until_ended_by("INT").await;
    let started = logged
        .find("Shutdown started")
        .expect("the start of the shutdown is logged");
    assert!(logged[started..].contains("SIGINT"), "{logged}");
    assert!(logged[started..].contains("Shutdown complete"), "{logged}");
}

/// The URL of a server that accepts connections and answers none of their requests, as an EventSourcingDB that cannot
/// answer yet, and what tells of each connection it accepted. The start of UniCore waits on its first request to it.
async fn database_that_does_not_answer() -> (String, tokio::sync::mpsc::UnboundedReceiver<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let (accepted, connections) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut open = Vec::new();
        while let Ok((connection, _)) = listener.accept().await {
            open.push(connection);
            let _ = accepted.send(());
        }
    });
    (url, connections)
}

/// A signal during the start, which can take as long as the read models take to catch up, ends the start: the process
/// does not wait until it serves.
#[tokio::test]
async fn the_process_ends_on_sigterm_during_its_start() {
    let (database_url, mut connections) = database_that_does_not_answer().await;
    let mut unicore = tokio::process::Command::new(env!("CARGO_BIN_EXE_agent_application"))
        .env("UNICORE__PROFILE", "development")
        .env("UNICORE__EVENTSOURCINGDB__URL", database_url)
        .env(
            "UNICORE__EVENTSOURCINGDB__API_TOKEN",
            "token-of-a-database-that-does-not-answer",
        )
        .env("OTEL_SDK_DISABLED", "true")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut stdout = unicore.stdout.take().unwrap();
    let logged = tokio::spawn(async move {
        let mut logged = String::new();
        stdout.read_to_string(&mut logged).await.unwrap();
        logged
    });

    tokio::time::timeout(Duration::from_secs(60), connections.recv())
        .await
        .expect("the start connects to its database")
        .unwrap();
    assert!(
        unicore.try_wait().unwrap().is_none(),
        "the start waits for its database"
    );

    let process_id = unicore.id().unwrap().to_string();
    let sent = std::process::Command::new("kill")
        .args(["-TERM", &process_id])
        .status()
        .unwrap();
    assert!(sent.success());

    let ended = tokio::time::timeout(Duration::from_secs(30), unicore.wait())
        .await
        .expect("the process ends although its start has not ended")
        .unwrap();
    let logged = logged.await.unwrap();
    assert!(ended.success(), "{ended}: {logged}");
    let started = logged
        .find("Shutdown started")
        .expect("the start of the shutdown is logged");
    assert!(logged[started..].contains("SIGTERM"), "{logged}");
    assert!(logged[started..].contains("Shutdown complete"), "{logged}");
    assert!(!logged.contains("HTTP API served"), "{logged}");
}
