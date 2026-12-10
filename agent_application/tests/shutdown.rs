//! The process of UniCore ends on `SIGTERM` and on `SIGINT`, also while a subscriber of `GET /v0/events` is connected,
//! whose response does not end by itself: the server shuts down, the tasks and projections stop, and `main` returns.
//! A signal that arrives while the application starts ends the start.
#![cfg(unix)]

use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncBufReadExt as _;

/// A process of UniCore, and what it logs.
struct Unicore {
    process: tokio::process::Child,
    lines: tokio::sync::mpsc::UnboundedReceiver<String>,
    logged: String,
}

impl Unicore {
    /// Starts the binary with `environment` on top of the development profile.
    fn start(environment: &[(&str, &str)]) -> Self {
        let mut process = tokio::process::Command::new(env!("CARGO_BIN_EXE_agent_application"))
            .env("UNICORE__PROFILE", "development")
            // Keep OpenTelemetry export disabled, regardless of the environment this test runs in.
            .env("OTEL_SDK_DISABLED", "true")
            .envs(environment.iter().copied())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut stdout = tokio::io::BufReader::new(process.stdout.take().unwrap()).lines();
        let (line_read, lines) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok(Some(line)) = stdout.next_line().await {
                if line_read.send(line).is_err() {
                    break;
                }
            }
        });
        Self {
            process,
            lines,
            logged: String::new(),
        }
    }

    /// Waits until the process has logged a line that contains `text`.
    async fn logs(&mut self, text: &str) {
        let logged = async {
            while let Some(line) = self.lines.recv().await {
                let found = line.contains(text);
                self.logged.push_str(&line);
                self.logged.push('\n');
                if found {
                    return true;
                }
            }
            false
        };
        let found = tokio::time::timeout(Duration::from_secs(30), logged).await;
        assert_eq!(found, Ok(true), "`{text}` is not logged: {}", self.logged);
    }

    fn send(&self, signal: &str) {
        let process_id = self.process.id().unwrap().to_string();
        let sent = std::process::Command::new("kill")
            .args([&format!("-{signal}"), &process_id])
            .status()
            .unwrap();
        assert!(sent.success());
    }

    /// Waits until the process has ended, and answers how it ended and everything it logged.
    async fn ended(mut self) -> (std::process::ExitStatus, String) {
        // The grace period for the open response, the time the contexts may take to stop, and a margin.
        let ended = tokio::time::timeout(Duration::from_secs(30), self.process.wait())
            .await
            .expect("the process ends")
            .unwrap();
        while let Some(line) = self.lines.recv().await {
            self.logged.push_str(&line);
            self.logged.push('\n');
        }
        (ended, std::mem::take(&mut self.logged))
    }
}

/// Starts the binary on `database` and waits until it is ready. Answers the process and a subscriber of its events,
/// whose response does not end by itself.
async fn serving(database: &bc_holder::test_database::Database) -> (Unicore, reqwest::Response) {
    // A free port, since the default port `3033` may be taken by a locally running instance.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut unicore = Unicore::start(&[
        ("UNICORE__APPLICATION_URL", &format!("http://localhost:{port}")),
        ("UNICORE__EVENTSOURCINGDB__URL", database.url().as_str()),
        ("UNICORE__EVENTSOURCINGDB__API_TOKEN", database.api_token()),
    ]);

    let client = reqwest::Client::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    while client
        .get(format!("http://127.0.0.1:{port}/readyz"))
        .send()
        .await
        .map_or(true, |response| response.status() != reqwest::StatusCode::OK)
    {
        assert!(
            unicore.process.try_wait().unwrap().is_none(),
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
    (unicore, subscriber)
}

/// Starts the binary on an EventSourcingDB of the test's own, connects a subscriber of the events, sends `signal` to
/// the process and answers what it logged, once it has ended successfully.
async fn logged_until_ended_by(signal: &str) -> String {
    let database = bc_holder::test_database::Database::start().await;
    let (unicore, subscriber) = serving(&database).await;

    unicore.send(signal);

    let (ended, logged) = unicore.ended().await;
    assert!(ended.success(), "{ended}: {logged}");
    drop(subscriber);
    logged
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
    let mut unicore = Unicore::start(&[
        ("UNICORE__EVENTSOURCINGDB__URL", &database_url),
        (
            "UNICORE__EVENTSOURCINGDB__API_TOKEN",
            "token-of-a-database-that-does-not-answer",
        ),
    ]);

    tokio::time::timeout(Duration::from_secs(60), connections.recv())
        .await
        .expect("the start connects to its database")
        .unwrap();
    assert!(
        unicore.process.try_wait().unwrap().is_none(),
        "the start waits for its database"
    );

    unicore.send("TERM");

    let (ended, logged) = unicore.ended().await;
    assert!(ended.success(), "{ended}: {logged}");
    let started = logged
        .find("Shutdown started")
        .expect("the start of the shutdown is logged");
    assert!(logged[started..].contains("SIGTERM"), "{logged}");
    assert!(logged[started..].contains("Shutdown complete"), "{logged}");
    assert!(!logged.contains("HTTP API served"), "{logged}");
}

/// A second signal does not wait for the shutdown the first one started: the process ends at once, with the status
/// a shell gives a process ended by that signal, 128 plus its number.
#[tokio::test]
async fn a_second_signal_ends_the_process_at_once() {
    for (first, second, status) in [("TERM", "TERM", 143), ("INT", "INT", 130), ("TERM", "INT", 130)] {
        let database = bc_holder::test_database::Database::start().await;
        // The open response of the subscriber keeps the server for its grace period.
        let (mut unicore, subscriber) = serving(&database).await;

        unicore.send(first);
        unicore.logs("Shutdown started").await;
        unicore.send(second);

        let (ended, logged) = unicore.ended().await;
        assert_eq!(ended.code(), Some(status), "{first}, {second}: {logged}");
        assert!(logged.contains("Shutdown forced"), "{logged}");
        assert!(!logged.contains("Shutdown complete"), "{logged}");
        drop(subscriber);
    }
}
