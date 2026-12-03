//! What the log of a refused publisher carries: the line `Command rejected` of the store names the refusal, never the
//! target URL, the NATS URL or the NATS subject that was sent, at any level. A binary of its own, since it sets the
//! global subscriber for the lines of every crate the context runs on.

use bc_event_publishing::access::Access;
use bc_event_publishing::domain::event_publisher::config::{
    EventPublisherConfig, EventPublisherFilter, HttpPublisherConfig, NatsPublisherConfig,
};
use bc_event_publishing::domain::event_publisher::services::KnownEventTypes;
use bc_event_publishing::facade::{EventPublishing, EventPublishingError, NewPublisher, Settings};
use eventsourcingdb::test_database::Database;
use std::sync::{Arc, Mutex};

const ISSUED: &str = "com.impierce.unicore.issuance.credential.issued";

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Captured {
    type Writer = Self;

    fn make_writer(&'a self) -> Self {
        self.clone()
    }
}

fn refused(config: EventPublisherConfig) -> NewPublisher {
    NewPublisher {
        name: "Refused".to_string(),
        description: None,
        enabled: true,
        filter: EventPublisherFilter {
            types: vec![ISSUED.to_string()],
        },
        config,
    }
}

/// Refused target URLs with credentials, a path and a query, a refused NATS URL with credentials and a refused NATS
/// subject are each logged once as `Command rejected`, with none of what was sent.
#[tokio::test]
async fn a_refused_publisher_is_logged_without_its_urls_or_subject() {
    let captured = Captured::default();
    tracing::subscriber::set_global_default(
        tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::new(
                "bc_event_publishing=trace,eventsourcingdb=trace,architecturekit=trace",
            ))
            .with_ansi(false)
            .with_writer(captured.clone())
            .finish(),
    )
    .unwrap();
    let database = Database::start().await;
    let context = EventPublishing::start(
        database.client(),
        "https://unicore.test",
        Settings::system(KnownEventTypes::with_event_types([ISSUED])),
    )
    .await
    .unwrap();
    let http = |target_url: &str| {
        EventPublisherConfig::Http(HttpPublisherConfig {
            target_url: target_url.to_string(),
            headers: None,
        })
    };
    let nats = |nats_url: &str, subject: &str| {
        EventPublisherConfig::Nats(NatsPublisherConfig {
            nats_url: nats_url.to_string(),
            subject: subject.to_string(),
        })
    };
    for config in [
        http("https://hook-user:secret-password@hooks.example.org/secret-path?sig=secret-query"),
        http("ftp://hooks.example.org/secret-path?sig=secret-query"),
        nats(
            "nats://broker-user:secret-password@broker.example.org:4222",
            "unicore.events",
        ),
        nats("nats://broker.example.org:4222", "secret-subject.*"),
    ] {
        assert!(matches!(
            context
                .create_event_publisher(&Access::internal(), refused(config))
                .await,
            Err(EventPublishingError::Refused(_))
        ));
    }

    let logs = String::from_utf8_lossy(&captured.0.lock().unwrap()).into_owned();
    assert_eq!(
        logs.lines().filter(|line| line.contains("Command rejected")).count(),
        4,
        "{logs}"
    );
    for sent in [
        "hook-user",
        "broker-user",
        "secret-password",
        "secret-path",
        "secret-query",
        "hooks.example.org",
        "broker.example.org",
        "secret-subject",
    ] {
        assert!(!logs.contains(sent), "`{sent}` logged: {logs}");
    }
}
