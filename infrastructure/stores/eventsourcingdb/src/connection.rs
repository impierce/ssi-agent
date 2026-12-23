//! Connecting to the `EventSourcingDB` that the `eventsourcingdb` section of the configuration names.

use agent_shared::config::EventSourcingDbConfig;
use architecturekit::eventsourcingdb::Client;
use std::fmt;
use std::time::Duration;
use url::Url;

/// How long a bounded context may take to start, unless the configuration says (`start_timeout_ms`).
pub const DEFAULT_START_TIMEOUT: Duration = Duration::from_mins(5);

/// What a bounded context starts with on `EventSourcingDB`.
pub struct Connection {
    /// The client of the database.
    pub client: Client,
    /// The source of every event written: the configured one, or else the public URL of the instance.
    pub source: String,
    /// How long starting may take, until its read models have caught up.
    pub start_timeout: Duration,
}

/// Shows the origin of the database instead of the client, which holds the API token.
impl fmt::Debug for Connection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Connection")
            .field("url", &self.client.get_base_url().origin().ascii_serialization())
            .field("source", &self.source)
            .field("start_timeout", &self.start_timeout)
            .finish_non_exhaustive()
    }
}

impl Connection {
    /// The connection `config` describes, for the instance at `public_url`.
    #[must_use]
    pub fn from_config(config: &EventSourcingDbConfig, public_url: &Url) -> Self {
        Self {
            client: Client::new(config.url.clone(), config.api_token.clone()),
            source: config.source.clone().unwrap_or_else(|| public_url.to_string()),
            start_timeout: config
                .start_timeout_ms
                .map_or(DEFAULT_START_TIMEOUT, Duration::from_millis),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn takes_the_public_url_and_the_default_timeout_unless_configured() {
        let public_url: Url = "https://unicore.example/".parse().unwrap();
        let mut config = EventSourcingDbConfig {
            url: "http://localhost:3000".parse().unwrap(),
            api_token: "token".to_string(),
            source: None,
            start_timeout_ms: None,
        };
        let connection = Connection::from_config(&config, &public_url);
        assert_eq!(connection.source, "https://unicore.example/");
        assert_eq!(connection.start_timeout, DEFAULT_START_TIMEOUT);

        config.source = Some("tag:unicore.example,2026:instance".to_string());
        config.start_timeout_ms = Some(1_000);
        let connection = Connection::from_config(&config, &public_url);
        assert_eq!(connection.source, "tag:unicore.example,2026:instance");
        assert_eq!(connection.start_timeout, Duration::from_secs(1));
    }

    #[test]
    fn debug_shows_the_connection_without_its_api_token_and_url_credentials() {
        let config = EventSourcingDbConfig {
            url: "http://user:url-password@localhost:3000/".parse().unwrap(),
            api_token: "api-token-of-the-test".to_string(),
            source: Some("tag:unicore.example,2026:instance".to_string()),
            start_timeout_ms: None,
        };
        let connection = Connection::from_config(&config, &"https://unicore.example/".parse().unwrap());

        let debug = format!("{connection:?} {connection:#?}");

        assert!(!debug.contains("api-token-of-the-test"), "{debug}");
        assert!(!debug.contains("url-password"), "{debug}");
        assert!(debug.contains("http://localhost:3000"), "{debug}");
        assert!(debug.contains("tag:unicore.example,2026:instance"), "{debug}");
    }
}
