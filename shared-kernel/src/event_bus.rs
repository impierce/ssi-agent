//! The integration events as the application hands them on:
//!
//! - the CNCF [`CloudEvent`] v1.0 envelope of an integration event;
//! - [`EventFilter`] for filtering integration events by source, type, subject, and time ranges;
//! - the port [`EventBus`], which the integration event stream of the application implements and the workers of the
//!   event publishers and the server-sent events subscribe through.

use chrono::{DateTime, Utc};
use futures::stream::Stream;
use serde::{Deserialize, Serialize};
use std::pin::Pin;
use thiserror::Error;

#[allow(clippy::doc_markdown)]
/// CNCF CloudEvents extension attributes.
///
/// Field names strictly follow the CloudEvents v1.0.2 specification:
/// lowercase alphanumeric characters (`[a-z0-9]`) only without separators.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, utoipa::ToSchema)]
pub struct Extension {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub callerid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub callertype: Option<String>,
}

impl Extension {
    #[must_use]
    pub fn new(callerid: Option<String>, callertype: Option<String>) -> Self {
        Self { callerid, callertype }
    }
}

#[allow(clippy::doc_markdown)]
/// A CNCF CloudEvent envelope (v1.0 spec).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, utoipa::ToSchema)]
pub struct CloudEvent {
    pub id: String,
    pub source: String,
    pub specversion: String,
    #[serde(rename = "type")]
    #[schema(example = "com.impierce.unicore.issuance.credential.offered")]
    pub event_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub datacontenttype: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dataschema: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
    #[serde(flatten)]
    #[schema(inline)]
    pub extension: Extension,
}

impl CloudEvent {
    pub fn new(event_type: impl Into<String>, source: impl Into<String>) -> Self {
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            source: source.into(),
            specversion: "1.0".to_string(),
            event_type: event_type.into(),
            datacontenttype: Some("application/json".to_string()),
            dataschema: None,
            subject: None,
            time: Some(Utc::now()),
            data: None,
            extension: Extension::default(),
        }
    }

    #[must_use]
    pub fn with_id(mut self, id: impl Into<String>) -> Self {
        self.id = id.into();
        self
    }

    #[must_use]
    pub fn with_time(mut self, time: DateTime<Utc>) -> Self {
        self.time = Some(time);
        self
    }

    #[must_use]
    pub fn with_data(mut self, data: serde_json::Value) -> Self {
        self.data = Some(data);
        self
    }

    #[must_use]
    pub fn with_subject(mut self, subject: impl Into<String>) -> Self {
        self.subject = Some(subject.into());
        self
    }

    #[must_use]
    pub fn with_caller(mut self, id: Option<String>, caller_type: Option<String>) -> Self {
        self.extension.callerid = id;
        self.extension.callertype = caller_type;
        self
    }

    #[must_use]
    pub fn with_extension(mut self, extension: Extension) -> Self {
        self.extension = extension;
        self
    }
}

/// Criteria for filtering events on the event bus.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct EventFilter {
    pub event_types: Vec<String>,
    pub sources: Vec<String>,
    pub subject: Option<String>,
    pub since: Option<DateTime<Utc>>,
    pub until: Option<DateTime<Utc>>,
}

impl EventFilter {
    /// Returns `true` if `event_type` matches this filter's `event_types` criterion
    /// (or if `self.event_types` is empty).
    #[must_use]
    pub fn matches_event_type(&self, event_type: &str) -> bool {
        self.event_types.is_empty()
            || self.event_types.iter().any(|pattern| {
                if pattern == "*" || pattern.eq_ignore_ascii_case(event_type) {
                    return true;
                }
                let event_suffix = event_type.strip_prefix("com.impierce.unicore.").unwrap_or(event_type);
                if let Some(prefix) = pattern.strip_suffix(".*") {
                    let prefix_dot = format!("{}.", prefix.to_ascii_lowercase());
                    if event_type.to_ascii_lowercase().starts_with(&prefix_dot)
                        || event_suffix.to_ascii_lowercase().starts_with(&prefix_dot)
                    {
                        return true;
                    }
                }
                event_suffix.eq_ignore_ascii_case(pattern)
            })
    }

    /// Returns `true` if `source` matches this filter's `sources` criterion
    /// (or if `self.sources` is empty).
    #[must_use]
    pub fn matches_source(&self, source: &str) -> bool {
        self.sources.is_empty()
            || self.sources.iter().any(|source_pattern| {
                let pattern_norm = source_pattern.trim_start_matches("/services/").trim_matches('/');
                let event_source_norm = source.trim_start_matches("/services/").trim_matches('/');
                source_pattern.eq_ignore_ascii_case(source) || pattern_norm.eq_ignore_ascii_case(event_source_norm)
            })
    }

    #[must_use]
    pub fn matches(&self, event: &CloudEvent) -> bool {
        if !self.matches_event_type(&event.event_type) {
            return false;
        }
        if !self.matches_source(&event.source) {
            return false;
        }
        if let Some(ref target_subject) = self.subject {
            if event.subject.as_ref() != Some(target_subject) {
                return false;
            }
        }
        if let Some(since) = self.since {
            match event.time {
                Some(event_time) if event_time < since => return false,
                None => return false,
                _ => {}
            }
        }
        if let Some(until) = self.until {
            match event.time {
                Some(event_time) if event_time > until => return false,
                None => return false,
                _ => {}
            }
        }
        true
    }
}

#[derive(Error, Debug, Clone)]
pub enum EventBusError {
    #[error("Subscriber lagged behind by {0} events")]
    Lagged(u64),
    /// Reserved for implementations of [`EventBus`] whose stream can end; the integration event stream of the
    /// application never ends it.
    #[error("Event bus stream closed")]
    Closed,
}

pub type BusEventStream = Pin<Box<dyn Stream<Item = Result<CloudEvent, EventBusError>> + Send>>;

/// Port for subscribing to the integration events.
pub trait EventBus: Send + Sync {
    fn subscribe(&self, filter: EventFilter) -> BusEventStream;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_cloud_event(
        aggregate_type: &str,
        aggregate_id: &str,
        sequence: usize,
        event_type: &str,
        payload: serde_json::Value,
        occurred_at: Option<DateTime<Utc>>,
    ) -> CloudEvent {
        let mut cloud_event = CloudEvent::new(event_type, format!("/services/{aggregate_type}"))
            .with_id(format!("{aggregate_type}:{aggregate_id}:{sequence}"))
            .with_subject(aggregate_id)
            .with_data(payload);
        cloud_event.time = occurred_at.or_else(|| Some(Utc::now()));
        cloud_event
    }

    #[test]
    fn test_event_filter() {
        let event = sample_cloud_event(
            "issuance",
            "cred-1",
            1,
            "com.impierce.unicore.issuance.credential.issued",
            serde_json::json!({}),
            Some(Utc::now()),
        );

        // Exact URI match
        let f1 = EventFilter {
            sources: vec!["/services/issuance".to_string()],
            ..Default::default()
        };
        assert!(f1.matches(&event));

        // Bare service name without /services/ prefix
        let f2 = EventFilter {
            sources: vec!["issuance".to_string()],
            ..Default::default()
        };
        assert!(f2.matches(&event));

        // Non-matching source
        let f3 = EventFilter {
            sources: vec!["/services/verification".to_string()],
            ..Default::default()
        };
        assert!(!f3.matches(&event));

        // Substring non-match: "iss" should not match "/services/issuance"
        let f4 = EventFilter {
            sources: vec!["iss".to_string()],
            ..Default::default()
        };
        assert!(!f4.matches(&event));

        // Type filter matching full type, prefix wildcard, and suffix after com.impierce.unicore.
        let f5 = EventFilter {
            event_types: vec!["com.impierce.unicore.issuance.credential.issued".to_string()],
            ..Default::default()
        };
        assert!(f5.matches(&event));

        let f6 = EventFilter {
            event_types: vec!["com.impierce.unicore.issuance.*".to_string()],
            ..Default::default()
        };
        assert!(f6.matches(&event));

        let f6_suffix = EventFilter {
            event_types: vec!["issuance.credential.issued".to_string()],
            ..Default::default()
        };
        assert!(f6_suffix.matches(&event));

        // Partial non-suffix match should not match
        let f7 = EventFilter {
            event_types: vec!["issued".to_string()],
            ..Default::default()
        };
        assert!(!f7.matches(&event));

        // Timeless event does not match when since is set
        let mut timeless_event = CloudEvent::new("com.impierce.unicore.test", "/services/test");
        timeless_event.time = None;
        let f8 = EventFilter {
            since: Some(Utc::now()),
            ..Default::default()
        };
        assert!(!f8.matches(&timeless_event));
    }

    #[test]
    fn test_cloud_event_extension_flattening() {
        let event = CloudEvent::new("com.impierce.unicore.test", "/services/test")
            .with_caller(Some("user-123".into()), Some("user".into()));

        let json = serde_json::to_value(&event).unwrap();
        assert_eq!(json.get("callerid"), Some(&serde_json::json!("user-123")));
        assert_eq!(json.get("callertype"), Some(&serde_json::json!("user")));
        assert!(json.get("extension").is_none());

        let deserialized: CloudEvent = serde_json::from_value(json).unwrap();
        assert_eq!(deserialized.extension.callerid.as_deref(), Some("user-123"));
        assert_eq!(deserialized.extension.callertype.as_deref(), Some("user"));
    }

    #[test]
    fn test_cloud_event_deserialization_without_extension() {
        let json = serde_json::json!({
            "id": "event-1",
            "source": "/services/test",
            "specversion": "1.0",
            "type": "com.impierce.unicore.test",
        });

        let deserialized: CloudEvent = serde_json::from_value(json).unwrap();
        assert_eq!(deserialized.extension.callerid, None);
        assert_eq!(deserialized.extension.callertype, None);
    }
}
