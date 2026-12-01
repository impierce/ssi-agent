use crate::domain::event_publisher::{
    aggregate::EventPublisher,
    config::{EventPublisherConfig, EventPublisherFilter},
    event::EventPublisherEvent,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use shared_kernel::{
    cqrs_es::{EventEnvelope, View},
    strum,
    view_repository::SoftDeletable,
};

#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq, strum::Display)]
#[serde(rename_all = "UPPERCASE")]
#[strum(serialize_all = "UPPERCASE")]
pub enum Status {
    Configured,
    #[default]
    None,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct EventPublisherView {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    pub enabled: bool,
    pub filter: EventPublisherFilter,
    pub config: Option<EventPublisherConfig>,
    pub view_status: Status,
    pub created_at: DateTime<Utc>,
    pub last_modified_at: DateTime<Utc>,
}

impl EventPublisherView {
    /// Returns a copy of this view with sensitive fields (such as HTTP webhook header values) redacted.
    #[must_use]
    pub fn redacted(mut self) -> Self {
        self.config = self.config.map(|config| config.redacted());
        self
    }

    /// Returns `true` if this view represents an active (non-deleted) publisher matching `aggregate_id`.
    #[must_use]
    pub(crate) fn is_healthy_for(&self, aggregate_id: &str) -> bool {
        !self.is_deleted() && self.id == aggregate_id
    }
}

impl View<EventPublisher> for EventPublisherView {
    fn update(&mut self, event: &EventEnvelope<EventPublisher>) {
        match &event.payload {
            EventPublisherEvent::EventPublisherCreated {
                id,
                name,
                description,
                enabled,
                filter,
                config,
                occurred_at,
            } => {
                self.id.clone_from(id);
                self.name.clone_from(name);
                self.description.clone_from(description);
                self.enabled = *enabled;
                self.filter.clone_from(filter);
                self.config = Some(config.clone());
                self.view_status = Status::Configured;
                self.created_at = *occurred_at;
                self.last_modified_at = *occurred_at;
            }
            EventPublisherEvent::EventPublisherUpdated {
                name,
                description,
                enabled,
                filter,
                config,
                occurred_at,
            } => {
                if !self.is_healthy_for(&event.aggregate_id) {
                    return;
                }
                self.name.clone_from(name);
                self.description.clone_from(description);
                self.enabled = *enabled;
                self.filter.clone_from(filter);
                self.config = Some(config.clone());
                self.last_modified_at = *occurred_at;
            }
            EventPublisherEvent::EventPublisherActivated {
                filter,
                config,
                occurred_at,
            } => {
                if !self.is_healthy_for(&event.aggregate_id) {
                    return;
                }
                self.enabled = true;
                self.filter.clone_from(filter);
                self.config = Some(config.clone());
                self.last_modified_at = *occurred_at;
            }
            EventPublisherEvent::EventPublisherDeactivated { occurred_at } => {
                if !self.is_healthy_for(&event.aggregate_id) {
                    return;
                }
                self.enabled = false;
                self.last_modified_at = *occurred_at;
            }
            EventPublisherEvent::EventPublisherDeleted { occurred_at } => {
                self.enabled = false;
                self.config = None;
                self.view_status = Status::None;
                self.last_modified_at = *occurred_at;
            }
        }
    }
}

impl SoftDeletable for EventPublisherView {
    fn is_deleted(&self) -> bool {
        matches!(self.view_status, Status::None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::event_publisher::config::HttpPublisherConfig;
    use chrono::Utc;
    use std::collections::{BTreeMap, HashMap};

    #[test]
    fn non_created_events_do_not_mutate_uncreated_or_deleted_publisher_view() {
        let now = Utc::now();
        let mut headers = BTreeMap::new();
        headers.insert(
            "authorization".to_string(),
            "Bearer secret-should-not-persist".to_string(),
        );
        let filter = EventPublisherFilter {
            types: vec!["test.zombie.view".to_string()],
        };
        let config = EventPublisherConfig::Http(HttpPublisherConfig {
            target_url: "https://example.test/hook".to_string(),
            headers: Some(headers),
        });

        let mut view = EventPublisherView::default();
        for (sequence, payload) in [
            (
                2,
                EventPublisherEvent::EventPublisherUpdated {
                    name: "Zombie".to_string(),
                    description: Some("Should not be written".to_string()),
                    enabled: true,
                    filter: filter.clone(),
                    config: config.clone(),
                    occurred_at: now,
                },
            ),
            (
                3,
                EventPublisherEvent::EventPublisherActivated {
                    filter,
                    config,
                    occurred_at: now,
                },
            ),
            (4, EventPublisherEvent::EventPublisherDeactivated { occurred_at: now }),
        ] {
            view.update(&EventEnvelope {
                aggregate_id: "pub-uncreated".to_string(),
                sequence,
                payload,
                metadata: HashMap::new(),
            });
            assert!(view.is_deleted());
            assert_eq!(view.id, "");
            assert_eq!(view.name, "");
            assert!(view.config.is_none());
            assert!(!view.enabled);
        }
    }
}
