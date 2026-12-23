//! The read model `event-publishers` (`model/event-publishing/read-models.esdm.yaml`), in memory, rebuilt from the
//! first event on every start, and its two queries.
//!
//! It holds one item per publisher that exists, by its ID, with its configuration, header values included; a deleted
//! publisher is taken out. It is bounded by the publishers an API client creates and has not deleted. The queries
//! answer with the header values redacted.

use crate::domain::event_publisher::config::{EventPublisherConfig, EventPublisherFilter};
use crate::publisher::{subjects, PublisherEvent};
use architecturekit::{Envelope, InMemoryView, KeyedView, Projection, Revision, View, ViewError};
use chrono::{DateTime, Utc};
use futures::TryStreamExt as _;
use std::convert::Infallible;

/// A publisher as the routes answer it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PublisherItem {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    pub enabled: bool,
    pub filter: EventPublisherFilter,
    /// `None` only in the default the view starts an item from; every item the projection keeps has one.
    pub config: Option<EventPublisherConfig>,
    pub created_at: DateTime<Utc>,
    pub last_modified_at: DateTime<Utc>,
}

impl PublisherItem {
    /// The item with the values of its headers redacted.
    #[must_use]
    pub fn redacted(mut self) -> Self {
        self.config = self.config.map(|config| config.redacted());
        self
    }
}

/// `event-publishers`: every publisher that exists, by its ID.
#[derive(Debug)]
pub struct EventPublishers {
    pub(crate) view: InMemoryView<String, PublisherItem>,
}

impl EventPublishers {
    /// The view the queries read.
    #[must_use]
    pub fn view(&self) -> &InMemoryView<String, PublisherItem> {
        &self.view
    }
}

impl Default for EventPublishers {
    fn default() -> Self {
        Self {
            view: InMemoryView::new(|item: &PublisherItem| item.id.clone()),
        }
    }
}

impl Projection for EventPublishers {
    type Event = PublisherEvent;
    type Error = ViewError;

    async fn apply(&self, event: Envelope<PublisherEvent>) -> Result<(), ViewError> {
        // The deciders write on the subjects of publishers only.
        let Some(id) = subjects::EVENT_PUBLISHERS.value(&event.subject, "id") else {
            return Ok(());
        };
        let id = id.to_string();
        match &event.data {
            PublisherEvent::Created(created) => {
                self.view.upsert(&id, &event, |item| {
                    *item = PublisherItem {
                        id: id.clone(),
                        name: created.name.clone(),
                        description: created.description.clone(),
                        enabled: created.enabled,
                        filter: created.filter.clone(),
                        config: Some(created.config.clone()),
                        created_at: created.occurred_at,
                        last_modified_at: created.occurred_at,
                    };
                })?;
            }
            PublisherEvent::Updated(updated) => {
                self.view.update(&id, &event, |item| {
                    item.name.clone_from(&updated.name);
                    item.description.clone_from(&updated.description);
                    item.enabled = updated.enabled;
                    item.filter.clone_from(&updated.filter);
                    item.config = Some(updated.config.clone());
                    item.last_modified_at = updated.occurred_at;
                })?;
            }
            PublisherEvent::Activated(activated) => {
                self.view.update(&id, &event, |item| {
                    item.enabled = true;
                    item.filter.clone_from(&activated.filter);
                    item.config = Some(activated.config.clone());
                    item.last_modified_at = activated.occurred_at;
                })?;
            }
            PublisherEvent::Deactivated(deactivated) => {
                self.view.update(&id, &event, |item| {
                    item.enabled = false;
                    item.last_modified_at = deactivated.occurred_at;
                })?;
            }
            PublisherEvent::Deleted(_) => {
                self.view.delete(&id, &event);
            }
        }
        Ok(())
    }

    fn seen(&self, event_id: Revision) {
        self.view.seen(event_id);
    }
}

/// `get-event-publisher-by-id`: the publisher `id`, its header values redacted.
///
/// # Errors
///
/// If the view fails.
pub async fn event_publisher<V: KeyedView<str, PublisherItem, Error = Infallible>>(
    view: &V,
    id: &str,
) -> Result<Option<PublisherItem>, Infallible> {
    Ok(view.get(id).await?.map(PublisherItem::redacted))
}

/// `get-event-publisher-list`: every publisher, by creation and then ID, its header values redacted.
///
/// # Errors
///
/// If the view fails.
pub async fn event_publishers<V: View<PublisherItem, Error = Infallible>>(
    view: &V,
) -> Result<Vec<PublisherItem>, Infallible> {
    let mut items: Vec<PublisherItem> = view.all().try_collect().await?;
    items.sort_by(|a, b| a.created_at.cmp(&b.created_at).then_with(|| a.id.cmp(&b.id)));
    Ok(items.into_iter().map(PublisherItem::redacted).collect())
}
