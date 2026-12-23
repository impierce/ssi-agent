//! The read models of the library context (`model/library/read-models.esdm.yaml`), in memory, rebuilt from the first
//! event on every start. Each projection reads the subjects of one aggregate, and takes the ID of an item from the
//! subject of the event; an event on any other subject below the same root is skipped.
//!
//! The time of a change is the time `EventSourcingDB` stored its event at, from the envelope: `modified_at` of a
//! template, as RFC 3339, and of a catalog.

use crate::catalog::CatalogEvent;
use crate::subjects::{CATALOGS, TEMPLATES};
use crate::template::{apply, TemplateEvent};
use crate::values::{CatalogDisplay, CatalogVisibility, Status};
use crate::views::{CatalogView, Template};
use architecturekit::{Envelope, InMemoryView, Projection, Revision, ViewError};
use chrono::{DateTime, Utc};

/// An item of `templates`: a template, as the `cqrs-es` implementation before the cut-over keeps it, with the time of its last change. A deleted
/// template is kept with the status `deleted`, which the queries treat as missing.
#[derive(Clone, Debug, Default)]
pub struct TemplateItem {
    pub template: Template,
    /// The time of the last change, by which the list is ordered.
    pub changed_at: Option<DateTime<Utc>>,
}

impl TemplateItem {
    /// Takes the item one event further, at `time`. The ID is not taken from the event: the projection takes it from
    /// the subject, a caller that loads one template knows it.
    pub fn apply(&mut self, event: &TemplateEvent, time: DateTime<Utc>) {
        apply(&mut self.template, event);
        // Deleting a template keeps the time of its last change, as the `cqrs-es` implementation before the cut-over does.
        if !matches!(event, TemplateEvent::Deleted(_)) {
            self.changed_at = Some(time);
            self.template.modified_at = Some(time.to_rfc3339());
        }
    }

    /// Whether the template is deleted, with `delete-template` or the status `deleted`.
    #[must_use]
    pub fn is_deleted(&self) -> bool {
        self.template.status == Status::Deleted
    }
}

/// `templates`: every template, by ID.
#[derive(Debug)]
pub struct Templates {
    pub(crate) view: InMemoryView<String, TemplateItem>,
}

impl Default for Templates {
    fn default() -> Self {
        Self {
            view: InMemoryView::new(|item: &TemplateItem| item.template.template_id.clone()),
        }
    }
}

impl Projection for Templates {
    type Event = TemplateEvent;
    type Error = ViewError;

    async fn apply(&self, event: Envelope<TemplateEvent>) -> Result<(), ViewError> {
        let Some(id) = TEMPLATES.value(&event.subject, "template_id") else {
            return Ok(());
        };
        match &event.data {
            // A second creation, which `bc-library` refuses, would replace every field, as in the `cqrs-es` implementation before the cut-over.
            TemplateEvent::Created(_) => self.view.upsert(id, &event, |item| {
                item.apply(&event.data, event.time);
                id.clone_into(&mut item.template.template_id);
            }),
            _ => self.view.update(id, &event, |item| item.apply(&event.data, event.time)),
        }?;
        Ok(())
    }

    fn seen(&self, event_id: Revision) {
        self.view.seen(event_id);
    }
}

/// An item of `catalogs`: a catalog, as the `cqrs-es` implementation before the cut-over shows it, with the event that created it.
#[derive(Clone, Debug)]
pub struct CatalogItem {
    pub catalog: CatalogView,
    /// The ID of the event that created the catalog, by which the list is ordered.
    pub created_at: Option<Revision>,
}

impl Default for CatalogItem {
    fn default() -> Self {
        Self {
            catalog: CatalogView {
                catalog_id: String::new(),
                display: CatalogDisplay::default(),
                template_ids: Vec::new(),
                visibility: CatalogVisibility::default(),
                modified_at: DateTime::<Utc>::UNIX_EPOCH,
                deleted: false,
            },
            created_at: None,
        }
    }
}

/// The types in the items do not implement `PartialEq`; items are equal if they serialize alike.
fn same(left: &impl serde::Serialize, right: &impl serde::Serialize) -> bool {
    serde_json::to_value(left).ok() == serde_json::to_value(right).ok()
}

impl PartialEq for TemplateItem {
    fn eq(&self, other: &Self) -> bool {
        self.changed_at == other.changed_at && same(&self.template, &other.template)
    }
}

impl PartialEq for CatalogItem {
    fn eq(&self, other: &Self) -> bool {
        self.created_at == other.created_at && same(&self.catalog, &other.catalog)
    }
}

impl CatalogItem {
    /// Takes the item one event further, at `time`.
    pub(crate) fn apply(&mut self, event: &CatalogEvent, time: DateTime<Utc>) {
        let catalog = &mut self.catalog;
        catalog.modified_at = time;
        match event {
            CatalogEvent::Created(created) => {
                catalog.display.clone_from(&created.display);
                catalog.visibility.clone_from(&created.visibility);
            }
            CatalogEvent::AppearanceChanged(changed) => catalog.display.clone_from(&changed.display),
            CatalogEvent::MadePublic(made) => catalog.visibility.clone_from(&made.visibility),
            CatalogEvent::MadePrivate(made) => catalog.visibility.clone_from(&made.visibility),
            CatalogEvent::TemplateIdsAdded(added) => catalog.template_ids.extend(added.template_ids.iter().cloned()),
            CatalogEvent::TemplateIdsRemoved(removed) => {
                catalog.template_ids.retain(|id| !removed.template_ids.contains(id));
            }
            CatalogEvent::Deleted(_) => catalog.deleted = true,
        }
    }
}

/// `catalogs`: every catalog, by ID.
#[derive(Debug)]
pub struct Catalogs {
    pub(crate) view: InMemoryView<String, CatalogItem>,
}

impl Default for Catalogs {
    fn default() -> Self {
        Self {
            view: InMemoryView::new(|item: &CatalogItem| item.catalog.catalog_id.clone()),
        }
    }
}

impl Projection for Catalogs {
    type Event = CatalogEvent;
    type Error = ViewError;

    async fn apply(&self, event: Envelope<CatalogEvent>) -> Result<(), ViewError> {
        let Some(id) = CATALOGS.value(&event.subject, "catalog_id") else {
            return Ok(());
        };
        match &event.data {
            CatalogEvent::Created(_) => self.view.upsert(id, &event, |item| {
                id.clone_into(&mut item.catalog.catalog_id);
                item.created_at.get_or_insert(event.id);
                item.apply(&event.data, event.time);
            }),
            _ => self.view.update(id, &event, |item| item.apply(&event.data, event.time)),
        }?;
        Ok(())
    }

    fn seen(&self, event_id: Revision) {
        self.view.seen(event_id);
    }
}
