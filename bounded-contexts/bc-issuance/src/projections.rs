//! The read models of the issuance context that the facade keeps, in memory: those of the queries that list, or look
//! up by something other than the ID a subject is named by. Each projection reads the subjects of one aggregate and
//! keeps one item per instance, by the ID its events carry, in the order of the first event of each. They are rebuilt
//! from the first event on every start. What each holds and what bounds it is in `model/issuance/FINDINGS.md`,
//! section 8.

use crate::public_offer::PublicOfferEvent;
use crate::queries::{PublicOfferItem, ReissuanceItem, StatusListItem};
use crate::reissuance::ReissuanceEvent;
use crate::status_list::StatusListEvent;
use architecturekit::{Envelope, InMemoryView, Projection, Revision, ViewError};

/// `public-offers`, for `list-public-offers`: every public offer by its offer ID, deleted ones included, which the
/// list leaves out.
#[derive(Debug)]
pub struct PublicOffers {
    pub(crate) view: InMemoryView<String, PublicOfferItem>,
}

impl Default for PublicOffers {
    fn default() -> Self {
        Self {
            view: InMemoryView::new(|item: &PublicOfferItem| item.id.clone()),
        }
    }
}

impl Projection for PublicOffers {
    type Event = PublicOfferEvent;
    type Error = ViewError;

    /// A change of a public offer that was never created, which the deciders do not write, adds nothing.
    async fn apply(&self, event: Envelope<PublicOfferEvent>) -> Result<(), ViewError> {
        let offer_id = event.data.offer_id().to_string();
        if let PublicOfferEvent::Created(created) = &event.data {
            self.view.upsert(&offer_id, &event, |item| {
                *item = PublicOfferItem {
                    id: created.offer_id.clone(),
                    template_id: created.template_id.clone(),
                    active: true,
                    deleted: false,
                    created_at: Some(created.created_at),
                };
            })?;
            return Ok(());
        }
        self.view.update(&offer_id, &event, |item| match &event.data {
            PublicOfferEvent::TakenOffline(_) => item.active = false,
            PublicOfferEvent::TakenOnline(_) => item.active = true,
            PublicOfferEvent::Deleted(_) => item.deleted = true,
            PublicOfferEvent::Created(_) => {}
        })?;
        Ok(())
    }

    fn seen(&self, event_id: Revision) {
        self.view.seen(event_id);
    }
}

/// `reissuances`, for `list-credential-reissuances`: every reissuance by its ID.
#[derive(Debug)]
pub struct Reissuances {
    pub(crate) view: InMemoryView<String, ReissuanceItem>,
}

impl Default for Reissuances {
    fn default() -> Self {
        Self {
            view: InMemoryView::new(|item: &ReissuanceItem| item.id.clone()),
        }
    }
}

impl Projection for Reissuances {
    type Event = ReissuanceEvent;
    type Error = ViewError;

    async fn apply(&self, event: Envelope<ReissuanceEvent>) -> Result<(), ViewError> {
        let ReissuanceEvent::Created(created) = &event.data;
        self.view.upsert(&created.reissuance_id, &event, |item| {
            *item = ReissuanceItem::from(created);
        })?;
        Ok(())
    }

    fn seen(&self, event_id: Revision) {
        self.view.seen(event_id);
    }
}

/// `status-lists`, for `list-status-lists`, which the index allocation reads to find a list with room: every status
/// list by its ID, with its entries and the indices in use.
#[derive(Debug)]
pub struct StatusLists {
    pub(crate) view: InMemoryView<String, StatusListItem>,
}

impl Default for StatusLists {
    fn default() -> Self {
        Self {
            view: InMemoryView::new(|item: &StatusListItem| item.id.clone()),
        }
    }
}

impl Projection for StatusLists {
    type Event = StatusListEvent;
    type Error = ViewError;

    async fn apply(&self, event: Envelope<StatusListEvent>) -> Result<(), ViewError> {
        match &event.data {
            StatusListEvent::Created(created) => {
                self.view.upsert(&created.id, &event, |item| {
                    *item = StatusListItem {
                        id: created.id.clone(),
                        list: created.status_list.clone(),
                        used_indices: created.used_indices.clone(),
                    };
                })?;
            }
            StatusListEvent::IndexAdded(added) => {
                self.view.upsert(&added.id, &event, |item| {
                    *item = StatusListItem {
                        id: added.id.clone(),
                        list: added.status_list.clone(),
                        used_indices: added.used_indices.clone(),
                    };
                })?;
            }
            StatusListEvent::IndexUpdated(updated) => {
                self.view.upsert(&updated.id, &event, |item| {
                    item.id.clone_from(&updated.id);
                    item.list = updated.status_list.clone();
                })?;
            }
        }
        Ok(())
    }

    fn seen(&self, event_id: Revision) {
        self.view.seen(event_id);
    }
}
