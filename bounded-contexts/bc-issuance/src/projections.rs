//! The read models of the issuance context that the facade keeps, in memory: those of the queries that list, or look
//! up by something other than the ID a subject is named by. Each projection reads the subjects of one aggregate and
//! keeps one item per instance, by the ID its events carry, in the order of the first event of each. They are rebuilt
//! from the first event on every start. What each holds and what bounds it is in `model/issuance/FINDINGS.md`,
//! section 8.

use crate::credential::{Credential, CredentialEvent};
use crate::offer::{Offer, OfferEvent};
use crate::public_offer::PublicOfferEvent;
use crate::queries::{PublicOfferItem, ReissuanceItem, StatusListItem};
use crate::reissuance::ReissuanceEvent;
use crate::server_config::{ServerConfig, ServerConfigEvent};
use crate::status_list::StatusListEvent;
use architecturekit::{Envelope, InMemoryView, Projection, Revision, State as _, ViewError};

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

/// `credentials`, for `list-credentials` and the notification endpoint, which finds a credential by its notification
/// ID: every credential by its ID, as its state.
#[derive(Debug)]
pub struct Credentials {
    pub(crate) view: InMemoryView<String, Credential>,
}

impl Default for Credentials {
    fn default() -> Self {
        Self {
            view: InMemoryView::new(|item: &Credential| item.credential_id.clone()),
        }
    }
}

impl Projection for Credentials {
    type Event = CredentialEvent;
    type Error = ViewError;

    async fn apply(&self, event: Envelope<CredentialEvent>) -> Result<(), ViewError> {
        let credential_id = event.data.credential_id().to_string();
        self.view.upsert(&credential_id, &event, |item| {
            *item = std::mem::take(item).evolve(&event.data);
        })?;
        Ok(())
    }

    fn seen(&self, event_id: Revision) {
        self.view.seen(event_id);
    }
}

/// `offers`, for `list-offers`, the token endpoint of the authorization context, which finds an offer by its
/// pre-authorized code, and the number of issuances of the list of public offers: every offer by its ID, as its state.
#[derive(Debug)]
pub struct Offers {
    pub(crate) view: InMemoryView<String, Offer>,
}

impl Default for Offers {
    fn default() -> Self {
        Self {
            view: InMemoryView::new(|item: &Offer| item.offer_id.clone()),
        }
    }
}

impl Projection for Offers {
    type Event = OfferEvent;
    type Error = ViewError;

    async fn apply(&self, event: Envelope<OfferEvent>) -> Result<(), ViewError> {
        let offer_id = event.data.offer_id().to_string();
        self.view.upsert(&offer_id, &event, |item| {
            *item = std::mem::take(item).evolve(&event.data);
        })?;
        Ok(())
    }

    fn seen(&self, event_id: Revision) {
        self.view.seen(event_id);
    }
}

/// `server-configs`, for the public metadata routes, which are frequent: the one server config, as its state. Every
/// decision reads the state from the store instead.
#[derive(Debug)]
pub struct ServerConfigs {
    pub(crate) view: InMemoryView<String, ServerConfig>,
}

impl Default for ServerConfigs {
    fn default() -> Self {
        Self {
            view: InMemoryView::new(|_: &ServerConfig| crate::subjects::SERVER_CONFIG_ID.to_string()),
        }
    }
}

impl Projection for ServerConfigs {
    type Event = ServerConfigEvent;
    type Error = ViewError;

    async fn apply(&self, event: Envelope<ServerConfigEvent>) -> Result<(), ViewError> {
        self.view.upsert(crate::subjects::SERVER_CONFIG_ID, &event, |item| {
            *item = std::mem::take(item).evolve(&event.data);
        })?;
        Ok(())
    }

    fn seen(&self, event_id: Revision) {
        self.view.seen(event_id);
    }
}
