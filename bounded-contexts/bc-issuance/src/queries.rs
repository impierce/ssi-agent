//! The queries of `model/issuance/queries.esdm.yaml` that this crate answers. A query that looks up one instance by the
//! ID its subject is named by is answered from the state of that subject, which [`crate::facade::Issuance`] loads; a
//! query that lists, or looks up by something else, reads a read model of [`crate::projections`].

use crate::nonce::Nonce;
use crate::public_offer::PublicOffer;
use crate::reissuance::{Reissuance, ReissuanceCreated};
use crate::status_list::StatusListState;
use architecturekit::View;
use chrono::{DateTime, Utc};
use futures::TryStreamExt as _;
use identity_kit::status_list::StatusList;
use serde::{Deserialize, Serialize};
use std::convert::Infallible;

/// The answer of `get-nonce`: the nonce and whether it was redeemed.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NonceItem {
    pub c_nonce: String,
    pub is_redeemed: bool,
}

/// `get-nonce`, from the state of the nonce's subject: `None` for a nonce with no event; a nonce only redeemed, which
/// the deciders never write, has an empty `c_nonce`. No use case reads it.
#[must_use]
pub fn nonce(state: &Nonce) -> Option<NonceItem> {
    (state.c_nonce.is_some() || state.is_redeemed).then(|| NonceItem {
        c_nonce: state.c_nonce.clone().unwrap_or_default(),
        is_redeemed: state.is_redeemed,
    })
}

/// The answer of `get-public-offer`, and an item of the `public-offers` read model: the public offer of the offer `id`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct PublicOfferItem {
    /// The ID of the offer.
    pub id: String,
    pub template_id: String,
    pub active: bool,
    pub deleted: bool,
    pub created_at: Option<DateTime<Utc>>,
}

/// `get-public-offer`, from the state of the public offer's subject: `None` if the offer is no public offer. A deleted
/// public offer is answered, so that the offer stays a public offer that cannot be resolved.
#[must_use]
pub fn public_offer(state: &PublicOffer) -> Option<PublicOfferItem> {
    state.offer_id.as_ref().map(|offer_id| PublicOfferItem {
        id: offer_id.clone(),
        template_id: state.template_id.clone(),
        active: state.active,
        deleted: state.deleted,
        created_at: state.created_at,
    })
}

/// Whether a public offer is online and not deleted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PublicOfferStatus {
    Active,
    Inactive,
}

/// An entry of `list-public-offers`, in the shape `GET /v0/get-all-public-offers` answers.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicOfferSummary {
    pub id: String,
    pub template_id: String,
    /// The number of credential responses of the offer. The offers are not in this crate yet; until they are, 0.
    pub amount_issued: u32,
    pub status: PublicOfferStatus,
}

/// `list-public-offers`: every public offer that is not deleted, newest first by its creation.
pub async fn list_public_offers<V: View<PublicOfferItem, Error = Infallible>>(view: &V) -> Vec<PublicOfferSummary> {
    let Ok(items) = view.all().try_collect::<Vec<_>>().await;
    items
        .into_iter()
        .rev()
        .filter(|item| !item.deleted)
        .map(|item| PublicOfferSummary {
            status: if item.active {
                PublicOfferStatus::Active
            } else {
                PublicOfferStatus::Inactive
            },
            id: item.id,
            template_id: item.template_id,
            amount_issued: 0,
        })
        .collect()
}

/// The answer of `get-credential-reissuance`, and an item of the `reissuances` read model: the fields of a
/// reissuance, its ID as `id`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ReissuanceItem {
    pub id: String,
    pub original_credential_id: String,
    pub new_credential_id: String,
    pub offer_id: String,
    pub credential_configuration_id: String,
    pub reason: Option<String>,
    pub trigger_type: Option<String>,
    pub triggered_by: Option<String>,
    pub created_at: Option<DateTime<Utc>>,
}

impl From<&ReissuanceCreated> for ReissuanceItem {
    fn from(created: &ReissuanceCreated) -> Self {
        Self {
            id: created.reissuance_id.clone(),
            original_credential_id: created.original_credential_id.clone(),
            new_credential_id: created.new_credential_id.clone(),
            offer_id: created.offer_id.clone(),
            credential_configuration_id: created.credential_configuration_id.clone(),
            reason: created.reason.clone(),
            trigger_type: created.trigger_type.clone(),
            triggered_by: created.triggered_by.clone(),
            created_at: Some(created.created_at),
        }
    }
}

/// `get-credential-reissuance`, from the state of the reissuance's subject: `None` for one never created.
#[must_use]
pub fn reissuance(state: &Reissuance) -> Option<ReissuanceItem> {
    state.record.as_ref().map(ReissuanceItem::from)
}

/// `list-credential-reissuances`: every reissuance, in the order of their creation.
pub async fn list_reissuances<V: View<ReissuanceItem, Error = Infallible>>(view: &V) -> Vec<ReissuanceItem> {
    let Ok(items) = view.all().try_collect::<Vec<_>>().await;
    items
}

/// The answer of `get-status-list`, and an item of the `status-lists` read model: a list, its entries and the indices
/// in use.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StatusListItem {
    pub id: String,
    pub list: StatusList,
    pub used_indices: Vec<usize>,
}

impl Default for StatusListItem {
    fn default() -> Self {
        Self {
            id: String::new(),
            list: crate::status_list::empty_list(),
            used_indices: vec![],
        }
    }
}

/// `get-status-list`, from the state of the list's subject: `None` for a list never created.
#[must_use]
pub fn status_list(state: &StatusListState) -> Option<StatusListItem> {
    state.id.as_ref().map(|id| StatusListItem {
        id: id.clone(),
        list: state.list.clone(),
        used_indices: state.used_indices.clone(),
    })
}

/// `list-status-lists`: every status list, in the order of their creation.
pub async fn list_status_lists<V: View<StatusListItem, Error = Infallible>>(view: &V) -> Vec<StatusListItem> {
    let Ok(items) = view.all().try_collect::<Vec<_>>().await;
    items
}
