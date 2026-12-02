//! The queries of `model/issuance/queries.esdm.yaml` that this crate answers. A query that looks up one instance by the
//! ID its subject is named by is answered from the state of that subject, which [`crate::facade::Issuance`] loads; a
//! query that lists, or looks up by something else, reads a read model of [`crate::projections`].

use crate::nonce::Nonce;
use serde::{Deserialize, Serialize};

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
