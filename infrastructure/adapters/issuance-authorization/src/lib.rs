//! The offers of the issuance context, as the authorization context's port [`Offers`] asks for them: read from the
//! views of issuance as the token endpoint read them before the authorization context moved to `EventSourcingDB`.

use agent_issuance::state::IssuanceState;
use agent_shared::handlers::public_query_handler;
use async_trait::async_trait;
use bc_authorization::ports::{Offers, PreAuthorizedOffer, PublicOffer};
use std::sync::Arc;

/// The offers of `issuance_state`.
pub struct IssuanceOffers(pub Arc<IssuanceState>);

#[async_trait]
impl Offers for IssuanceOffers {
    async fn by_pre_authorized_code(&self, pre_authorized_code: &str) -> anyhow::Result<Option<PreAuthorizedOffer>> {
        Ok(public_query_handler("all_offers", &self.0.query.all_offers)
            .await?
            .and_then(|all_offers_view| {
                all_offers_view
                    .offers
                    .into_values()
                    .find(|offer| offer.pre_authorized_code == pre_authorized_code)
            })
            .map(|offer| PreAuthorizedOffer {
                offer_id: offer.offer_id,
                tx_code: offer.tx_code,
            }))
    }

    async fn public_offer(&self, offer_id: &str) -> anyhow::Result<Option<PublicOffer>> {
        // TODO: This mirrors the `public_offer_aggregate_id()`. Aggregate IDs should be generated in a consistent way in a single place.
        let aggregate_id = format!("public_offer:{offer_id}");
        Ok(public_query_handler(&aggregate_id, &self.0.query.public_offer)
            .await?
            .map(|offer| PublicOffer {
                active: offer.active,
                deleted: offer.deleted,
            }))
    }
}
