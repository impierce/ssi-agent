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

#[cfg(test)]
mod tests {
    use super::*;
    use agent_issuance::issuance_state;
    use agent_issuance::offer::command::OfferCommand;
    use agent_issuance::public_offer::command::PublicOfferCommand;
    use agent_issuance::services::IssuanceServices;
    use agent_secret_manager::service::Service as _;
    use agent_shared::handlers::public_command_handler;
    use agent_store::in_memory::InMemory;
    use oid4vci::credential_offer::{GrantType, InputMode, TxCodeConstraints};
    use shared_kernel::event_bus::EventBusHandle;

    const OFFER_ID: &str = "example-offer";

    async fn offers() -> IssuanceOffers {
        let state = issuance_state(&InMemory, IssuanceServices::default().await, &EventBusHandle::default()).await;
        IssuanceOffers(Arc::new(state))
    }

    /// Creates the offer [`OFFER_ID`] with a pre-authorized code, and answers with its code and transaction code as
    /// the issuance context's view of all offers holds them.
    async fn create_offer(
        offers: &IssuanceOffers,
        tx_code_constraints: Option<TxCodeConstraints>,
    ) -> (String, Option<String>) {
        public_command_handler(
            OFFER_ID,
            &offers.0.command.offer,
            OfferCommand::CreateCredentialOffer {
                offer_id: OFFER_ID.to_string(),
                template_ids: vec!["example-template".to_string()],
                grant_types: vec![GrantType::PreAuthorizedCode],
                tx_code_constraints,
                delivery_options: None,
            },
        )
        .await
        .unwrap();
        let offer = public_query_handler("all_offers", &offers.0.query.all_offers)
            .await
            .unwrap()
            .unwrap()
            .offers
            .swap_remove(OFFER_ID)
            .unwrap();
        (offer.pre_authorized_code, offer.tx_code)
    }

    async fn public_offer_command(offers: &IssuanceOffers, command: PublicOfferCommand) {
        public_command_handler(
            &format!("public_offer:{OFFER_ID}"),
            &offers.0.command.public_offer,
            command,
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn finds_the_offer_of_a_pre_authorized_code_with_its_transaction_code() {
        let offers = offers().await;
        let (pre_authorized_code, tx_code) = create_offer(
            &offers,
            Some(TxCodeConstraints {
                input_mode: Some(InputMode::Numeric),
                length: Some(4),
                description: None,
            }),
        )
        .await;

        let found = offers.by_pre_authorized_code(&pre_authorized_code).await.unwrap();

        assert!(tx_code.is_some());
        assert_eq!(
            found,
            Some(PreAuthorizedOffer {
                offer_id: OFFER_ID.to_string(),
                tx_code,
            })
        );
    }

    #[tokio::test]
    async fn finds_an_offer_without_transaction_code() {
        let offers = offers().await;
        let (pre_authorized_code, _) = create_offer(&offers, None).await;

        let found = offers.by_pre_authorized_code(&pre_authorized_code).await.unwrap();

        assert_eq!(
            found,
            Some(PreAuthorizedOffer {
                offer_id: OFFER_ID.to_string(),
                tx_code: None,
            })
        );
    }

    #[tokio::test]
    async fn finds_no_offer_of_an_unknown_pre_authorized_code() {
        let offers = offers().await;
        assert_eq!(offers.by_pre_authorized_code("example-unknown").await.unwrap(), None);

        create_offer(&offers, None).await;

        assert_eq!(offers.by_pre_authorized_code("example-unknown").await.unwrap(), None);
    }

    #[tokio::test]
    async fn reads_the_record_of_a_public_offer_also_inactive_or_deleted() {
        let offers = offers().await;
        assert_eq!(offers.public_offer(OFFER_ID).await.unwrap(), None, "no public offer");

        public_offer_command(
            &offers,
            PublicOfferCommand::Create {
                offer_id: OFFER_ID.to_string(),
                template_id: "example-template".to_string(),
            },
        )
        .await;
        assert_eq!(
            offers.public_offer(OFFER_ID).await.unwrap(),
            Some(PublicOffer {
                active: true,
                deleted: false
            })
        );

        public_offer_command(
            &offers,
            PublicOfferCommand::TakeOffline {
                offer_id: OFFER_ID.to_string(),
            },
        )
        .await;
        assert_eq!(
            offers.public_offer(OFFER_ID).await.unwrap(),
            Some(PublicOffer {
                active: false,
                deleted: false
            })
        );

        public_offer_command(
            &offers,
            PublicOfferCommand::Delete {
                offer_id: OFFER_ID.to_string(),
            },
        )
        .await;
        assert!(offers
            .public_offer(OFFER_ID)
            .await
            .unwrap()
            .is_some_and(|offer| offer.deleted));
    }
}
