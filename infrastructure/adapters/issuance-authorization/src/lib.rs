//! The offers of the issuance context, as the authorization context's port [`Offers`] asks for them: read through the
//! facade of the issuance context on `EventSourcingDB`, the offer of a pre-authorized code from its `offers` read model
//! and a public offer from the state of its subject.

use async_trait::async_trait;
use bc_authorization::ports::{Offers, PreAuthorizedOffer, PublicOffer};
use bc_issuance::facade::Issuance;
use std::sync::Arc;

/// The offers of `issuance`.
pub struct IssuanceOffers(pub Arc<Issuance>);

#[async_trait]
impl Offers for IssuanceOffers {
    async fn by_pre_authorized_code(&self, pre_authorized_code: &str) -> anyhow::Result<Option<PreAuthorizedOffer>> {
        Ok(self
            .0
            .offer_of_pre_authorized_code(pre_authorized_code)
            .await
            .map(|(offer_id, tx_code)| PreAuthorizedOffer { offer_id, tx_code }))
    }

    async fn public_offer(&self, offer_id: &str) -> anyhow::Result<Option<PublicOffer>> {
        // TODO: This mirrors the `public_offer_aggregate_id()`. Aggregate IDs should be generated in a consistent way in a single place.
        Ok(self.0.public_offer(offer_id).await?.map(|offer| PublicOffer {
            active: offer.active,
            deleted: offer.deleted,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_shared::config::Authorization;
    use bc_issuance::access::Access;
    use bc_issuance::facade::Settings;
    use bc_issuance::public_offer::Change;
    use bc_issuance::signing::InstanceSigner;
    use bc_issuance::templates::{InMemoryTemplates, NoOpReissuancePolicy, SignOnRedemption};
    use bc_issuance::test_database::Database;
    use bc_library::values::{Expiration, Status};
    use bc_library::views::Template;
    use oid4vci::credential_offer::{InputMode, TxCodeConstraints};

    const OFFER_ID: &str = "example-offer";
    const TEMPLATE_ID: &str = "example-template";

    /// The issuance context on a database of its own, with the published template [`TEMPLATE_ID`], pre-authorized
    /// with `tx_code_constraints`, and its offers as the port reads them.
    async fn offers(database: &Database, tx_code_constraints: Option<TxCodeConstraints>) -> IssuanceOffers {
        let templates = Arc::new(InMemoryTemplates::default());
        templates.insert(Template {
            template_id: TEMPLATE_ID.to_string(),
            status: Status::Published,
            credential_expiration: Expiration::Never,
            holder_authorization: Authorization {
                pre_authorized: true,
                tx_code_constraints,
            },
            ..Default::default()
        });
        let subject = Arc::new(agent_secret_manager::subject::Subject::test_subject().await);
        let issuance = Issuance::start(
            database.client(),
            "https://unicore.test",
            Settings {
                services: bc_issuance::services::Services::system(),
                status_list_signer: Arc::new(InstanceSigner::new(Arc::clone(&subject))),
                issuer: subject,
                templates,
                signing_at_creation: Arc::new(SignOnRedemption),
                reissuance_policy: Arc::new(NoOpReissuancePolicy),
            },
        )
        .await
        .unwrap();
        IssuanceOffers(Arc::new(issuance))
    }

    /// Creates the offer [`OFFER_ID`] with a pre-authorized code, and answers with its code and transaction code as
    /// the offer holds them.
    async fn create_offer(offers: &IssuanceOffers) -> (String, Option<String>) {
        offers
            .0
            .create_offer(&Access::internal(), OFFER_ID, vec![TEMPLATE_ID.to_string()], None)
            .await
            .unwrap();
        let offer = offers.0.offer(&Access::internal(), OFFER_ID).await.unwrap().unwrap();
        (offer.pre_authorized_code, offer.tx_code)
    }

    #[tokio::test]
    async fn finds_the_offer_of_a_pre_authorized_code_with_its_transaction_code() {
        let database = Database::start().await;
        let offers = offers(
            &database,
            Some(TxCodeConstraints {
                input_mode: Some(InputMode::Numeric),
                length: Some(4),
                description: None,
            }),
        )
        .await;
        let (pre_authorized_code, tx_code) = create_offer(&offers).await;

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
        let database = Database::start().await;
        let offers = offers(&database, None).await;
        let (pre_authorized_code, _) = create_offer(&offers).await;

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
        let database = Database::start().await;
        let offers = offers(&database, None).await;
        assert_eq!(offers.by_pre_authorized_code("example-unknown").await.unwrap(), None);

        create_offer(&offers).await;

        assert_eq!(offers.by_pre_authorized_code("example-unknown").await.unwrap(), None);
    }

    #[tokio::test]
    async fn reads_the_record_of_a_public_offer_also_inactive_or_deleted() {
        let database = Database::start().await;
        let offers = offers(&database, None).await;
        assert_eq!(offers.public_offer(OFFER_ID).await.unwrap(), None, "no public offer");

        create_offer(&offers).await;
        offers
            .0
            .create_public_offer(&Access::internal(), OFFER_ID, TEMPLATE_ID)
            .await
            .unwrap();
        assert_eq!(
            offers.public_offer(OFFER_ID).await.unwrap(),
            Some(PublicOffer {
                active: true,
                deleted: false
            })
        );

        offers
            .0
            .change_public_offer(&Access::internal(), OFFER_ID, Change::TakeOffline)
            .await
            .unwrap();
        assert_eq!(
            offers.public_offer(OFFER_ID).await.unwrap(),
            Some(PublicOffer {
                active: false,
                deleted: false
            })
        );

        offers
            .0
            .change_public_offer(&Access::internal(), OFFER_ID, Change::Delete)
            .await
            .unwrap();
        assert!(offers
            .public_offer(OFFER_ID)
            .await
            .unwrap()
            .is_some_and(|offer| offer.deleted));
    }
}
