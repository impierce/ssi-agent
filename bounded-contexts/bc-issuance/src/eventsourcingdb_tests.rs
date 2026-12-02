//! The facade against a real `EventSourcingDB`. Every test starts a database of its own, see
//! [`crate::test_database`]: the binary that `EVENTSOURCINGDB_BINARY` names, or else a container. The services are
//! fixed ([`crate::test_utils`]); a test that needs two deciders to read the same state holds them at their decision
//! point ([`Hold`]).

use crate::access::Access;
use crate::error::NonceError;
use crate::facade::{Failure, Issuance, Settings};
use crate::services::Services;
use crate::test_database::Database;
use crate::test_utils::{fixed_services, ManualClock};
use architecturekit::eventsourcingdb::request_options::ReadEventsOptions;
use architecturekit::eventsourcingdb::Event as StoredEvent;
use futures::TryStreamExt as _;
use std::sync::{Arc, Mutex};

const SOURCE: &str = "https://unicore.test";

/// Holds the next deciders that reach their decision point until as many as it was made for have come, so that each
/// has read its state before any decides. Later deciders pass.
#[derive(Debug)]
pub(crate) struct Hold {
    barrier: tokio::sync::Barrier,
    left: Mutex<usize>,
}

impl Hold {
    pub(crate) fn new(count: usize) -> Self {
        Self {
            barrier: tokio::sync::Barrier::new(count),
            left: Mutex::new(count),
        }
    }

    pub(crate) async fn arrive(&self) {
        let held = {
            let mut left = self.left.lock().unwrap();
            let held = *left > 0;
            *left = left.saturating_sub(1);
            held
        };
        if held {
            self.barrier.wait().await;
        }
    }

    /// Whether every decider it was made for has come.
    pub(crate) fn all_came(&self) -> bool {
        *self.left.lock().unwrap() == 0
    }
}

/// The context on `database` with `services`.
pub(crate) async fn start_with(database: &Database, services: Services) -> Issuance {
    Issuance::start(database.client(), SOURCE, Settings { services })
        .await
        .unwrap()
}

/// The context on `database` with fixed services.
pub(crate) async fn start(database: &Database) -> Issuance {
    start_with(database, fixed_services(&ManualClock::default())).await
}

/// Every event stored below `/issuance`, oldest first.
pub(crate) async fn stored(database: &Database) -> Vec<StoredEvent> {
    database
        .client()
        .read_events(
            "/issuance",
            Some(ReadEventsOptions {
                recursive: true,
                ..Default::default()
            }),
        )
        .await
        .unwrap()
        .try_collect()
        .await
        .unwrap()
}

/// The types of the events stored, without the prefix of the context.
pub(crate) async fn stored_types(database: &Database) -> Vec<String> {
    stored(database)
        .await
        .iter()
        .map(|event| event.ty().trim_start_matches(crate::event_types::PREFIX).to_string())
        .collect()
}

mod nonces {
    use super::*;

    #[tokio::test]
    async fn a_nonce_is_generated_on_a_hashed_subject_and_redeemed_once() {
        let database = Database::start().await;
        let issuance = start(&database).await;

        let c_nonce = issuance.generate_nonce(&Access::public()).await.unwrap();
        assert_eq!(c_nonce.len(), 64);
        assert!(c_nonce.chars().all(|c| c.is_ascii_hexdigit()));
        issuance.redeem_nonce(&Access::public(), &c_nonce).await.unwrap();
        assert!(matches!(
            issuance.redeem_nonce(&Access::public(), &c_nonce).await,
            Err(Failure::Refused(NonceError::AlreadyRedeemed))
        ));

        let events = stored(&database).await;
        assert_eq!(stored_types(&database).await, ["nonce.generated", "nonce.redeemed"]);
        for event in &events {
            assert_eq!(event.subject(), crate::subjects::nonce(&c_nonce).as_str());
            assert!(!event.subject().contains(&c_nonce));
            assert_eq!(event.source(), SOURCE);
            assert_eq!(event.data()["c_nonce"], c_nonce.as_str());
        }
    }

    #[tokio::test]
    async fn the_nonce_comes_from_the_randomness_of_the_services() {
        let first = Database::start().await;
        let second = Database::start().await;
        let one = start(&first).await.generate_nonce(&Access::public()).await.unwrap();
        let other = start(&second).await.generate_nonce(&Access::public()).await.unwrap();
        assert_eq!(one, other, "the same seed draws the same nonce");
    }

    #[tokio::test]
    async fn a_nonce_never_generated_is_refused_and_nothing_is_written() {
        let database = Database::start().await;
        let issuance = start(&database).await;

        for c_nonce in ["example-nonce", "", "a/b?c", &"a".repeat(100_000)] {
            assert!(
                matches!(
                    issuance.redeem_nonce(&Access::public(), c_nonce).await,
                    Err(Failure::Refused(NonceError::NotGenerated))
                ),
                "{}",
                c_nonce.len()
            );
        }
        assert!(stored(&database).await.is_empty());
    }

    /// Two redemptions of one nonce that have both read it as generated, held at their decision point: one is written,
    /// the other conflicts and is refused as redeemed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn two_redemptions_of_one_nonce_redeem_it_once() {
        let database = Database::start().await;
        let c_nonce = start(&database).await.generate_nonce(&Access::public()).await.unwrap();
        let hold = Arc::new(Hold::new(2));
        let mut services = fixed_services(&ManualClock::default());
        services.hold = Some(Arc::clone(&hold));
        let issuance = Arc::new(start_with(&database, services).await);

        let redeem = || {
            let issuance = Arc::clone(&issuance);
            let c_nonce = c_nonce.clone();
            tokio::spawn(async move { issuance.redeem_nonce(&Access::public(), &c_nonce).await })
        };
        let (one, other) = (redeem(), redeem());
        let outcomes = [one.await.unwrap(), other.await.unwrap()];

        assert!(hold.all_came(), "both deciders read the nonce");
        assert_eq!(outcomes.iter().filter(|outcome| outcome.is_ok()).count(), 1);
        assert!(outcomes
            .iter()
            .any(|outcome| matches!(outcome, Err(Failure::Refused(NonceError::AlreadyRedeemed)))));
        assert_eq!(
            stored_types(&database)
                .await
                .iter()
                .filter(|ty| *ty == "nonce.redeemed")
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn a_second_start_sees_the_nonces_of_the_first() {
        let database = Database::start().await;
        let c_nonce = start(&database).await.generate_nonce(&Access::public()).await.unwrap();
        let again = start(&database).await;
        again.redeem_nonce(&Access::public(), &c_nonce).await.unwrap();
    }
}

mod public_offers {
    use super::*;
    use crate::error::PublicOfferError;
    use crate::public_offer::Change;
    use crate::queries::PublicOfferStatus;

    #[tokio::test]
    async fn a_public_offer_is_created_changed_and_listed_on_a_hashed_subject() {
        let database = Database::start().await;
        let clock = ManualClock::default();
        let issuance = start_with(&database, fixed_services(&clock)).await;
        let access = Access::internal();
        let offer_id = "offer/1?x";

        issuance
            .create_public_offer(&access, offer_id, "template-1")
            .await
            .unwrap();
        // The list is read right after the write: the use case waited for the read model.
        let listed = issuance.list_public_offers(&access).await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, offer_id);
        assert_eq!(listed[0].status, PublicOfferStatus::Active);

        issuance
            .change_public_offer(&access, offer_id, Change::TakeOffline)
            .await
            .unwrap();
        issuance
            .change_public_offer(&access, offer_id, Change::TakeOffline)
            .await
            .unwrap();
        assert_eq!(
            issuance.list_public_offers(&access).await.unwrap()[0].status,
            PublicOfferStatus::Inactive
        );
        let item = issuance.public_offer(offer_id).await.unwrap().unwrap();
        assert!(!item.active);
        assert_eq!(item.created_at, Some(clock.now()));

        issuance
            .change_public_offer(&access, offer_id, Change::Delete)
            .await
            .unwrap();
        assert!(issuance.list_public_offers(&access).await.unwrap().is_empty());
        assert!(issuance.public_offer(offer_id).await.unwrap().unwrap().deleted);

        assert_eq!(
            stored_types(&database).await,
            [
                "public-offer.created",
                "public-offer.taken-offline",
                "public-offer.deleted"
            ]
        );
        for event in stored(&database).await {
            assert_eq!(event.subject(), crate::subjects::public_offer(offer_id).as_str());
            assert_eq!(event.data()["offer_id"], offer_id);
        }
    }

    #[tokio::test]
    async fn refusals_depend_on_the_state_and_write_nothing() {
        let database = Database::start().await;
        let issuance = start(&database).await;
        let access = Access::internal();

        for change in [Change::TakeOffline, Change::TakeOnline, Change::Delete] {
            assert!(matches!(
                issuance.change_public_offer(&access, "offer-1", change).await,
                Err(Failure::Refused(PublicOfferError::NotFound))
            ));
        }
        issuance
            .create_public_offer(&access, "offer-1", "template-1")
            .await
            .unwrap();
        assert!(matches!(
            issuance.create_public_offer(&access, "offer-1", "template-2").await,
            Err(Failure::Refused(PublicOfferError::AlreadyExists))
        ));
        issuance
            .change_public_offer(&access, "offer-1", Change::Delete)
            .await
            .unwrap();
        for change in [Change::TakeOffline, Change::TakeOnline, Change::Delete] {
            assert!(matches!(
                issuance.change_public_offer(&access, "offer-1", change).await,
                Err(Failure::Refused(PublicOfferError::NotFound))
            ));
        }
        issuance
            .create_public_offer(&access, "offer-1", "template-2")
            .await
            .unwrap();
        assert_eq!(
            issuance.public_offer("offer-1").await.unwrap().unwrap().template_id,
            "template-2"
        );
        assert_eq!(
            stored_types(&database).await,
            ["public-offer.created", "public-offer.deleted", "public-offer.created"]
        );
    }

    /// Two creations of one public offer that have both read it as missing, held at their decision point: one is
    /// written, the other conflicts.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_public_offer_created_twice_at_once_is_created_once() {
        let database = Database::start().await;
        let hold = Arc::new(Hold::new(2));
        let mut services = fixed_services(&ManualClock::default());
        services.hold = Some(Arc::clone(&hold));
        let issuance = Arc::new(start_with(&database, services).await);

        let create = |template_id: &'static str| {
            let issuance = Arc::clone(&issuance);
            tokio::spawn(async move {
                issuance
                    .create_public_offer(&Access::internal(), "offer-1", template_id)
                    .await
            })
        };
        let (one, other) = (create("template-1"), create("template-2"));
        let outcomes = [one.await.unwrap(), other.await.unwrap()];

        assert!(hold.all_came(), "both deciders read the public offer");
        assert_eq!(outcomes.iter().filter(|outcome| outcome.is_ok()).count(), 1);
        assert!(outcomes
            .iter()
            .any(|outcome| matches!(outcome, Err(Failure::Store(eventsourcingdb::StoreFailure::Conflict)))));
        assert_eq!(stored_types(&database).await, ["public-offer.created"]);
    }

    #[tokio::test]
    async fn a_second_start_rebuilds_the_list_and_sees_the_state() {
        let database = Database::start().await;
        let first = start(&database).await;
        first
            .create_public_offer(&Access::internal(), "offer-1", "template-1")
            .await
            .unwrap();
        first
            .create_public_offer(&Access::internal(), "offer-2", "template-2")
            .await
            .unwrap();

        let again = start(&database).await;
        let listed = again.list_public_offers(&Access::internal()).await.unwrap();
        assert_eq!(
            listed.iter().map(|item| item.id.as_str()).collect::<Vec<_>>(),
            ["offer-2", "offer-1"]
        );
        assert!(matches!(
            again
                .create_public_offer(&Access::internal(), "offer-1", "template-1")
                .await,
            Err(Failure::Refused(PublicOfferError::AlreadyExists))
        ));
        assert!(again.supervision().is_ready());
    }
}

mod reissuances {
    use super::*;
    use crate::error::ReissuanceError;
    use crate::reissuance::NewReissuance;

    fn new_reissuance(reason: Option<String>) -> NewReissuance {
        NewReissuance {
            original_credential_id: "credential-1".to_string(),
            new_credential_id: "credential-2".to_string(),
            offer_id: "offer-2".to_string(),
            credential_configuration_id: "template-1".to_string(),
            reason,
            trigger_type: Some("manual".to_string()),
            triggered_by: None,
        }
    }

    #[tokio::test]
    async fn a_reissuance_is_recorded_under_a_new_id_and_listed() {
        let database = Database::start().await;
        let clock = ManualClock::default();
        let issuance = start_with(&database, fixed_services(&clock)).await;
        let access = Access::internal();

        let first = issuance
            .create_reissuance(&access, new_reissuance(Some("Name changed".to_string())))
            .await
            .unwrap();
        assert_eq!(first.id, "00000000-0000-0000-0000-000000000001");
        assert_eq!(first.created_at, Some(clock.now()));
        let second = issuance.create_reissuance(&access, new_reissuance(None)).await.unwrap();
        assert_eq!(second.id, "00000000-0000-0000-0000-000000000002");

        assert_eq!(
            issuance.list_reissuances(&access).await.unwrap(),
            [first.clone(), second]
        );
        assert_eq!(
            issuance.reissuance(&access, &first.id).await.unwrap(),
            Some(first.clone())
        );
        assert_eq!(issuance.reissuance(&access, "unknown").await.unwrap(), None);
        assert_eq!(issuance.reissuance(&access, "no/id").await.unwrap(), None);

        let stored = stored(&database).await;
        assert_eq!(stored[0].subject(), format!("/issuance/reissuance/{}", first.id));
        assert_eq!(stored[0].ty(), "com.impierce.unicore.issuance.reissuance.created");
    }

    #[tokio::test]
    async fn a_reissuance_is_created_once() {
        let database = Database::start().await;
        // Two contexts whose ID sources count from 1 both choose the first ID.
        let first = start(&database).await;
        let second = start(&database).await;
        first
            .create_reissuance(&Access::internal(), new_reissuance(None))
            .await
            .unwrap();
        assert!(matches!(
            second
                .create_reissuance(&Access::internal(), new_reissuance(None))
                .await,
            Err(Failure::Refused(ReissuanceError::AlreadyExists))
        ));
        assert_eq!(stored_types(&database).await, ["reissuance.created"]);
        assert_eq!(second.list_reissuances(&Access::internal()).await.unwrap().len(), 1);
    }
}
