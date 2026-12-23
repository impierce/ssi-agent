//! The facade against a real `EventSourcingDB`. Every test starts a database of its own, see
//! [`crate::test_database`]: the binary that `EVENTSOURCINGDB_BINARY` names, or else a container. The services are
//! fixed ([`crate::test_utils`]); a test that needs two deciders to read the same state holds them at their decision
//! point ([`Hold`]).

use crate::access::Access;
use crate::error::NonceError;
use crate::facade::{Failure, Issuance, Settings};
use crate::services::Services;
use crate::test_database::Database;
use crate::test_utils::{fixed_services, ManualClock, PlainSigner};
use architecturekit::eventsourcingdb::event::EventCandidate;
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
        self.left() == 0
    }

    /// How many of the deciders it was made for have not come yet.
    pub(crate) fn left(&self) -> usize {
        *self.left.lock().unwrap()
    }
}

/// The context on `database` with `services`, signing with a [`PlainSigner`].
pub(crate) async fn start_with(database: &Database, services: Services) -> Issuance {
    Issuance::start(
        database.client(),
        SOURCE,
        Settings {
            services,
            status_list_signer: Arc::new(PlainSigner::default()),
            issuer: Arc::new(agent_secret_manager::subject::Subject::test_subject().await),
            templates: Arc::new(crate::templates::InMemoryTemplates::default()),
            signing_at_creation: Arc::new(crate::templates::SignOnRedemption),
            reissuance_policy: Arc::new(crate::templates::NoOpReissuancePolicy),
        },
    )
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

/// Writes an event no state has a rule for on `subject`: from then on, reading the whole subject into a state fails.
pub(crate) async fn write_unreadable(database: &Database, subject: &str) {
    let event = EventCandidate::builder()
        .source(SOURCE.to_string())
        .subject(subject.to_string())
        .ty("com.example.unreadable".to_string())
        .data(serde_json::json!({}))
        .build();
    database.client().write_events(vec![event], vec![]).await.unwrap();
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
            .record_public_offer(&access, offer_id, "template-1")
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
            .record_public_offer(&access, "offer-1", "template-1")
            .await
            .unwrap();
        assert!(matches!(
            issuance.record_public_offer(&access, "offer-1", "template-2").await,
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
            .record_public_offer(&access, "offer-1", "template-2")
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
                    .record_public_offer(&Access::internal(), "offer-1", template_id)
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
            .record_public_offer(&Access::internal(), "offer-1", "template-1")
            .await
            .unwrap();
        first
            .record_public_offer(&Access::internal(), "offer-2", "template-2")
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
                .record_public_offer(&Access::internal(), "offer-1", "template-1")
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
        // The refusal waited for nothing, and `second` learns of the reissuance of `first` from its projection.
        second.wait_for_read_models(&stored(&database).await).await.unwrap();
        assert_eq!(second.list_reissuances(&Access::internal()).await.unwrap().len(), 1);
    }
}

mod status_lists {
    use super::*;
    use crate::error::StatusListError;
    use crate::facade::StatusListEntry;
    use crate::status_list::{empty_list, IndexAdded, IndexUpdated, StatusListCreated, LIMIT};
    use identity_kit::status_list::{StatusListToken, StatusType};

    /// Writes the list `id` with `used` indices in use, as the deciders would have, but without them.
    async fn list_with_indices_in_use(database: &Database, id: &str, used: Vec<usize>) {
        let subject = format!("/issuance/status-list/{id}");
        let candidate = |ty: &str, data: serde_json::Value| {
            EventCandidate::builder()
                .source(SOURCE.to_string())
                .subject(subject.clone())
                .ty(format!("com.impierce.unicore.issuance.status-list.{ty}"))
                .data(data)
                .build()
        };
        let last = *used.last().unwrap();
        database
            .client()
            .write_events(
                vec![
                    candidate(
                        "created",
                        serde_json::to_value(StatusListCreated {
                            id: id.to_string(),
                            status_list: empty_list(),
                            used_indices: vec![],
                        })
                        .unwrap(),
                    ),
                    candidate(
                        "index-added",
                        serde_json::to_value(IndexAdded {
                            id: id.to_string(),
                            status_list: empty_list(),
                            used_indices: used,
                            index: last,
                            status: StatusType::VALID,
                        })
                        .unwrap(),
                    ),
                ],
                vec![],
            )
            .await
            .unwrap();
    }

    fn first_id() -> String {
        "00000000-0000-0000-0000-000000000001".to_string()
    }

    #[tokio::test]
    async fn the_first_allocation_creates_a_list_and_later_ones_take_it() {
        let database = Database::start().await;
        let issuance = start(&database).await;
        let access = Access::internal();

        let first = issuance.allocate_index(&access).await.unwrap();
        // The allocation waits for no read model; the next one chooses its list from the `status-lists` read model.
        issuance.wait_for_read_models(&stored(&database).await).await.unwrap();
        let second = issuance.allocate_index(&access).await.unwrap();
        assert_eq!(first.status_list_id.as_str(), first_id());
        assert_eq!(second.status_list_id, first.status_list_id);
        assert_ne!(first.index, second.index);
        assert_eq!(
            stored_types(&database).await,
            [
                "status-list.created",
                "status-list.index-added",
                "status-list.index-added"
            ]
        );
        let last = stored(&database).await.pop().unwrap();
        assert_eq!(
            last.data()["used_indices"],
            serde_json::json!([first.index, second.index])
        );
    }

    #[tokio::test]
    async fn the_index_comes_from_the_randomness_of_the_services() {
        let one = Database::start().await;
        let other = Database::start().await;
        let first = start(&one).await.allocate_index(&Access::internal()).await.unwrap();
        let second = start(&other).await.allocate_index(&Access::internal()).await.unwrap();
        assert_eq!(first, second, "the same seed draws the same index");
    }

    #[tokio::test]
    async fn a_full_list_leads_to_a_new_list() {
        let database = Database::start().await;
        list_with_indices_in_use(&database, "full-list", (0..LIMIT).collect()).await;
        let issuance = start(&database).await;

        let entry = issuance.allocate_index(&Access::internal()).await.unwrap();
        assert_eq!(entry.status_list_id.as_str(), first_id());
    }

    /// Two allocations that have both read a list with room for one more index, held at their decision point: one
    /// takes the last index; the other conflicts, loads the list again, finds it full and takes a new list.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn two_allocations_on_a_list_with_room_for_one_take_two_lists() {
        let database = Database::start().await;
        list_with_indices_in_use(&database, "almost-full", (0..LIMIT - 1).collect()).await;
        let hold = Arc::new(Hold::new(2));
        let mut services = fixed_services(&ManualClock::default());
        services.hold = Some(Arc::clone(&hold));
        let issuance = Arc::new(start_with(&database, services).await);

        let allocate = || {
            let issuance = Arc::clone(&issuance);
            tokio::spawn(async move { issuance.allocate_index(&Access::internal()).await })
        };
        let (one, other) = (allocate(), allocate());
        let mut lists: Vec<String> = [one.await.unwrap(), other.await.unwrap()]
            .into_iter()
            .map(|entry: Result<StatusListEntry, _>| entry.unwrap().status_list_id.to_string())
            .collect();
        lists.sort();

        assert!(hold.all_came(), "both deciders read the list");
        assert_eq!(lists, [first_id(), "almost-full".to_string()]);
        let added: Vec<_> = stored(&database)
            .await
            .into_iter()
            .filter(|event| event.ty().ends_with("index-added"))
            .collect();
        assert_eq!(added.len(), 3, "the one written before and one per list");
        assert_eq!(
            added[1].data()["used_indices"].as_array().unwrap().len(),
            LIMIT,
            "the list is filled to 70%, not beyond"
        );
    }

    /// Two allocations on one list held at their decision point: one conflicts, draws again and is written too.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_allocation_that_conflicts_draws_again() {
        let database = Database::start().await;
        start(&database)
            .await
            .allocate_index(&Access::internal())
            .await
            .unwrap();
        let hold = Arc::new(Hold::new(2));
        let mut services = fixed_services(&ManualClock::default());
        services.hold = Some(Arc::clone(&hold));
        let issuance = Arc::new(start_with(&database, services).await);

        let allocate = || {
            let issuance = Arc::clone(&issuance);
            tokio::spawn(async move { issuance.allocate_index(&Access::internal()).await })
        };
        let (one, other) = (allocate(), allocate());
        let (one, other) = (one.await.unwrap().unwrap(), other.await.unwrap().unwrap());

        assert!(hold.all_came());
        assert_eq!(one.status_list_id, other.status_list_id);
        assert_ne!(one.index, other.index);
        assert_eq!(
            stored_types(&database)
                .await
                .iter()
                .filter(|ty| *ty == "status-list.index-added")
                .count(),
            3
        );
    }

    #[tokio::test]
    async fn an_index_in_use_is_updated_and_served_in_the_token() {
        let database = Database::start().await;
        let clock = ManualClock::default();
        let issuance = start_with(&database, fixed_services(&clock)).await;
        let access = Access::internal();
        let entry = issuance.allocate_index(&access).await.unwrap();
        let id = entry.status_list_id.to_string();

        issuance
            .update_index(&access, &id, entry.index, StatusType::INVALID)
            .await
            .unwrap();
        let token: StatusListToken =
            serde_json::from_str(&issuance.status_list_token(&id).await.unwrap().unwrap()).unwrap();
        assert_eq!(token.status_list.get(entry.index as u64), Some(StatusType::INVALID));
        assert_eq!(token.iat, clock.now().timestamp());
        assert!(token.sub.ends_with(&format!("/{id}")), "{}", token.sub);

        let unused = (0..8192).find(|index| *index != entry.index).unwrap();
        assert!(matches!(
            issuance.update_index(&access, &id, unused, StatusType::INVALID).await,
            Err(Failure::Refused(StatusListError::IndexNotInUse(_)))
        ));
        assert!(matches!(
            issuance.update_index(&access, "unknown", 1, StatusType::INVALID).await,
            Err(Failure::Refused(StatusListError::AggregateNotFound))
        ));
        assert!(matches!(
            issuance.update_index(&access, "no/list", 1, StatusType::INVALID).await,
            Err(Failure::Refused(StatusListError::AggregateNotFound))
        ));
        assert_eq!(issuance.status_list_token("unknown").await.unwrap(), None);
        assert_eq!(issuance.status_list_token("no/list").await.unwrap(), None);
    }

    #[tokio::test]
    async fn the_token_is_made_from_the_last_event_of_the_list_alone() {
        let database = Database::start().await;
        let subject = "/issuance/status-list/list-1";
        list_with_indices_in_use(&database, "list-1", vec![7]).await;
        write_unreadable(&database, subject).await;
        let updated = EventCandidate::builder()
            .source(SOURCE.to_string())
            .subject(subject.to_string())
            .ty("com.impierce.unicore.issuance.status-list.index-updated".to_string())
            .data(
                serde_json::to_value(IndexUpdated {
                    id: "list-1".to_string(),
                    status_list: empty_list(),
                    index: 7,
                    status: StatusType::INVALID,
                })
                .unwrap(),
            )
            .build();
        database.client().write_events(vec![updated], vec![]).await.unwrap();
        let issuance = start(&database).await;

        assert!(issuance.status_list_token("list-1").await.unwrap().is_some());
    }

    #[tokio::test]
    async fn a_second_start_takes_the_list_of_the_first() {
        let database = Database::start().await;
        let first = start(&database)
            .await
            .allocate_index(&Access::internal())
            .await
            .unwrap();
        // The second start counts its IDs from 1 again; it takes the list it finds, it does not create one.
        let second = start(&database)
            .await
            .allocate_index(&Access::internal())
            .await
            .unwrap();
        assert_eq!(first.status_list_id, second.status_list_id);
        assert_ne!(first.index, second.index);
    }
}

mod server_config {
    use super::*;
    use crate::error::ServerConfigError;
    use crate::server_config::{ServerConfig, ServerConfigCommand, ServerMetadataInitialized};
    use agent_shared::config::{Authorization, CredentialConfiguration};
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

    pub(crate) fn template(id: &str, format: &str) -> CredentialConfiguration {
        serde_json::from_value(serde_json::json!({
            "credential_configuration_id": id,
            "format": format,
            "type": ["VerifiableCredential", "ExampleCredential"],
            "display": [{ "name": "Example" }],
            "authorization": { "pre_authorized": true }
        }))
        .unwrap()
    }

    #[tokio::test]
    async fn the_start_initializes_once_and_a_second_start_writes_nothing() {
        let database = Database::start().await;
        let issuance = start(&database).await;
        issuance.prepare_server_config(&Access::internal()).await.unwrap();
        assert_eq!(
            stored_types(&database).await,
            ["server-config.server-metadata-initialized"]
        );
        // The start waits for no read model; the metadata routes read one.
        issuance.wait_for_read_models(&stored(&database).await).await.unwrap();
        let metadata = issuance.credential_issuer_metadata().await.unwrap().unwrap();
        assert_eq!(
            metadata.credential_endpoint.as_str(),
            "https://my-domain.example.org/openid4vci/credential"
        );
        assert!(issuance.authorization_server_metadata().await.unwrap().is_some());

        let again = start(&database).await;
        again.prepare_server_config(&Access::internal()).await.unwrap();
        assert_eq!(
            stored_types(&database).await.len(),
            1,
            "nothing changed, nothing is written"
        );
        assert_eq!(
            stored(&database).await[0].subject(),
            "/issuance/server-config/SERVER-CONFIG-001"
        );
    }

    /// The metadata of `server_config`, with the token and nonce endpoints of another public URL, as a start with
    /// that URL stores them.
    fn with_endpoints_of_another_url(server_config: &ServerConfig) -> ServerMetadataInitialized {
        let mut authorization_server_metadata = server_config.authorization_server_metadata.clone();
        authorization_server_metadata.token_endpoint =
            Some("https://previous-domain.example.org/auth/token".parse().unwrap());
        let mut credential_issuer_metadata = server_config.credential_issuer_metadata.clone();
        credential_issuer_metadata.nonce_endpoint =
            Some("https://previous-domain.example.org/openid4vci/nonce".parse().unwrap());
        ServerMetadataInitialized {
            authorization_server_metadata: Box::new(authorization_server_metadata),
            credential_issuer_metadata: Box::new(credential_issuer_metadata),
            cryptographic_binding_methods_supported: server_config.cryptographic_binding_methods_supported.clone(),
            signing_algorithms_supported: server_config.signing_algorithms_supported.clone(),
        }
    }

    /// What a start under another configuration had stored, each with the command that stores it and the event that
    /// brings the server config in line with the configuration.
    fn differences() -> [(&'static str, ServerConfigCommand, &'static str); 6] {
        use agent_shared::config::{get_all_enabled_signing_algorithms_supported, get_preferred_signing_algorithm};
        use jsonwebtoken::Algorithm;
        use ServerConfigCommand as Command;

        let preferred = get_preferred_signing_algorithm();
        let enabled = get_all_enabled_signing_algorithms_supported();
        let not_preferred = *enabled
            .iter()
            .find(|algorithm| **algorithm != preferred)
            .expect("the test configuration enables two signing algorithms");
        [
            (
                "another public URL",
                Command::UpdateIssuerUrl {
                    url: "https://previous-domain.example.org/".parse().unwrap(),
                },
                "server-config.issuer-url-updated",
            ),
            (
                "no display",
                Command::UpdateIssuerDisplay { display: None },
                "server-config.issuer-display-updated",
            ),
            (
                "another display",
                Command::UpdateIssuerDisplay {
                    display: Some(vec![serde_json::json!({ "name": "Previous name", "locale": "en" })]),
                },
                "server-config.issuer-display-updated",
            ),
            (
                "other DID methods",
                Command::UpdateCryptographicBindingMethods {
                    cryptographic_binding_methods_supported: vec!["did:example".to_string()],
                },
                "server-config.cryptographic-binding-methods-updated",
            ),
            (
                "other signing algorithms",
                Command::UpdateSigningAlgorithms {
                    signing_algorithms_supported: vec![Algorithm::ES384],
                    preferred_signing_algorithm: preferred,
                },
                "server-config.signing-algorithms-updated",
            ),
            (
                "another preferred signing algorithm",
                Command::UpdateSigningAlgorithms {
                    signing_algorithms_supported: enabled,
                    preferred_signing_algorithm: not_preferred,
                },
                "server-config.signing-algorithms-updated",
            ),
        ]
    }

    /// A start on a server config that differs from the configuration brings it in line with it, in each way a server
    /// config can differ: the issuer and the endpoints move to the configured public URL, the display, the binding
    /// methods and the signing algorithms become the configured ones, and the credential configuration follows the
    /// binding methods, the signing algorithms and the preferred one. Each difference is written as one event, and
    /// the metadata routes show the result; a further start writes nothing.
    #[tokio::test]
    async fn the_start_brings_a_server_config_that_differs_in_line_with_the_configuration() {
        let access = Access::internal();
        let public_url = agent_shared::config::config().public_url.clone();

        for (difference, command, brought_in_line_by) in differences() {
            let database = Database::start().await;
            let issuance = start(&database).await;
            issuance.prepare_server_config(&access).await.unwrap();
            assert!(issuance
                .update_credential_configuration(&access, template("template-1", "dc+sd-jwt"), false)
                .await
                .unwrap());
            let configured = issuance.server_config().await.unwrap();
            issuance
                .inner
                .execute(&issuance.inner.deciders.server_config, command)
                .await
                .unwrap();
            assert_ne!(issuance.server_config().await.unwrap(), configured, "{difference}");
            let stored_before = stored_types(&database).await.len();

            let again = start(&database).await;
            again.prepare_server_config(&access).await.unwrap();

            assert_eq!(again.server_config().await.unwrap(), configured, "{difference}");
            assert_eq!(
                stored_types(&database).await[stored_before..],
                [brought_in_line_by],
                "{difference}"
            );
            // The start waits for no read model; the metadata routes read one.
            again.wait_for_read_models(&stored(&database).await).await.unwrap();
            let metadata = again.credential_issuer_metadata().await.unwrap().unwrap();
            assert_eq!(metadata.credential_issuer, public_url.clone().into(), "{difference}");
            assert_eq!(
                metadata.credential_endpoint.as_str(),
                "https://my-domain.example.org/openid4vci/credential",
                "{difference}"
            );
            assert_eq!(
                metadata.credential_configurations_supported["template-1"],
                configured.credential_configurations["template-1"].1,
                "{difference}"
            );
            let authorization_server = again.authorization_server_metadata().await.unwrap().unwrap();
            assert_eq!(
                authorization_server, configured.authorization_server_metadata,
                "{difference}"
            );

            let once_more = start(&database).await;
            once_more.prepare_server_config(&access).await.unwrap();
            assert_eq!(
                stored_types(&database).await.len(),
                stored_before + 1,
                "{difference}: nothing changed, nothing is written"
            );
        }
    }

    /// A server config whose issuer is the configured public URL while endpoints of it are those of another URL is
    /// brought in line as well: the start moves every endpoint to the configured public URL.
    #[tokio::test]
    async fn the_start_moves_endpoints_of_another_url_to_the_configured_public_url() {
        let access = Access::internal();
        let configured = {
            let database = Database::start().await;
            let issuance = start(&database).await;
            issuance.prepare_server_config(&access).await.unwrap();
            issuance.server_config().await.unwrap()
        };

        let database = Database::start().await;
        let issuance = start(&database).await;
        issuance
            .inner
            .execute(
                &issuance.inner.deciders.server_config,
                ServerConfigCommand::InitializeServerMetadata(Box::new(with_endpoints_of_another_url(&configured))),
            )
            .await
            .unwrap();
        assert_ne!(issuance.server_config().await.unwrap(), configured);

        let again = start(&database).await;
        again.prepare_server_config(&access).await.unwrap();

        assert_eq!(again.server_config().await.unwrap(), configured);
        assert_eq!(
            stored_types(&database).await,
            [
                "server-config.server-metadata-initialized",
                "server-config.issuer-url-updated"
            ]
        );
    }

    /// Two instances start at once on an empty database: both read the server config before either initializes it
    /// (held at the decision point), one initialization conflicts, and its instance prepares again on the server config
    /// as the other wrote it.
    #[tokio::test]
    async fn two_instances_starting_at_once_both_start() {
        let database = Database::start().await;
        let hold = Arc::new(Hold::new(2));
        let services = || {
            let mut services = fixed_services(&ManualClock::default());
            services.hold = Some(Arc::clone(&hold));
            services
        };
        let first = start_with(&database, services()).await;
        let second = start_with(&database, services()).await;

        let access = Access::internal();
        let (first_prepared, second_prepared) = tokio::join!(
            first.prepare_server_config(&access),
            second.prepare_server_config(&access)
        );

        assert!(hold.all_came());
        first_prepared.unwrap();
        second_prepared.unwrap();
        assert_eq!(
            stored_types(&database).await,
            ["server-config.server-metadata-initialized"]
        );
    }

    #[tokio::test]
    async fn nothing_is_answered_before_the_first_event() {
        let database = Database::start().await;
        let issuance = start(&database).await;
        assert_eq!(issuance.credential_issuer_metadata().await.unwrap(), None);
        assert_eq!(issuance.authorization_server_metadata().await.unwrap(), None);
        assert!(!issuance.server_config().await.unwrap().exists);
    }

    #[tokio::test]
    async fn configurations_are_written_only_when_they_change_and_are_advertised() {
        let database = Database::start().await;
        let issuance = start(&database).await;
        let access = Access::internal();
        issuance.prepare_server_config(&access).await.unwrap();

        assert!(issuance
            .update_credential_configuration(&access, template("template-1", "dc+sd-jwt"), false)
            .await
            .unwrap());
        assert!(!issuance
            .update_credential_configuration(&access, template("template-1", "dc+sd-jwt"), false)
            .await
            .unwrap());
        assert!(!issuance
            .remove_credential_configuration(&access, "template-2", false)
            .await
            .unwrap());
        // The reaction to template events waits for no read model; the metadata routes read one.
        issuance.wait_for_read_models(&stored(&database).await).await.unwrap();
        let metadata = issuance.credential_issuer_metadata().await.unwrap().unwrap();
        assert!(metadata.credential_configurations_supported.contains_key("template-1"));
        let encoded = URL_SAFE_NO_PAD.encode("template-1");
        let type_metadata = issuance.type_metadata(&encoded, "0").await.unwrap().unwrap();
        assert_eq!(
            serde_json::to_value(&type_metadata).unwrap()["vct"],
            format!("https://my-domain.example.org/vct/{encoded}/0")
        );
        assert_eq!(issuance.type_metadata("not base64!", "0").await.unwrap(), None);

        assert!(issuance
            .remove_credential_configuration(&access, "template-1", false)
            .await
            .unwrap());
        assert_eq!(
            stored_types(&database).await,
            [
                "server-config.server-metadata-initialized",
                "server-config.credential-configuration-updated",
                "server-config.credential-configuration-removed"
            ]
        );
        let updated = &stored(&database).await[1];
        assert_eq!(
            updated.data().as_object().unwrap().keys().collect::<Vec<_>>(),
            [
                "authorization",
                "credential_configuration",
                "credential_configuration_id",
                "provisioned"
            ],
            "the event carries the one configuration, its members in lexicographic order"
        );
    }

    #[tokio::test]
    async fn refusals_depend_on_the_state() {
        let database = Database::start().await;
        let issuance = start(&database).await;
        let access = Access::internal();
        issuance
            .update_credential_configuration(&access, template("provisioned", "vc+sd-jwt"), true)
            .await
            .unwrap();
        assert!(matches!(
            issuance
                .update_credential_configuration(&access, template("provisioned", "jwt_vc_json"), false)
                .await,
            Err(Failure::Refused(
                ServerConfigError::UpdateProvisionedCredentialConfigurationError
            ))
        ));
        assert!(matches!(
            issuance
                .remove_credential_configuration(&access, "provisioned", false)
                .await,
            Err(Failure::Refused(
                ServerConfigError::RemoveProvisionedCredentialConfigurationError
            ))
        ));
        assert!(matches!(
            issuance
                .update_credential_configuration(&access, template("other", "ldp_vc"), false)
                .await,
            Err(Failure::Refused(
                ServerConfigError::UnsupportedCredentialFormatIdentifierError(_)
            ))
        ));
        let state = issuance.server_config().await.unwrap();
        let (provisioned, _, authorization) = &state.credential_configurations["provisioned"];
        assert!(*provisioned);
        assert_eq!(
            *authorization,
            Authorization {
                pre_authorized: true,
                tx_code_constraints: None
            }
        );
        assert_eq!(stored_types(&database).await.len(), 1);
    }
}

mod sizes {
    use super::*;
    use crate::error::{PublicOfferError, ReissuanceError, ServerConfigError};
    use crate::reissuance::NewReissuance;
    use crate::size_tests::{LONGEST_OFFER_ID, LONGEST_REASON};

    /// The longest offer ID is written, one character more is refused before anything is written. The database takes
    /// the longest: the measured threshold is below its limit.
    #[tokio::test]
    async fn a_public_offer_too_large_to_be_kept_is_refused_at_the_measured_threshold() {
        let database = Database::start().await;
        let issuance = start(&database).await;
        let access = Access::internal();

        let longest = "o".repeat(LONGEST_OFFER_ID);
        issuance
            .record_public_offer(&access, &longest, "template-1")
            .await
            .unwrap();
        let too_long = "o".repeat(LONGEST_OFFER_ID + 1);
        assert!(matches!(
            issuance.record_public_offer(&access, &too_long, "template-1").await,
            Err(Failure::Refused(PublicOfferError::TooLarge))
        ));
        assert_eq!(stored_types(&database).await, ["public-offer.created"]);
    }

    #[tokio::test]
    async fn a_reissuance_too_large_to_be_kept_is_refused_at_the_measured_threshold() {
        let database = Database::start().await;
        let issuance = start(&database).await;
        let reissuance = |reason_length: usize| NewReissuance {
            original_credential_id: uuid::Uuid::nil().to_string(),
            new_credential_id: uuid::Uuid::nil().to_string(),
            offer_id: uuid::Uuid::nil().to_string(),
            credential_configuration_id: "template-1".to_string(),
            reason: Some("r".repeat(reason_length)),
            trigger_type: Some("manual".to_string()),
            triggered_by: Some("example-operator".to_string()),
        };

        issuance
            .create_reissuance(&Access::internal(), reissuance(LONGEST_REASON))
            .await
            .unwrap();
        assert!(matches!(
            issuance
                .create_reissuance(&Access::internal(), reissuance(LONGEST_REASON + 1))
                .await,
            Err(Failure::Refused(ReissuanceError::TooLarge))
        ));
        assert_eq!(stored_types(&database).await, ["reissuance.created"]);
    }

    /// A configuration whose logo is given as a `data:` URI of 64 KiB does not fit and is refused before anything is
    /// written; the other configurations stay as they are.
    #[tokio::test]
    async fn a_credential_configuration_too_large_to_be_kept_is_refused() {
        let database = Database::start().await;
        let issuance = start(&database).await;
        let mut template = super::server_config::template("template-1", "vc+sd-jwt");
        template.credential_metadata.display = Some(vec![serde_json::from_value(serde_json::json!({
            "name": "Example",
            "logo": { "uri": format!("data:image/png;base64,{}", "A".repeat(64 * 1024)) }
        }))
        .unwrap()]);

        assert!(matches!(
            issuance
                .update_credential_configuration(&Access::internal(), template, false)
                .await,
            Err(Failure::Refused(ServerConfigError::TooLarge))
        ));
        assert!(stored(&database).await.is_empty());
    }
}

/// The container path of the database tests, behind `docker-tests`: the context on a database in a container.
#[cfg(feature = "docker-tests")]
#[tokio::test]
async fn runs_on_a_database_in_a_container() {
    let database = Database::start_in_container().await;
    let issuance = start(&database).await;
    let c_nonce = issuance.generate_nonce(&Access::public()).await.unwrap();
    issuance.redeem_nonce(&Access::public(), &c_nonce).await.unwrap();
}

pub(crate) mod logs {
    use super::*;
    use crate::public_offer::Change;

    /// Log lines, of every crate and at every level, written into memory.
    #[derive(Clone, Default)]
    struct Captured(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Captured {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Captured {
        type Writer = Self;

        fn make_writer(&'a self) -> Self {
            self.clone()
        }
    }

    impl Captured {
        fn text(&self) -> String {
            String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
        }
    }

    /// The filter of the captured lines: this crate and the crates it runs on.
    const CAPTURED_TARGETS: &str = "bc_issuance=trace,eventsourcingdb=trace,architecturekit=trace";

    fn subscriber(captured: &Captured) -> impl tracing::Subscriber + Send + Sync {
        tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::new(CAPTURED_TARGETS))
            .with_ansi(false)
            .with_writer(captured.clone())
            .finish()
    }

    /// The global subscriber, set once, so that every callsite is enabled.
    fn captured() -> &'static Captured {
        static CAPTURED: std::sync::OnceLock<Captured> = std::sync::OnceLock::new();
        CAPTURED.get_or_init(|| {
            let captured = Captured::default();
            tracing::subscriber::set_global_default(subscriber(&captured)).unwrap();
            captured
        })
    }

    /// The lines `future` writes while it is polled, and its output.
    pub(crate) async fn lines_of<T>(future: impl std::future::Future<Output = T>) -> (String, T) {
        use tracing::instrument::WithSubscriber as _;
        captured();
        let local = Captured::default();
        let output = future.with_subscriber(subscriber(&local)).await;
        (local.text(), output)
    }

    /// No nonce and no offer ID reaches a log line of this crate or of the crates it runs on, also at `debug`, also
    /// for a refusal; the lines of executing a command name the nonce and the public offer by the segment of their
    /// subject, and a refusal is logged once.
    #[tokio::test]
    async fn nonces_and_offer_ids_are_not_logged() {
        let database = Database::start().await;
        let issuance = start(&database).await;
        let offer_id = "example-secret-offer-id";
        let (logs, c_nonce) = lines_of(async {
            let c_nonce = issuance.generate_nonce(&Access::public()).await.unwrap();
            issuance.redeem_nonce(&Access::public(), &c_nonce).await.unwrap();
            assert!(issuance.redeem_nonce(&Access::public(), &c_nonce).await.is_err());
            issuance
                .record_public_offer(&Access::internal(), offer_id, "template-1")
                .await
                .unwrap();
            issuance
                .change_public_offer(&Access::internal(), offer_id, Change::Delete)
                .await
                .unwrap();
            c_nonce
        })
        .await;

        let nonce_segment = crate::subjects::segment(crate::subjects::Aggregate::Nonce, &c_nonce);
        let offer_segment = crate::subjects::segment(crate::subjects::Aggregate::PublicOffer, offer_id);
        for (message, segment) in [
            ("Executing command", &nonce_segment),
            ("Event committed", &nonce_segment),
            ("Command rejected", &nonce_segment),
            ("Executing command", &offer_segment),
        ] {
            assert!(
                logs.lines()
                    .any(|line| line.contains(message) && line.contains(segment.as_str())),
                "no line `{message}` of {segment}: {logs}"
            );
        }
        assert_eq!(
            logs.lines().filter(|line| line.contains("Command rejected")).count(),
            1,
            "a refusal is logged once"
        );
        for line in logs.lines() {
            for secret in [c_nonce.as_str(), offer_id] {
                assert!(!line.contains(secret), "`{secret}` is logged: {line}");
            }
        }
    }

    /// While the projections have stopped, no use case waits for its read model: none logs that the read model is
    /// behind, which a wait until the deadline would.
    #[tokio::test]
    async fn no_use_case_waits_while_the_projections_have_stopped() {
        let database = Database::start().await;
        let issuance = start(&database).await;
        issuance.stop().await;
        assert!(!issuance.supervision().is_ready());
        let (logs, ()) = lines_of(async {
            issuance
                .record_public_offer(&Access::internal(), "offer-1", "template-1")
                .await
                .unwrap();
        })
        .await;
        assert!(!logs.contains("Issuance read model behind a command"), "{logs}");
    }
}
