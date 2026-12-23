//! The facade against a real `EventSourcingDB`. Every test starts a database of its own, see
//! [`crate::test_database`]: the binary that `EVENTSOURCINGDB_BINARY` names, or else a container.

use crate::access::{HolderError, StoreError};
use crate::data::OfferStatus;
use crate::error::OfferError;
use crate::facade::{schemas, AcceptError, Holder};
use crate::presentation::CreatePresentation;
use crate::queries;
use crate::received_offer::{CredentialOfferRejected, ReceiveCredentialOffer, ReceivedOffer};
use crate::services::HolderServices;
use crate::subjects::{HOLDER_CREDENTIALS, RECEIVED_OFFERS};
use crate::test_database::Database;
use crate::test_utils::{credential_jwt, serve_fake_issuer, serve_fake_issuer_with_token_gate, TokenGate};
use crate::Id;
use agent_secret_manager::service::Service as _;
use architecturekit::eventsourcingdb::event::EventCandidate;
use architecturekit::eventsourcingdb::Event as StoredEvent;
use architecturekit::{
    projection_fn, Categorized as _, Category, Envelope, Event as _, ExecuteError, NotCaughtUp, Permanent, Store,
    Subjects, Transient,
};
use serde_json::{json, Value};
use std::convert::Infallible;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const SOURCE: &str = "https://unicore.test";

fn id() -> Id {
    Id::new(uuid::Uuid::new_v4().to_string()).unwrap()
}

fn configurations() -> Value {
    json!({
        "badge": {
            "format": "jwt_vc_json",
            "credential_definition": { "type": ["VerifiableCredential"] },
        }
    })
}

/// A local credential issuer that offers `badge` and issues `credential`.
async fn issuer(credential: &str) -> url::Url {
    serve_fake_issuer(
        configurations(),
        json!({ "access_token": "token-1", "token_type": "bearer" }),
        json!({ "credentials": [{ "credential": credential }] }),
    )
    .await
}

fn receive(received_offer_id: &Id, issuer_url: &url::Url) -> ReceiveCredentialOffer {
    serde_json::from_value(json!({
        "received_offer_id": received_offer_id,
        "credential_offer": { "credential_offer": {
            "credential_issuer": issuer_url.as_str().trim_end_matches('/'),
            "credential_configuration_ids": ["badge"],
            "grants": { "urn:ietf:params:oauth:grant-type:pre-authorized_code": { "pre-authorized_code": "code-1" } },
        }},
    }))
    .unwrap()
}

async fn start(database: &Database, services: &Arc<HolderServices>) -> Holder {
    tokio::time::timeout(
        Duration::from_secs(30),
        Holder::start(database.client(), SOURCE, Arc::clone(services)),
    )
    .await
    .expect("the read models catch up in time")
    .expect("the holder context starts")
}

/// Receives an offer, accepts it as the HTTP API does, refuses to reject it, accept it or receive it again then, and
/// presents the credential it brought. The written events carry the subject, the type and the source of the decisions.
#[tokio::test]
async fn holds_credentials_of_accepted_offers() {
    let database = Database::start().await;
    let services = HolderServices::default().await;
    let credential = credential_jwt(&services.holder, None).await;
    let issuer_url = issuer(&credential).await;
    let holder = start(&database, &services).await;

    let received_offer_id = id();
    let received = holder
        .execute_receive_credential_offer(receive(&received_offer_id, &issuer_url))
        .await
        .unwrap();
    let [event] = received.as_slice() else {
        panic!("one event: {received:?}");
    };
    assert_eq!(event.subject(), format!("/holder/received-offer/{received_offer_id}"));
    assert_eq!(
        event.ty(),
        "com.impierce.unicore.holder.received-offer.credential-offer-received"
    );
    assert_eq!(event.source(), SOURCE);

    let accepted = holder
        .execute_accept_credential_offer(received_offer_id.clone())
        .await
        .unwrap();
    Holder::wait_for(&holder.received_offers.view, &accepted.received_offer)
        .await
        .unwrap();
    Holder::wait_for(&holder.credentials.view, &accepted.holder_credentials)
        .await
        .unwrap();
    let Ok(offer) = queries::received_offer(&holder.received_offers.view, received_offer_id.as_str()).await;
    let offer = offer.expect("the offer");
    assert_eq!(offer.status, OfferStatus::CredentialsReceived);
    let [kept] = offer.credentials.as_slice() else {
        panic!("one credential: {offer:?}");
    };
    let Ok(holder_credential) =
        queries::holder_credential(&holder.credentials.view, kept.holder_credential_id.as_str()).await;
    let holder_credential = holder_credential.expect("the holder credential");
    assert_eq!(
        holder_credential.received_offer_id.as_deref(),
        Some(received_offer_id.as_str())
    );
    assert_eq!(holder_credential.credential.unwrap().signed().to_string(), credential);

    let rejected = holder.execute_reject_credential_offer(received_offer_id.clone()).await;
    assert!(
        matches!(
            rejected,
            Err(ExecuteError::Decider(OfferError::CredentialOfferStatusNotPendingError))
        ),
        "{rejected:?}"
    );
    let accepted_again = holder.execute_accept_credential_offer(received_offer_id.clone()).await;
    assert!(
        matches!(
            accepted_again,
            Err(AcceptError::Offer(ExecuteError::Decider(
                OfferError::CredentialOfferNotAcceptableError
            )))
        ),
        "{accepted_again:?}"
    );
    let received_again = holder
        .execute_receive_credential_offer(receive(&received_offer_id, &issuer_url))
        .await;
    assert!(
        matches!(
            received_again,
            Err(ExecuteError::Decider(OfferError::CredentialOfferAlreadyReceivedError))
        ),
        "{received_again:?}"
    );
    let unknown = holder.execute_accept_credential_offer(id()).await;
    assert!(
        matches!(
            unknown,
            Err(AcceptError::Offer(ExecuteError::Decider(
                OfferError::MissingCredentialOfferError
            )))
        ),
        "{unknown:?}"
    );

    let presentation_id = id();
    let created = holder
        .execute_create_presentation(CreatePresentation {
            presentation_id: presentation_id.clone(),
            signed_credentials: vec![credential.parse().unwrap()],
        })
        .await
        .unwrap();
    Holder::wait_for(&holder.presentations.view, &created).await.unwrap();
    let Ok(signed) = queries::signed_presentation(&holder.presentations.view, presentation_id.as_str()).await;
    assert!(signed.is_some());
}

/// The holder context registers a schema for each of its event types, a new start registers the same ones again,
/// and the database refuses data that does not match a schema, which the kit reports as permanent.
#[tokio::test]
async fn registers_the_schema_of_every_event_type() {
    let database = Database::start().await;
    let services = HolderServices::default().await;
    let holder = start(&database, &services).await;
    holder.stop().await;
    start(&database, &services).await.stop().await;

    let client = database.client();
    for schema in schemas() {
        let registered = client.read_event_type(schema.event_type()).await.unwrap();
        assert_eq!(
            registered.schema.as_ref(),
            Some(schema.schema()),
            "{}",
            schema.event_type()
        );
    }

    let store = Store::builder(database.client(), SOURCE).build();
    let refused = store
        .write(
            vec![architecturekit::EventOn::new(
                RECEIVED_OFFERS.build(&[id()]),
                &CredentialOfferRejectedWithoutStatus {
                    received_offer_id: "offer-1".to_string(),
                },
            )],
            vec![architecturekit::Precondition::unconditionally()],
        )
        .await;
    assert!(
        matches!(
            &refused,
            Err(architecturekit::WriteError::Permanent(Permanent::Other(_)))
        ) && format!("{refused:?}").contains("errors/event-schema-violated"),
        "{refused:?}"
    );
}

/// The type of `credential-offer-rejected` with data its schema does not allow.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, architecturekit::Event)]
#[event(type = "com.impierce.unicore.holder.received-offer.credential-offer-rejected")]
struct CredentialOfferRejectedWithoutStatus {
    received_offer_id: String,
}

/// With `--require-event-schemas`, the database refuses event types without a schema. The holder context registers
/// its schemas before it writes, so its commands work, and a type it does not know is refused.
#[tokio::test]
async fn runs_on_a_database_that_requires_event_schemas() {
    let database = Database::start_with(&["--require-event-schemas"]).await;
    let services = HolderServices::default().await;
    let credential = credential_jwt(&services.holder, None).await;
    let issuer_url = issuer(&credential).await;
    let holder = start(&database, &services).await;

    let received_offer_id = id();
    holder
        .execute_receive_credential_offer(receive(&received_offer_id, &issuer_url))
        .await
        .unwrap();
    holder.execute_accept_credential_offer(received_offer_id).await.unwrap();

    let refused = database
        .client()
        .write_events(
            vec![EventCandidate::builder()
                .source(SOURCE.to_string())
                .subject(format!("/holder/received-offer/{}", id()))
                .ty("com.impierce.unicore.holder.received-offer.credential-offer-forgotten".to_string())
                .data(json!({}))
                .build()],
            vec![],
        )
        .await;
    assert!(
        format!("{refused:?}").contains("errors/event-schema-unregistered"),
        "{refused:?}"
    );
}

/// Two commands on one offer at the same time: rejecting it while accepting it waits for the token response. The
/// acceptance decided on the pending offer, so its write fails with a conflict, and the offer stays rejected. The
/// issuer has answered the token request all the same, as it does for a `cqrs-es` aggregate that loses such a race.
#[tokio::test]
async fn a_decision_on_a_state_that_has_moved_on_fails_with_a_conflict() {
    let database = Database::start().await;
    let services = HolderServices::default().await;
    let credential = credential_jwt(&services.holder, None).await;
    let gate = Arc::new(TokenGate::default());
    let issuer_url = serve_fake_issuer_with_token_gate(
        configurations(),
        json!({ "access_token": "token-1", "token_type": "bearer" }),
        json!({ "credentials": [{ "credential": credential }] }),
        Arc::clone(&gate),
    )
    .await;
    let holder = Arc::new(start(&database, &services).await);
    let received_offer_id = id();
    holder
        .execute_receive_credential_offer(receive(&received_offer_id, &issuer_url))
        .await
        .unwrap();

    let accepting = tokio::spawn({
        let (holder, received_offer_id) = (Arc::clone(&holder), received_offer_id.clone());
        async move { holder.execute_accept_credential_offer(received_offer_id).await }
    });
    gate.arrived().await;
    let rejected = holder
        .execute_reject_credential_offer(received_offer_id.clone())
        .await
        .unwrap();
    assert_eq!(rejected[0].ty(), CredentialOfferRejected::EVENT_TYPE);
    gate.release();

    let accepted = accepting.await.unwrap();
    let Err(AcceptError::Offer(error)) = accepted else {
        panic!("a conflict: {accepted:?}");
    };
    assert!(
        matches!(error, ExecuteError::Transient(Transient::Conflict(_))),
        "{error:?}"
    );
    assert_eq!(error.category(), Some(Category::Transient));
    assert!(matches!(
        crate::api::store_error(error, crate::api::offer_error),
        HolderError::Store(StoreError::Conflict)
    ));

    let store = Store::builder(database.client(), SOURCE).build();
    let offer: ReceivedOffer = store.load(&RECEIVED_OFFERS.build(&[&received_offer_id])).await.unwrap();
    assert_eq!(offer.status, OfferStatus::Rejected);
    assert!(offer.token_response.is_none());
}

/// A projection reads its aggregate's subject and every subject below it, but not a sibling whose name starts the
/// same, and skips events of subjects below an item and events of types it does not know.
#[tokio::test]
async fn projections_read_the_subject_tree_of_their_aggregate() {
    let database = Database::start().await;
    let services = HolderServices::default().await;
    let credential = credential_jwt(&services.holder, None).await;
    let issuer_url = issuer(&credential).await;
    let holder = start(&database, &services).await;

    let received_offer_id = id();
    holder
        .execute_receive_credential_offer(receive(&received_offer_id, &issuer_url))
        .await
        .unwrap();
    let foreign = |subject: String, ty: &str, data: Value| {
        EventCandidate::builder()
            .source(SOURCE.to_string())
            .subject(subject)
            .ty(ty.to_string())
            .data(data)
            .build()
    };
    let rejected = json!({ "received_offer_id": received_offer_id, "status": "Rejected" });
    let written = database
        .client()
        .write_events(
            vec![
                // Below the offer: a known type, which the projection must not apply to the offer.
                foreign(
                    format!("/holder/received-offer/{received_offer_id}/note"),
                    CredentialOfferRejected::EVENT_TYPE,
                    rejected.clone(),
                ),
                // A sibling of the tree whose name starts with the name of the tree.
                foreign(
                    format!("/holder/received-offer-archive/{received_offer_id}"),
                    CredentialOfferRejected::EVENT_TYPE,
                    rejected,
                ),
                // An unknown type on the offer itself, which a projection skips.
                foreign(
                    format!("/holder/received-offer/{received_offer_id}"),
                    "com.impierce.unicore.test.note-taken",
                    json!({}),
                ),
            ],
            vec![],
        )
        .await
        .unwrap();

    let subjects = Arc::new(Mutex::new(Vec::new()));
    let recording = projection_fn({
        let subjects = Arc::clone(&subjects);
        move |event: Envelope<StoredEvent>| {
            subjects.lock().unwrap().push(event.subject.to_string());
            async { Ok::<(), Infallible>(()) }
        }
    });
    let store = Store::builder(database.client(), SOURCE).build();
    store
        .catch_up_projection(&Subjects::tree(RECEIVED_OFFERS.root()), &recording)
        .await
        .unwrap();
    assert_eq!(
        *subjects.lock().unwrap(),
        [
            format!("/holder/received-offer/{received_offer_id}"),
            format!("/holder/received-offer/{received_offer_id}/note"),
            format!("/holder/received-offer/{received_offer_id}"),
        ]
    );

    // The view has seen the last of the events, of the unknown type, which it skipped.
    Holder::wait_for(&holder.received_offers.view, &written[2..])
        .await
        .unwrap();
    let Ok(offer) = queries::received_offer(&holder.received_offers.view, received_offer_id.as_str()).await;
    let offer = offer.expect("the offer");
    assert_eq!(offer.status, OfferStatus::Pending);
    let Ok(offers) = queries::received_offers(&holder.received_offers.view).await;
    assert_eq!(offers.len(), 1);
}

/// A command answers with its events; waiting for them on the view that reads their subjects shows the write. Waiting
/// on another view for them times out, since that view never sees them.
#[tokio::test]
async fn reads_its_own_writes_by_waiting_for_the_written_events() {
    let database = Database::start().await;
    let services = HolderServices::default().await;
    let credential = credential_jwt(&services.holder, None).await;
    let issuer_url = issuer(&credential).await;
    let holder = start(&database, &services).await;

    for _ in 0..20 {
        let received_offer_id = id();
        let written = holder
            .execute_receive_credential_offer(receive(&received_offer_id, &issuer_url))
            .await
            .unwrap();
        Holder::wait_for(&holder.received_offers.view, &written).await.unwrap();
        let Ok(offer) = queries::received_offer(&holder.received_offers.view, received_offer_id.as_str()).await;
        assert!(offer.is_some());
    }

    let received_offer_id = id();
    let written = holder
        .execute_receive_credential_offer(receive(&received_offer_id, &issuer_url))
        .await
        .unwrap();
    let elsewhere = Holder::wait_for(&holder.credentials.view, &written).await;
    assert!(matches!(elsewhere, Err(NotCaughtUp::TimedOut(_))), "{elsewhere:?}");
}

/// A new start rebuilds every read model from the events, to the same items.
#[tokio::test]
async fn rebuilds_the_read_models_on_a_new_start() {
    let database = Database::start().await;
    let services = HolderServices::default().await;
    let credential = credential_jwt(&services.holder, None).await;
    let issuer_url = issuer(&credential).await;
    let holder = start(&database, &services).await;

    let (accepted_id, rejected_id) = (id(), id());
    for received_offer_id in [&accepted_id, &rejected_id] {
        holder
            .execute_receive_credential_offer(receive(received_offer_id, &issuer_url))
            .await
            .unwrap();
    }
    let accepted = holder.execute_accept_credential_offer(accepted_id).await.unwrap();
    let rejected = holder.execute_reject_credential_offer(rejected_id).await.unwrap();
    let created = holder
        .execute_create_presentation(CreatePresentation {
            presentation_id: id(),
            signed_credentials: vec![credential.parse().unwrap()],
        })
        .await
        .unwrap();
    Holder::wait_for(&holder.received_offers.view, &rejected).await.unwrap();
    Holder::wait_for(&holder.credentials.view, &accepted.holder_credentials)
        .await
        .unwrap();
    Holder::wait_for(&holder.presentations.view, &created).await.unwrap();
    holder.stop().await;

    let restarted = start(&database, &services).await;
    let Ok(offers) = queries::received_offers(&holder.received_offers.view).await;
    let Ok(rebuilt_offers) = queries::received_offers(&restarted.received_offers.view).await;
    assert_eq!(offers.len(), 2);
    assert_eq!(rebuilt_offers, offers);
    let Ok(credentials) = queries::holder_credentials(&holder.credentials.view).await;
    let Ok(rebuilt_credentials) = queries::holder_credentials(&restarted.credentials.view).await;
    assert_eq!(credentials.len(), 1);
    assert_eq!(rebuilt_credentials, credentials);
    assert_eq!(
        HOLDER_CREDENTIALS.value(accepted.holder_credentials[0].subject(), "holder_credential_id"),
        Some(credentials[0].holder_credential_id.as_str())
    );
    let Ok(presentations) = queries::presentations(&holder.presentations.view).await;
    let Ok(rebuilt_presentations) = queries::presentations(&restarted.presentations.view).await;
    assert_eq!(rebuilt_presentations, presentations);
}

/// With its read models stopped, every use case is carried out and answers as carried out, from
/// what it wrote: a read model that lags behind is no failure of the command.
#[tokio::test]
async fn commands_answer_without_waiting_for_a_read_model_that_lags() {
    use crate::access::Access;

    let database = Database::start().await;
    let services = HolderServices::default().await;
    let credential = credential_jwt(&services.holder, None).await;
    let issuer_url = issuer(&credential).await;
    let holder = start(&database, &services).await;
    let (accepted_id, rejected_id) = (id(), id());
    for received_offer_id in [&accepted_id, &rejected_id] {
        holder
            .execute_receive_credential_offer(receive(received_offer_id, &issuer_url))
            .await
            .unwrap();
    }
    holder.stop().await;
    let access = Access::public();

    let offer = holder
        .accept_credential_offer(&access, accepted_id.as_str())
        .await
        .unwrap();
    assert_eq!(offer.received_offer_id, accepted_id.as_str());
    assert!(offer.credential_offer.is_some());
    assert_eq!(offer.status, crate::views::Status::CredentialsReceived);
    assert_eq!(offer.credentials.len(), 1);
    assert!(offer.token_response.is_some());
    holder
        .reject_credential_offer(&access, rejected_id.as_str())
        .await
        .unwrap();
    let added = holder
        .add_credential(&access, credential.parse().unwrap())
        .await
        .unwrap();
    assert_eq!(added.signed.unwrap().to_string(), credential);
    assert!(added.data.is_some());
    holder
        .receive_credential_offer(&access, receive(&id(), &issuer_url).credential_offer)
        .await
        .unwrap();

    // The read model has not seen them; a query reads it and finds the offer as it was.
    let read = holder
        .received_offer(&access, accepted_id.as_str())
        .await
        .unwrap()
        .unwrap();
    assert!(read.credentials.is_empty());
}

/// An unsigned credential JWT whose subject's name is `name`: adding one decodes its claims without its signature.
fn credential_named(name: &str) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    let encode = |value: Value| URL_SAFE_NO_PAD.encode(value.to_string());
    format!(
        "{}.{}.c2lnbmF0dXJl",
        encode(json!({ "alg": "EdDSA", "typ": "JWT" })),
        encode(json!({
            "vc": {
                "@context": ["https://www.w3.org/2018/credentials/v1"],
                "type": ["VerifiableCredential"],
                "issuer": "did:example:issuer",
                "issuanceDate": "2010-01-01T00:00:00Z",
                "credentialSubject": { "name": name },
            }
        }))
    )
}

fn add(credential: &str) -> crate::holder_credential::AddCredential {
    crate::holder_credential::AddCredential {
        holder_credential_id: id(),
        received_offer_id: None,
        credential: credential.parse().unwrap(),
    }
}

/// An event may take at most 64 KiB. A credential is kept twice in `credential-added`, as itself and decoded, so one
/// of about 40 KiB is refused when it is added, and when the issuer sends it for an accepted offer, before anything is
/// written. The offer stays `Accepted`, and the issued credential is lost.
#[tokio::test]
async fn a_credential_too_large_to_be_added_is_refused_before_anything_is_written() {
    let database = Database::start().await;
    let services = HolderServices::default().await;
    let credential = credential_named(&"a".repeat(30 * 1024));
    assert!(
        (40 * 1024..63 * 1024).contains(&credential.len()),
        "{}",
        credential.len()
    );
    let issuer_url = issuer(&credential).await;
    let holder = start(&database, &services).await;

    let added = holder.execute_add_credential(add(&credential)).await;
    assert!(
        matches!(
            added,
            Err(ExecuteError::Decider(crate::error::CredentialError::CredentialTooLarge))
        ),
        "{added:?}"
    );

    let received_offer_id = id();
    holder
        .execute_receive_credential_offer(receive(&received_offer_id, &issuer_url))
        .await
        .unwrap();
    let accepted = holder.execute_accept_credential_offer(received_offer_id.clone()).await;
    assert!(
        matches!(
            accepted,
            Err(AcceptError::Offer(ExecuteError::Decider(
                OfferError::CredentialTooLargeError
            )))
        ),
        "{accepted:?}"
    );
    let offer = holder.load_received_offer(&received_offer_id).await.unwrap();
    assert_eq!(offer.status, OfferStatus::Accepted);
    assert!(offer.credentials.is_empty());
}

/// A credential of about 63 KiB and more does not even fit into `credential-response-received`; it is refused the
/// same way.
#[tokio::test]
async fn a_credential_too_large_for_its_response_is_refused_the_same_way() {
    let database = Database::start().await;
    let services = HolderServices::default().await;
    let credential = credential_named(&"a".repeat(48 * 1024));
    assert!(credential.len() > 63 * 1024, "{}", credential.len());
    let issuer_url = issuer(&credential).await;
    let holder = start(&database, &services).await;

    let received_offer_id = id();
    holder
        .execute_receive_credential_offer(receive(&received_offer_id, &issuer_url))
        .await
        .unwrap();
    let accepted = holder.execute_accept_credential_offer(received_offer_id.clone()).await;
    assert!(
        matches!(
            accepted,
            Err(AcceptError::Offer(ExecuteError::Decider(
                OfferError::CredentialTooLargeError
            )))
        ),
        "{accepted:?}"
    );
    let offer = holder.load_received_offer(&received_offer_id).await.unwrap();
    assert_eq!(offer.status, OfferStatus::Accepted);
}

/// A presentation carries its credentials, so one of credentials that are kept one by one may not fit. It is refused
/// before it is written.
#[tokio::test]
async fn a_presentation_too_large_to_be_kept_is_refused() {
    let database = Database::start().await;
    let services = HolderServices::default().await;
    let holder = start(&database, &services).await;

    let credential = credential_named(&"a".repeat(20 * 1024));
    holder.execute_add_credential(add(&credential)).await.unwrap();
    let created = holder
        .execute_create_presentation(CreatePresentation {
            presentation_id: id(),
            signed_credentials: vec![credential.parse().unwrap(), credential.parse().unwrap()],
        })
        .await;
    assert!(
        matches!(
            created,
            Err(ExecuteError::Decider(
                crate::error::PresentationError::PresentationTooLargeError
            ))
        ),
        "{created:?}"
    );
}

/// The check is never more lenient than the database: of credentials ever larger, each is either kept or refused by
/// the check, never by the database, and the largest one kept comes within a few hundred bytes of the limit. Its
/// name is of `<`, which the database stores as an escape of six bytes.
#[tokio::test]
async fn the_size_check_keeps_what_the_database_takes() {
    let database = Database::start().await;
    let services = HolderServices::default().await;
    let holder = start(&database, &services).await;
    let size = crate::size::EventSize::new(SOURCE);

    let (mut fits, mut refused) = (1, 16 * 1024);
    while refused - fits > 1 {
        let length = usize::midpoint(fits, refused);
        let command = add(&credential_named(&"<".repeat(length)));
        let subject = architecturekit::Command::subject(&command);
        match holder.execute_add_credential(command).await {
            Ok(written) => {
                let added = architecturekit::decode::<crate::holder_credential::CredentialAdded>(&written[0])
                    .unwrap()
                    .data;
                assert!(size.bytes(&subject, &added) <= crate::size::MAX_EVENT_BYTES);
                fits = length;
            }
            Err(ExecuteError::Decider(crate::error::CredentialError::CredentialTooLarge)) => refused = length,
            Err(error) => panic!("refused by the database at a name of {length} bytes: {error:?}"),
        }
    }
    let command = add(&credential_named(&"<".repeat(fits)));
    let subject = architecturekit::Command::subject(&command);
    // Without the check, the database refuses an event over the limit, as a permanent failure.
    let too_large = database
        .client()
        .write_events(
            vec![EventCandidate::builder()
                .source(SOURCE.to_string())
                .subject(subject.to_string())
                .ty(crate::holder_credential::CredentialAdded::EVENT_TYPE.to_string())
                .data(json!({ "raw": "a".repeat(crate::size::MAX_EVENT_BYTES) }))
                .build()],
            vec![],
        )
        .await;
    assert!(
        format!("{too_large:?}").contains("errors/event-too-large"),
        "{too_large:?}"
    );
    let written = holder.execute_add_credential(command).await.unwrap();
    let added = architecturekit::decode::<crate::holder_credential::CredentialAdded>(&written[0])
        .unwrap()
        .data;
    assert!(
        size.bytes(&subject, &added) > crate::size::MAX_EVENT_BYTES - 64,
        "{}",
        size.bytes(&subject, &added)
    );
}

/// Integers beyond 2^53 in event data are stored and read back exactly, with a registered schema and without one.
#[tokio::test]
async fn keeps_integers_beyond_two_to_the_fifty_third() {
    let database = Database::start().await;
    let services = HolderServices::default().await;
    let _holder = start(&database, &services).await;

    let received_offer_id = id();
    let subject = format!("/holder/received-offer/{received_offer_id}");
    let integers = json!([
        9_007_199_254_740_993_u64,
        9_223_372_036_854_775_807_u64,
        18_446_744_073_709_551_615_u64
    ]);
    let with_schema = json!({
        "received_offer_id": received_offer_id,
        "token_response": { "access_token": "token-1", "token_type": "bearer", "integers": integers },
    });
    let without_schema = json!({ "integers": integers });
    let candidate = |ty: &str, data: &Value| {
        EventCandidate::builder()
            .source(SOURCE.to_string())
            .subject(subject.clone())
            .ty(ty.to_string())
            .data(data.clone())
            .build()
    };
    database
        .client()
        .write_events(
            vec![
                candidate(crate::received_offer::TokenResponseReceived::EVENT_TYPE, &with_schema),
                candidate("com.impierce.unicore.test.integers-noted", &without_schema),
            ],
            vec![],
        )
        .await
        .unwrap();

    let read = Arc::new(Mutex::new(Vec::new()));
    let recording = projection_fn({
        let read = Arc::clone(&read);
        move |event: Envelope<StoredEvent>| {
            read.lock().unwrap().push(event.data.data().clone());
            async { Ok::<(), Infallible>(()) }
        }
    });
    Store::builder(database.client(), SOURCE)
        .build()
        .catch_up_projection(&Subjects::exact(architecturekit::Subject::new(&subject)), &recording)
        .await
        .unwrap();
    assert_eq!(*read.lock().unwrap(), [with_schema, without_schema]);
}

/// Events with data the registered schemas refuse.
#[derive(Clone, Debug, architecturekit::Events)]
enum Refused {
    Rejected(CredentialOfferRejectedWithoutStatus),
}

/// A state that decides nothing.
#[derive(Clone, Debug, Default)]
struct Nothing;

impl architecturekit::State for Nothing {
    type Event = Refused;

    fn evolve(self, _: &Refused) -> Self {
        self
    }
}

/// The failures of the store a command can meet are mapped to the errors of the use cases the HTTP API answers with: a
/// database that cannot be reached to `Unavailable`, data the database refuses to `Unexpected`, a database filled to
/// its capacity to `WritesRefused`. A conflict is checked in
/// `a_decision_on_a_state_that_has_moved_on_fails_with_a_conflict`.
#[tokio::test]
async fn failures_of_the_store_map_to_holder_errors() {
    let database = Database::start().await;
    let services = HolderServices::default().await;
    let holder = start(&database, &services).await;

    // Data the registered schema refuses.
    let decider = architecturekit::Decider::new(
        |command: crate::received_offer::RejectCredentialOffer, _: Nothing| async move {
            Ok::<_, OfferError>(vec![Refused::Rejected(CredentialOfferRejectedWithoutStatus {
                received_offer_id: command.received_offer_id.to_string(),
            })])
        },
    );
    let store = Store::builder(database.client(), SOURCE).build();
    let refused = store
        .execute(
            &decider,
            crate::received_offer::RejectCredentialOffer {
                received_offer_id: id(),
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(refused, ExecuteError::Permanent(Permanent::Other(_))),
        "{refused:?}"
    );
    assert!(matches!(
        crate::api::store_error(refused, crate::api::offer_error),
        HolderError::Store(StoreError::Unexpected(_))
    ));

    // A database filled to its capacity: only one that runs as a process and reports the capacity of a database
    // without a licence.
    let capacity = database.event_capacity().await;
    if let Some(capacity) = capacity.filter(|capacity| database.is_process() && capacity.capacity == 25_000) {
        let issuer_url = issuer(&credential_jwt(&services.holder, None).await).await;
        database.fill(capacity.room()).await;
        let full = holder
            .execute_receive_credential_offer(receive(&id(), &issuer_url))
            .await
            .unwrap_err();
        assert!(matches!(full, ExecuteError::Transient(Transient::Other(_))), "{full:?}");
        assert!(matches!(
            crate::api::store_error(full, crate::api::offer_error),
            HolderError::Store(StoreError::WritesRefused(
                eventsourcingdb::WriteRefusal::CapacityExceeded
            ))
        ));
    }

    // A database that has stopped.
    drop(database);
    let unreachable = holder.execute_reject_credential_offer(id()).await.unwrap_err();
    assert!(
        matches!(unreachable, ExecuteError::Transient(Transient::Other(_))),
        "{unreachable:?}"
    );
    assert!(matches!(
        crate::api::store_error(unreachable, crate::api::offer_error),
        HolderError::Store(StoreError::Unavailable(_))
    ));
}

/// B-22: of two receipts under one new ID at the same time, the one that decided first on the pristine offer but
/// writes second fails with a conflict instead of replacing the other.
#[tokio::test]
async fn a_receipt_racing_another_under_the_same_id_fails_with_a_conflict() {
    use crate::test_utils::serve_credential_offer_with_gate;

    let database = Database::start().await;
    let services = HolderServices::default().await;
    let credential = credential_jwt(&services.holder, None).await;
    let issuer_url = issuer(&credential).await;
    let holder = Arc::new(start(&database, &services).await);
    let received_offer_id = id();

    let by_value = receive(&received_offer_id, &issuer_url);
    let oid4vci::credential_offer::CredentialOffer::CredentialOffer(parameters) = by_value.credential_offer.clone()
    else {
        unreachable!()
    };
    let gate = Arc::new(TokenGate::default());
    let uri = serve_credential_offer_with_gate(serde_json::to_value(&*parameters).unwrap(), Arc::clone(&gate)).await;
    let by_reference = ReceiveCredentialOffer {
        received_offer_id: received_offer_id.clone(),
        credential_offer: oid4vci::credential_offer::CredentialOffer::CredentialOfferUri(uri),
    };

    let racing = tokio::spawn({
        let holder = Arc::clone(&holder);
        async move { holder.execute_receive_credential_offer(by_reference).await }
    });
    gate.arrived().await;
    holder.execute_receive_credential_offer(by_value).await.unwrap();
    gate.release();

    let raced = racing.await.unwrap();
    assert!(
        matches!(raced, Err(ExecuteError::Transient(Transient::Conflict(_)))),
        "{raced:?}"
    );
    let offer: ReceivedOffer = Store::builder(database.client(), SOURCE)
        .build()
        .load(&RECEIVED_OFFERS.build(&[&received_offer_id]))
        .await
        .unwrap();
    assert!(offer.credential_offer.is_some());
}

/// The container path of the test database (feature `docker-tests`): the holder context starts on a database in a
/// Docker container, whatever `EVENTSOURCINGDB_BINARY` names, and keeps an offer it receives.
#[cfg(feature = "docker-tests")]
#[tokio::test]
async fn runs_on_a_database_in_a_container() {
    let database = Database::start_in_container().await;
    let services = HolderServices::default().await;
    let holder = start(&database, &services).await;
    let issuer_url = issuer(&credential_jwt(&services.holder, None).await).await;
    let received_offer_id = id();

    holder
        .execute_receive_credential_offer(receive(&received_offer_id, &issuer_url))
        .await
        .unwrap();

    let loaded = holder.load_received_offer(&received_offer_id).await.unwrap();
    assert_eq!(loaded.status, OfferStatus::Pending);
}
