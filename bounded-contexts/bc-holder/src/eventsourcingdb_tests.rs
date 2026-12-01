//! The facade against a real `EventSourcingDB` in a Docker container (feature `docker-tests`).
//!
//! `architecturekit::testing::Database` would start the container, but its feature `testcontainers` needs
//! `testcontainers` 0.28, which cannot share the workspace with `testcontainers-modules` 0.15 (`testcontainers`
//! 0.27): their `bollard` versions pin different `bollard-stubs` 1.x versions exactly. So the container is started
//! with `testcontainers` 0.27, with the command `eventsourcingdb::container` uses.

use crate::conformance::{credential_jwt, serve_fake_issuer};
use crate::facade::{AcceptError, Holder, HolderError};
use crate::presentation::CreatePresentation;
use crate::received_offer::ReceiveCredentialOffer;
use crate::{Dependencies, Id, Refusal};
use agent_holder::offer::aggregate::Status;
use agent_holder::offer::error::OfferError;
use agent_holder::services::HolderServices;
use agent_secret_manager::service::Service as _;
use architecturekit::eventsourcingdb::Client;
use architecturekit::{ExecuteError, Store};
use serde_json::json;
use std::time::Duration;
use testcontainers_modules::testcontainers::core::{ContainerPort, WaitFor};
use testcontainers_modules::testcontainers::runners::AsyncRunner as _;
use testcontainers_modules::testcontainers::{ContainerAsync, GenericImage, ImageExt as _};

const API_TOKEN: &str = "secret";
const SOURCE: &str = "https://unicore.test";

struct Database {
    url: url::Url,
    _container: ContainerAsync<GenericImage>,
}

impl Database {
    async fn start() -> Self {
        let tag = std::env::var("EVENTSOURCINGDB_IMAGE_TAG").unwrap_or_else(|_| "latest".to_string());
        let container = GenericImage::new("thenativeweb/eventsourcingdb", &tag)
            .with_exposed_port(ContainerPort::Tcp(3000))
            .with_wait_for(WaitFor::Nothing)
            .with_cmd([
                "run",
                "--api-token",
                API_TOKEN,
                "--data-directory-temporary",
                "--http-enabled",
                "--https-enabled=false",
                "--http-port",
                "3000",
            ])
            .start()
            .await
            .expect("starting EventSourcingDB");
        let port = container.get_host_port_ipv4(3000).await.unwrap();
        let url: url::Url = format!("http://127.0.0.1:{port}").parse().unwrap();
        let client = Client::new(url.clone(), API_TOKEN);
        for _ in 0..100 {
            if client.ping().await.is_ok() {
                return Self {
                    url,
                    _container: container,
                };
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("EventSourcingDB did not answer");
    }

    fn store(&self) -> Store {
        Store::builder(Client::new(self.url.clone(), API_TOKEN), SOURCE).build()
    }
}

fn id() -> Id {
    Id::new(uuid::Uuid::new_v4().to_string()).unwrap()
}

/// Receives an offer, accepts it as the HTTP API does, refuses to reject it then, presents the credential it brought,
/// and rebuilds every read model from the events on a new start.
#[tokio::test]
#[serial_test::serial]
async fn holds_credentials_of_accepted_offers() {
    let database = Database::start().await;
    let services = HolderServices::default().await;
    let credential = credential_jwt(&services.holder, None).await;
    let configuration = json!({
        "format": "jwt_vc_json",
        "credential_definition": { "type": ["VerifiableCredential"] },
    });
    let issuer_url = serve_fake_issuer(
        json!({ "badge": configuration }),
        json!({ "access_token": "token-1", "token_type": "bearer" }),
        json!({ "credentials": [{ "credential": credential }] }),
    )
    .await;
    let dependencies = Dependencies::new(services);
    let holder = Holder::start(database.store(), &dependencies).await.unwrap();

    let received_offer_id = id();
    let received = holder
        .receive_credential_offer(
            serde_json::from_value::<ReceiveCredentialOffer>(json!({
                "received_offer_id": received_offer_id,
                "credential_offer": { "credential_offer": {
                    "credential_issuer": issuer_url.as_str().trim_end_matches('/'),
                    "credential_configuration_ids": ["badge"],
                    "grants": { "urn:ietf:params:oauth:grant-type:pre-authorized_code": { "pre-authorized_code": "code-1" } },
                }},
            }))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(received.status, Status::Pending);

    let accepted = holder.accept_credential_offer(received_offer_id.clone()).await.unwrap();
    assert_eq!(accepted.status, Status::CredentialsReceived);
    let [kept] = accepted.credentials.as_slice() else {
        panic!("one credential");
    };
    let holder_credential = holder.holder_credentials.get(&kept.holder_credential_id).await.unwrap();
    assert_eq!(
        holder_credential.received_offer_id.as_deref(),
        Some(received_offer_id.as_str())
    );
    assert_eq!(holder_credential.signed.unwrap().to_string(), credential);

    let rejected = holder.reject_credential_offer(received_offer_id.clone()).await;
    assert!(
        matches!(
            rejected,
            Err(HolderError::Execute(ExecuteError::Decider(Refusal(
                OfferError::CredentialOfferStatusNotPendingError
            ))))
        ),
        "{rejected:?}"
    );
    assert_eq!(
        holder.load_received_offer(&received_offer_id).await.unwrap().status,
        Status::CredentialsReceived
    );

    let unknown = holder.accept_credential_offer(id()).await;
    assert!(
        matches!(
            unknown,
            Err(AcceptError::Offer(HolderError::Execute(ExecuteError::Decider(
                Refusal(OfferError::MissingCredentialOfferError)
            ))))
        ),
        "{unknown:?}"
    );

    let presentation_id = id();
    holder
        .create_presentation(CreatePresentation {
            presentation_id: presentation_id.clone(),
            signed_credentials: vec![credential.parse().unwrap()],
        })
        .await
        .unwrap();
    assert!(holder.presentations.signed(presentation_id.as_str()).await.is_some());
    holder.stop();

    let restarted = Holder::start(database.store(), &dependencies).await.unwrap();
    let wait = Duration::from_secs(5);
    let rebuilt = tokio::time::timeout(wait, async {
        loop {
            if restarted.presentations.get(presentation_id.as_str()).await.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(rebuilt.is_ok(), "the read models were not rebuilt");
    assert_eq!(
        restarted
            .received_offers
            .get(received_offer_id.as_str())
            .await
            .unwrap()
            .status,
        Status::CredentialsReceived
    );
    assert_eq!(restarted.holder_credentials.all().await.len(), 1);
}
