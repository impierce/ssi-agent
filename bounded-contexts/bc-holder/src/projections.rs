//! The read models of the holder context (`model/holder/read-models.esdm.yaml`), in memory, rebuilt from the first
//! event on every start, and the queries of `model/holder/queries.esdm.yaml` on them.
//!
//! The items are the view types of `agent_holder`, which the HTTP API returns, so the answers keep their shape.
//! Each projection takes the ID of an item from the subject of the event.

use crate::holder_credential::{CredentialAdded, HolderCredentialEvent};
use crate::presentation::{PresentationCreated, PresentationEvent};
use crate::received_offer::ReceivedOfferEvent;
use crate::subjects::{HOLDER_CREDENTIALS, PRESENTATIONS, RECEIVED_OFFERS};
use agent_holder::credential::aggregate::Credential as HolderCredentialView;
use agent_holder::offer::aggregate::Offer as ReceivedOfferView;
use agent_holder::presentation::aggregate::Presentation as PresentationView;
use architecturekit::{
    Envelope, InMemoryView, KeyedView, Projection, Revision, Subject, SubjectScheme, View, ViewError,
};
use futures::TryStreamExt as _;
use identity_kit::vc::Jwt;
use std::convert::Infallible;

/// The ID of the item an event is about, from its subject.
fn id_of<'a>(scheme: &SubjectScheme, placeholder: &str, subject: &'a Subject) -> &'a str {
    // The projections read only the subjects of their scheme, so every subject follows it.
    scheme.value(subject, placeholder).unwrap_or_default()
}

/// Every item of `view`, newest first, as the list queries of the model ask.
async fn newest_first<T: Clone + Send + Sync + 'static>(view: &InMemoryView<String, T>) -> Vec<T> {
    let Ok(mut items): Result<Vec<T>, Infallible> = view.all().try_collect().await;
    items.reverse();
    items
}

/// `received-offers`: every received offer with its current state, by ID.
#[derive(Debug)]
pub struct ReceivedOffers {
    pub view: InMemoryView<String, ReceivedOfferView>,
}

impl Default for ReceivedOffers {
    fn default() -> Self {
        Self {
            view: InMemoryView::new(|offer: &ReceivedOfferView| offer.received_offer_id.clone()),
        }
    }
}

impl Projection for ReceivedOffers {
    type Event = ReceivedOfferEvent;
    type Error = ViewError;

    async fn apply(&self, event: Envelope<ReceivedOfferEvent>) -> Result<(), ViewError> {
        use ReceivedOfferEvent as E;
        let id = id_of(&RECEIVED_OFFERS, "received_offer_id", &event.subject).to_string();
        match &event.data {
            E::CredentialOfferReceived(received) => self.view.upsert(&id, &event, |offer| {
                offer.received_offer_id.clone_from(&id);
                offer.credential_offer = Some(received.credential_offer.0.clone());
                offer.credential_configurations = Some(
                    received
                        .credential_configurations
                        .iter()
                        .map(|(id, configuration)| (id.clone(), configuration.0.clone()))
                        .collect(),
                );
            }),
            E::CredentialOfferAccepted(accepted) => self
                .view
                .update(&id, &event, |offer| offer.status = accepted.status.0.clone()),
            E::TokenResponseReceived(received) => self.view.update(&id, &event, |offer| {
                offer.token_response = Some(received.token_response.0.clone());
            }),
            E::CredentialResponseReceived(received) => self.view.update(&id, &event, |offer| {
                offer.status = received.status.0.clone();
                offer.credentials = received
                    .credentials
                    .iter()
                    .map(|credential| credential.0.clone())
                    .collect();
            }),
            E::CredentialOfferRejected(rejected) => self
                .view
                .update(&id, &event, |offer| offer.status = rejected.status.0.clone()),
        }
        .map(|_| ())
    }

    fn seen(&self, event_id: Revision) {
        self.view.seen(event_id);
    }
}

impl ReceivedOffers {
    /// `get-all-holder-credential-offers`.
    pub async fn all(&self) -> Vec<ReceivedOfferView> {
        newest_first(&self.view).await
    }

    /// `get-holder-offer-by-id`.
    pub async fn get(&self, received_offer_id: &str) -> Option<ReceivedOfferView> {
        let Ok(offer) = self.view.get(received_offer_id).await;
        offer
    }
}

/// `holder-credentials`: every holder credential, by ID.
#[derive(Debug)]
pub struct HolderCredentials {
    pub view: InMemoryView<String, HolderCredentialView>,
}

impl Default for HolderCredentials {
    fn default() -> Self {
        Self {
            view: InMemoryView::new(|credential: &HolderCredentialView| credential.holder_credential_id.clone()),
        }
    }
}

impl Projection for HolderCredentials {
    type Event = HolderCredentialEvent;
    type Error = ViewError;

    async fn apply(&self, event: Envelope<HolderCredentialEvent>) -> Result<(), ViewError> {
        let id = id_of(&HOLDER_CREDENTIALS, "holder_credential_id", &event.subject).to_string();
        let HolderCredentialEvent::CredentialAdded(CredentialAdded {
            received_offer_id,
            credential,
            data,
            ..
        }) = &event.data;
        // As is, a credential added again under the same ID replaces the earlier one.
        self.view
            .upsert(&id, &event, |item| {
                *item = HolderCredentialView {
                    holder_credential_id: id.clone(),
                    received_offer_id: received_offer_id.clone(),
                    signed: Some(credential.0.clone()),
                    data: Some(data.0.clone()),
                };
            })
            .map(|_| ())
    }

    fn seen(&self, event_id: Revision) {
        self.view.seen(event_id);
    }
}

impl HolderCredentials {
    /// `get-all-holder-credentials`.
    pub async fn all(&self) -> Vec<HolderCredentialView> {
        newest_first(&self.view).await
    }

    /// `get-holder-credential-by-id`.
    pub async fn get(&self, holder_credential_id: &str) -> Option<HolderCredentialView> {
        let Ok(credential) = self.view.get(holder_credential_id).await;
        credential
    }
}

/// `presentations`: every presentation, by ID.
#[derive(Debug)]
pub struct Presentations {
    pub view: InMemoryView<String, PresentationView>,
}

impl Default for Presentations {
    fn default() -> Self {
        Self {
            view: InMemoryView::new(|presentation: &PresentationView| presentation.presentation_id.clone()),
        }
    }
}

impl Projection for Presentations {
    type Event = PresentationEvent;
    type Error = ViewError;

    async fn apply(&self, event: Envelope<PresentationEvent>) -> Result<(), ViewError> {
        let id = id_of(&PRESENTATIONS, "presentation_id", &event.subject).to_string();
        let PresentationEvent::Created(PresentationCreated {
            signed_presentation, ..
        }) = &event.data;
        self.view
            .upsert(&id, &event, |item| {
                *item = PresentationView {
                    presentation_id: id.clone(),
                    signed: Some(signed_presentation.0.clone()),
                };
            })
            .map(|_| ())
    }

    fn seen(&self, event_id: Revision) {
        self.view.seen(event_id);
    }
}

impl Presentations {
    /// `get-all-holder-presentations`.
    pub async fn all(&self) -> Vec<PresentationView> {
        newest_first(&self.view).await
    }

    /// `get-holder-presentation-by-id`.
    pub async fn get(&self, presentation_id: &str) -> Option<PresentationView> {
        let Ok(presentation) = self.view.get(presentation_id).await;
        presentation
    }

    /// `get-signed-holder-presentation`.
    pub async fn signed(&self, presentation_id: &str) -> Option<Jwt> {
        self.get(presentation_id)
            .await
            .and_then(|presentation| presentation.signed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::holder_credential::CredentialAdded;
    use crate::received_offer::{
        CredentialOfferAccepted, CredentialOfferReceived, CredentialOfferRejected, CredentialResponseReceived,
        TokenResponseReceived,
    };
    use crate::schema::{
        Credential, CredentialData, CredentialOffer, OfferStatus, PresentationJwt, ReceivedCredential, TokenResponse,
    };
    use agent_holder::credential::aggregate::Data;
    use agent_holder::offer::aggregate::{OfferCredential, Status};
    use architecturekit::testing::{project, stored_events_at};
    use serde_json::json;

    const CREDENTIAL: &str = "eyJhbGciOiJFZERTQSJ9.eyJ2YyI6e319.c2lnbmF0dXJl";

    fn offer_subject(id: &str) -> Subject {
        RECEIVED_OFFERS.build(&[id])
    }

    fn received(id: &str) -> ReceivedOfferEvent {
        ReceivedOfferEvent::CredentialOfferReceived(CredentialOfferReceived {
            received_offer_id: id.to_string(),
            credential_offer: CredentialOffer(
                serde_json::from_value(json!({
                    "credential_issuer": "https://issuer.example",
                    "credential_configuration_ids": ["badge"],
                }))
                .unwrap(),
            ),
            credential_configurations: [(
                "badge".to_string(),
                serde_json::from_value(json!({
                    "format": "jwt_vc_json",
                    "credential_definition": { "type": ["VerifiableCredential"] },
                }))
                .unwrap(),
            )]
            .into(),
        })
    }

    fn status(status: Status) -> OfferStatus {
        OfferStatus(status)
    }

    #[tokio::test]
    async fn received_offers_follow_their_events_newest_first() {
        let offers = ReceivedOffers::default();
        let token_response: oid4vci::token_response::TokenResponse =
            serde_json::from_value(json!({ "access_token": "token-1", "token_type": "bearer" })).unwrap();
        let accepted = [
            received("offer-1"),
            ReceivedOfferEvent::CredentialOfferAccepted(CredentialOfferAccepted {
                received_offer_id: "offer-1".to_string(),
                status: status(Status::Accepted),
            }),
            ReceivedOfferEvent::TokenResponseReceived(TokenResponseReceived {
                received_offer_id: "offer-1".to_string(),
                token_response: TokenResponse(token_response),
            }),
            ReceivedOfferEvent::CredentialResponseReceived(CredentialResponseReceived {
                received_offer_id: "offer-1".to_string(),
                status: status(Status::CredentialsReceived),
                credentials: vec![ReceivedCredential(OfferCredential {
                    holder_credential_id: "credential-1".to_string(),
                    credential: CREDENTIAL.parse().unwrap(),
                })],
            }),
        ];
        let rejected = [
            received("offer-2"),
            ReceivedOfferEvent::CredentialOfferRejected(CredentialOfferRejected {
                received_offer_id: "offer-2".to_string(),
                status: status(Status::Rejected),
            }),
        ];
        let mut history = stored_events_at(&offer_subject("offer-1"), 0, chrono::Utc::now(), accepted);
        history.extend(stored_events_at(
            &offer_subject("offer-2"),
            4,
            chrono::Utc::now(),
            rejected,
        ));
        project(&offers, history).await.unwrap();

        let offer = offers.get("offer-1").await.unwrap();
        assert_eq!(offer.received_offer_id, "offer-1");
        assert_eq!(offer.status, Status::CredentialsReceived);
        assert_eq!(offer.token_response.unwrap().access_token, "token-1");
        assert_eq!(offer.credentials[0].holder_credential_id, "credential-1");
        assert_eq!(
            offer.credential_offer.unwrap().credential_configuration_ids.as_slice(),
            ["badge".to_string()]
        );
        assert!(offer.credential_configurations.unwrap().contains_key("badge"));
        assert_eq!(offers.get("offer-2").await.unwrap().status, Status::Rejected);
        assert!(offers.get("offer-3").await.is_none());

        let all: Vec<String> = offers
            .all()
            .await
            .into_iter()
            .map(|offer| offer.received_offer_id)
            .collect();
        assert_eq!(all, ["offer-2", "offer-1"]);

        // As is, an offer received again keeps its status and replaces the offer.
        project(
            &offers,
            stored_events_at(&offer_subject("offer-2"), 6, chrono::Utc::now(), [received("offer-2")]),
        )
        .await
        .unwrap();
        assert_eq!(offers.get("offer-2").await.unwrap().status, Status::Rejected);
    }

    #[tokio::test]
    async fn holder_credentials_and_presentations_are_kept_by_id() {
        let credentials = HolderCredentials::default();
        let added = |received_offer_id: Option<&str>| {
            HolderCredentialEvent::CredentialAdded(CredentialAdded {
                holder_credential_id: "ignored, the subject names the ID".to_string(),
                received_offer_id: received_offer_id.map(ToString::to_string),
                credential: Credential(CREDENTIAL.parse().unwrap()),
                data: CredentialData(Data {
                    raw: json!({ "type": ["VerifiableCredential"] }),
                }),
            })
        };
        let mut history = stored_events_at(
            &HOLDER_CREDENTIALS.build(&["credential-1"]),
            0,
            chrono::Utc::now(),
            [added(Some("offer-1"))],
        );
        history.extend(stored_events_at(
            &HOLDER_CREDENTIALS.build(&["credential-2"]),
            1,
            chrono::Utc::now(),
            [added(None)],
        ));
        project(&credentials, history).await.unwrap();

        let credential = credentials.get("credential-1").await.unwrap();
        assert_eq!(credential.holder_credential_id, "credential-1");
        assert_eq!(credential.received_offer_id.as_deref(), Some("offer-1"));
        assert_eq!(credential.signed.unwrap().to_string(), CREDENTIAL);
        assert_eq!(credential.data.unwrap().raw["type"][0], "VerifiableCredential");
        let all: Vec<String> = credentials
            .all()
            .await
            .into_iter()
            .map(|credential| credential.holder_credential_id)
            .collect();
        assert_eq!(all, ["credential-2", "credential-1"]);

        let presentations = Presentations::default();
        project(
            &presentations,
            stored_events_at(
                &PRESENTATIONS.build(&["presentation-1"]),
                0,
                chrono::Utc::now(),
                [PresentationEvent::Created(PresentationCreated {
                    presentation_id: "presentation-1".to_string(),
                    signed_presentation: PresentationJwt(CREDENTIAL.parse().unwrap()),
                })],
            ),
        )
        .await
        .unwrap();
        assert_eq!(
            presentations.signed("presentation-1").await.unwrap().to_string(),
            CREDENTIAL
        );
        assert_eq!(presentations.all().await.len(), 1);
        assert!(presentations.get("presentation-2").await.is_none());
    }
}
