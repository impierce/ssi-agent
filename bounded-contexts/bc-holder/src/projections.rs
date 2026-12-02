//! The read models of the holder context (`model/holder/read-models.esdm.yaml`), in memory, rebuilt from the first
//! event on every start. Each projection reads the subjects of one aggregate, and takes the ID of an item from the
//! subject of the event; an event on any other subject below the same root is skipped.
//!
//! The items describe what a view stores. What a caller sees is decided by the queries ([`crate::queries`]) and
//! their answers ([`crate::answers`]).

use crate::data::{
    Credential, CredentialConfiguration, CredentialData, CredentialOffer, OfferStatus, PresentationJwt,
    ReceivedCredential, TokenResponse,
};
use crate::holder_credential::{CredentialAdded, HolderCredentialEvent};
use crate::presentation::{PresentationCreated, PresentationEvent};
use crate::received_offer::ReceivedOfferEvent;
use crate::subjects::{HOLDER_CREDENTIALS, PRESENTATIONS, RECEIVED_OFFERS};
use architecturekit::{Envelope, InMemoryView, Projection, Revision, State, ViewError};
use std::collections::HashMap;

/// An item of `received-offers`: a received offer with its current state.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ReceivedOfferItem {
    pub received_offer_id: String,
    /// The ID of the event that received the offer, which orders the list newest first.
    pub received_at: Option<Revision>,
    pub credential_offer: Option<CredentialOffer>,
    pub status: OfferStatus,
    pub credential_configurations: Option<HashMap<String, CredentialConfiguration>>,
    pub token_response: Option<TokenResponse>,
    pub credentials: Vec<ReceivedCredential>,
}

impl ReceivedOfferItem {
    /// Takes the item one event further. The ID of the item is not taken from the event: the projection takes it
    /// from the subject, a caller that loads one offer knows it.
    fn apply(&mut self, event: &ReceivedOfferEvent) {
        use ReceivedOfferEvent as E;
        match event {
            E::CredentialOfferReceived(received) => {
                self.credential_offer = Some(received.credential_offer.clone());
                self.credential_configurations = Some(received.credential_configurations.clone());
            }
            E::CredentialOfferAccepted(accepted) => self.status = accepted.status.into(),
            E::TokenResponseReceived(received) => self.token_response = Some(received.token_response.clone()),
            E::CredentialResponseReceived(received) => {
                self.status = received.status.into();
                self.credentials.clone_from(&received.credentials);
            }
            E::CredentialOfferRejected(rejected) => self.status = rejected.status.into(),
        }
    }
}

/// The item of one offer, folded from the events of its subject, so that a command answers with what it wrote
/// without waiting for the read model (see [`crate::facade::Holder::load_received_offer`]).
impl State for ReceivedOfferItem {
    type Event = ReceivedOfferEvent;

    fn evolve(mut self, event: &ReceivedOfferEvent) -> Self {
        self.apply(event);
        self
    }
}

/// `received-offers`: every received offer, by ID.
#[derive(Debug)]
pub struct ReceivedOffers {
    pub(crate) view: InMemoryView<String, ReceivedOfferItem>,
}

impl Default for ReceivedOffers {
    fn default() -> Self {
        Self {
            view: InMemoryView::new(|offer: &ReceivedOfferItem| offer.received_offer_id.clone()),
        }
    }
}

impl Projection for ReceivedOffers {
    type Event = ReceivedOfferEvent;
    type Error = ViewError;

    async fn apply(&self, event: Envelope<ReceivedOfferEvent>) -> Result<(), ViewError> {
        let Some(id) = RECEIVED_OFFERS.value(&event.subject, "received_offer_id") else {
            return Ok(());
        };
        match &event.data {
            // No event of `bc-holder` receives an offer twice (B-22), and none of the `cqrs-es` implementation was
            // carried over (B-24). Were one read, it would replace the offer and keep its status and credentials, as
            // in the `cqrs-es` implementation.
            ReceivedOfferEvent::CredentialOfferReceived(_) => self.view.upsert(id, &event, |offer| {
                id.clone_into(&mut offer.received_offer_id);
                offer.received_at.get_or_insert(event.id);
                offer.apply(&event.data);
            }),
            _ => self.view.update(id, &event, |offer| offer.apply(&event.data)),
        }?;
        Ok(())
    }

    fn seen(&self, event_id: Revision) {
        self.view.seen(event_id);
    }
}

/// An item of `holder-credentials`: a credential the holder keeps.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct HolderCredentialItem {
    pub holder_credential_id: String,
    /// The ID of the event that first added the credential, which orders the list newest first.
    pub added_at: Option<Revision>,
    pub received_offer_id: Option<String>,
    pub credential: Option<Credential>,
    pub data: Option<CredentialData>,
}

impl HolderCredentialItem {
    /// The holder credential `holder_credential_id` that `added`, the event `added_at`, added. A credential added
    /// again under the same ID replaces the earlier one, in the place of the earlier one in the list.
    #[must_use]
    pub fn added(holder_credential_id: &str, added: &CredentialAdded, added_at: Option<Revision>) -> Self {
        Self {
            holder_credential_id: holder_credential_id.to_owned(),
            added_at,
            received_offer_id: added.received_offer_id.clone(),
            credential: Some(added.credential.clone()),
            data: Some(added.data.clone()),
        }
    }
}

/// `holder-credentials`: every holder credential, by ID.
#[derive(Debug)]
pub struct HolderCredentials {
    pub(crate) view: InMemoryView<String, HolderCredentialItem>,
}

impl Default for HolderCredentials {
    fn default() -> Self {
        Self {
            view: InMemoryView::new(|credential: &HolderCredentialItem| credential.holder_credential_id.clone()),
        }
    }
}

impl Projection for HolderCredentials {
    type Event = HolderCredentialEvent;
    type Error = ViewError;

    async fn apply(&self, event: Envelope<HolderCredentialEvent>) -> Result<(), ViewError> {
        let Some(id) = HOLDER_CREDENTIALS.value(&event.subject, "holder_credential_id") else {
            return Ok(());
        };
        let HolderCredentialEvent::CredentialAdded(added) = &event.data;
        self.view.upsert(id, &event, |item| {
            *item = HolderCredentialItem::added(id, added, item.added_at.or(Some(event.id)));
        })?;
        Ok(())
    }

    fn seen(&self, event_id: Revision) {
        self.view.seen(event_id);
    }
}

/// An item of `presentations`: a signed presentation.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PresentationItem {
    pub presentation_id: String,
    /// The ID of the event that first created the presentation, which orders the list newest first.
    pub created_at: Option<Revision>,
    pub signed: Option<PresentationJwt>,
}

impl PresentationItem {
    /// The presentation `presentation_id` that `created`, the event `created_at`, created. A presentation created
    /// again under the same ID replaces the earlier one, in the place of the earlier one in the list.
    #[must_use]
    pub fn created(presentation_id: &str, created: &PresentationCreated, created_at: Option<Revision>) -> Self {
        Self {
            presentation_id: presentation_id.to_owned(),
            created_at,
            signed: Some(created.signed_presentation.clone()),
        }
    }
}

/// `presentations`: every presentation, by ID.
#[derive(Debug)]
pub struct Presentations {
    pub(crate) view: InMemoryView<String, PresentationItem>,
}

impl Default for Presentations {
    fn default() -> Self {
        Self {
            view: InMemoryView::new(|presentation: &PresentationItem| presentation.presentation_id.clone()),
        }
    }
}

impl Projection for Presentations {
    type Event = PresentationEvent;
    type Error = ViewError;

    async fn apply(&self, event: Envelope<PresentationEvent>) -> Result<(), ViewError> {
        let Some(id) = PRESENTATIONS.value(&event.subject, "presentation_id") else {
            return Ok(());
        };
        let PresentationEvent::Created(created) = &event.data;
        self.view.upsert(id, &event, |item| {
            *item = PresentationItem::created(id, created, item.created_at.or(Some(event.id)));
        })?;
        Ok(())
    }

    fn seen(&self, event_id: Revision) {
        self.view.seen(event_id);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::received_offer::{
        CredentialOfferAccepted, CredentialOfferReceived, CredentialOfferRejected, CredentialResponseReceived,
        TokenResponseReceived,
    };
    use architecturekit::testing::{expect_items, project, stored_events_at};
    use architecturekit::Subject;
    use serde_json::json;

    pub(crate) const CREDENTIAL: &str = "eyJhbGciOiJFZERTQSJ9.eyJ2YyI6e319.c2lnbmF0dXJl";

    pub(crate) fn credential() -> Credential {
        Credential::new(CREDENTIAL.parse().unwrap())
    }

    fn offer_subject(id: &str) -> Subject {
        RECEIVED_OFFERS.build(&[id])
    }

    pub(crate) fn credential_offer() -> CredentialOffer {
        CredentialOffer::new(
            serde_json::from_value(json!({
                "credential_issuer": "https://issuer.example",
                "credential_configuration_ids": ["badge"],
            }))
            .unwrap(),
        )
    }

    pub(crate) fn configurations() -> HashMap<String, CredentialConfiguration> {
        [(
            "badge".to_string(),
            CredentialConfiguration::new(
                serde_json::from_value(json!({
                    "format": "jwt_vc_json",
                    "credential_definition": { "type": ["VerifiableCredential"] },
                }))
                .unwrap(),
            ),
        )]
        .into()
    }

    pub(crate) fn token_response() -> TokenResponse {
        TokenResponse::new(
            serde_json::from_value(json!({ "access_token": "token-1", "token_type": "bearer" })).unwrap(),
        )
    }

    fn received(id: &str) -> ReceivedOfferEvent {
        ReceivedOfferEvent::CredentialOfferReceived(CredentialOfferReceived {
            received_offer_id: id.to_string(),
            credential_offer: credential_offer(),
            credential_configurations: configurations(),
        })
    }

    #[tokio::test]
    async fn received_offers_follow_their_events() {
        let offers = ReceivedOffers::default();
        let accepted = [
            received("offer-1"),
            ReceivedOfferEvent::CredentialOfferAccepted(CredentialOfferAccepted {
                received_offer_id: "offer-1".to_string(),
                status: crate::data::AcceptedStatus,
            }),
            ReceivedOfferEvent::TokenResponseReceived(TokenResponseReceived {
                received_offer_id: "offer-1".to_string(),
                token_response: token_response(),
            }),
            ReceivedOfferEvent::CredentialResponseReceived(CredentialResponseReceived {
                received_offer_id: "offer-1".to_string(),
                status: crate::data::CredentialsReceivedStatus,
                credentials: vec![ReceivedCredential {
                    holder_credential_id: crate::Id::new("credential-1").unwrap(),
                    credential: credential(),
                }],
            }),
        ];
        let rejected = [
            received("offer-2"),
            ReceivedOfferEvent::CredentialOfferRejected(CredentialOfferRejected {
                received_offer_id: "offer-2".to_string(),
                status: crate::data::RejectedStatus,
            }),
        ];
        let mut history = stored_events_at(&offer_subject("offer-1"), 0, chrono::Utc::now(), accepted);
        history.extend(stored_events_at(
            &offer_subject("offer-2"),
            4,
            chrono::Utc::now(),
            rejected,
        ));
        // Not an offer: a subject below the one of an offer.
        history.extend(stored_events_at(
            &Subject::new("/holder/received-offer/offer-3/note"),
            6,
            chrono::Utc::now(),
            [received("offer-3")],
        ));
        project(&offers, history).await.unwrap();

        let offer_2 = ReceivedOfferItem {
            received_offer_id: "offer-2".to_string(),
            received_at: Some(Revision::from(4)),
            credential_offer: Some(credential_offer()),
            status: OfferStatus::Rejected,
            credential_configurations: Some(configurations()),
            ..ReceivedOfferItem::default()
        };
        expect_items(
            &offers.view,
            [
                ReceivedOfferItem {
                    received_offer_id: "offer-1".to_string(),
                    received_at: Some(Revision::from(0)),
                    status: OfferStatus::CredentialsReceived,
                    token_response: Some(token_response()),
                    credentials: vec![ReceivedCredential {
                        holder_credential_id: crate::Id::new("credential-1").unwrap(),
                        credential: credential(),
                    }],
                    ..offer_2.clone()
                },
                offer_2.clone(),
            ],
        )
        .await;

        // An offer received again, which `bc-holder` does not write, keeps its status and replaces the offer.
        project(
            &offers,
            stored_events_at(&offer_subject("offer-2"), 7, chrono::Utc::now(), [received("offer-2")]),
        )
        .await
        .unwrap();
        assert_eq!(
            crate::queries::received_offer(&offers.view, "offer-2").await,
            Ok(Some(offer_2))
        );
    }

    #[tokio::test]
    async fn holder_credentials_and_presentations_are_kept_by_id() {
        let credentials = HolderCredentials::default();
        let added = |received_offer_id: Option<&str>| {
            HolderCredentialEvent::CredentialAdded(CredentialAdded {
                holder_credential_id: "ignored, the subject names the ID".to_string(),
                received_offer_id: received_offer_id.map(ToString::to_string),
                credential: credential(),
                data: CredentialData {
                    raw: json!({ "type": ["VerifiableCredential"] }),
                },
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
        let item = |id: &str, added_at: u32, received_offer_id: Option<&str>| HolderCredentialItem {
            holder_credential_id: id.to_string(),
            added_at: Some(Revision::from(added_at)),
            received_offer_id: received_offer_id.map(ToString::to_string),
            credential: Some(credential()),
            data: Some(CredentialData {
                raw: json!({ "type": ["VerifiableCredential"] }),
            }),
        };
        expect_items(
            &credentials.view,
            [item("credential-1", 0, Some("offer-1")), item("credential-2", 1, None)],
        )
        .await;

        let presentations = Presentations::default();
        let jwt: identity_kit::vc::Jwt = CREDENTIAL.parse().unwrap();
        project(
            &presentations,
            stored_events_at(
                &PRESENTATIONS.build(&["presentation-1"]),
                0,
                chrono::Utc::now(),
                [PresentationEvent::Created(PresentationCreated {
                    presentation_id: "presentation-1".to_string(),
                    signed_presentation: PresentationJwt::new(jwt.clone()),
                })],
            ),
        )
        .await
        .unwrap();
        expect_items(
            &presentations.view,
            [PresentationItem {
                presentation_id: "presentation-1".to_string(),
                created_at: Some(Revision::from(0)),
                signed: Some(PresentationJwt::new(jwt)),
            }],
        )
        .await;
    }
}
