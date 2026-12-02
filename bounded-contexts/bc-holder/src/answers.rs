//! The answers of the queries: the response types of the holder routes of the HTTP API, the view types of
//! `agent_holder`, built from the items of the read models, so that the responses keep their shape.

use crate::data::OfferStatus;
use crate::projections::{HolderCredentialItem, PresentationItem, ReceivedOfferItem};
use agent_holder::credential::aggregate::{Credential as CredentialView, Data};
use agent_holder::offer::aggregate::{Offer as OfferView, OfferCredential, Status};
use agent_holder::presentation::aggregate::Presentation as PresentationView;

impl From<OfferStatus> for Status {
    fn from(status: OfferStatus) -> Self {
        match status {
            OfferStatus::Pending => Self::Pending,
            OfferStatus::Accepted => Self::Accepted,
            OfferStatus::CredentialsReceived => Self::CredentialsReceived,
            OfferStatus::Rejected => Self::Rejected,
        }
    }
}

impl From<ReceivedOfferItem> for OfferView {
    fn from(item: ReceivedOfferItem) -> Self {
        Self {
            received_offer_id: item.received_offer_id,
            credential_offer: item.credential_offer.map(|offer| offer.parameters().clone()),
            status: item.status.into(),
            credential_configurations: item.credential_configurations.map(|configurations| {
                configurations
                    .into_iter()
                    .map(|(id, configuration)| (id, configuration.configuration().clone()))
                    .collect()
            }),
            token_response: item
                .token_response
                .map(|token_response| token_response.token_response().clone()),
            credentials: item
                .credentials
                .into_iter()
                .map(|received| OfferCredential {
                    holder_credential_id: received.holder_credential_id.into(),
                    credential: received.credential.signed().clone(),
                })
                .collect(),
        }
    }
}

impl From<HolderCredentialItem> for CredentialView {
    fn from(item: HolderCredentialItem) -> Self {
        Self {
            holder_credential_id: item.holder_credential_id,
            received_offer_id: item.received_offer_id,
            signed: item.credential.map(|credential| credential.signed().clone()),
            data: item.data.map(|data| Data { raw: data.raw }),
        }
    }
}

impl From<PresentationItem> for PresentationView {
    fn from(item: PresentationItem) -> Self {
        Self {
            presentation_id: item.presentation_id,
            signed: item.signed.map(|signed| signed.jwt().clone()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::{CredentialData, ReceivedCredential};
    use crate::projections::tests::{configurations, credential, credential_offer, token_response, CREDENTIAL};
    use serde_json::json;

    /// The responses are those the HTTP API answers with today.
    #[test]
    fn answers_keep_the_shape_of_the_responses() {
        let offer = OfferView::from(ReceivedOfferItem {
            received_offer_id: "offer-1".to_string(),
            received_at: None,
            credential_offer: Some(credential_offer()),
            status: OfferStatus::CredentialsReceived,
            credential_configurations: Some(configurations()),
            token_response: Some(token_response()),
            credentials: vec![ReceivedCredential {
                holder_credential_id: crate::Id::new("credential-1").unwrap(),
                credential: credential(),
            }],
        });
        assert_eq!(
            serde_json::to_value(offer).unwrap(),
            json!({
                "id": "offer-1",
                "credential_offer": {
                    "credential_issuer": "https://issuer.example",
                    "credential_configuration_ids": ["badge"],
                },
                "status": "CredentialsReceived",
                "credential_configurations": {
                    "badge": { "format": "jwt_vc_json", "credential_definition": { "type": ["VerifiableCredential"] } },
                },
                "token_response": { "access_token": "token-1", "token_type": "bearer" },
                "credentials": [{ "holder_credential_id": "credential-1", "credential": CREDENTIAL }],
            })
        );

        let holder_credential = CredentialView::from(HolderCredentialItem {
            holder_credential_id: "credential-1".to_string(),
            added_at: None,
            received_offer_id: None,
            credential: Some(credential()),
            data: Some(CredentialData { raw: json!({}) }),
        });
        assert_eq!(
            serde_json::to_value(holder_credential).unwrap(),
            json!({ "id": "credential-1", "received_offer_id": null, "signed": CREDENTIAL, "data": { "raw": {} } })
        );

        let presentation = PresentationView::from(PresentationItem {
            presentation_id: "presentation-1".to_string(),
            created_at: None,
            signed: None,
        });
        assert_eq!(
            serde_json::to_value(presentation).unwrap(),
            json!({ "id": "presentation-1", "signed": null })
        );
    }
}
