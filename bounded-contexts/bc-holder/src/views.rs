//! The response types of the holder routes of the HTTP API: what a caller sees of a received offer, a holder credential
//! and a presentation. [`crate::answers`] builds them from the items of the read models.

use crate::signed::SignedCredential;
use identity_kit::vc::Jwt;
use oid4vci::credential_issuer::credential_configurations_supported::CredentialConfigurationsSupportedObject;
use oid4vci::credential_offer::CredentialOfferParameters;
use oid4vci::token_response::TokenResponse;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq, utoipa::ToSchema)]
pub enum Status {
    #[default]
    Pending,
    Accepted,
    CredentialsReceived,
    Rejected,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, utoipa::ToSchema)]
pub struct OfferCredential {
    pub holder_credential_id: String,
    pub credential: SignedCredential,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, utoipa::ToSchema)]
#[schema(as = OfferView)]
pub struct Offer {
    #[serde(rename = "id")]
    pub received_offer_id: String,
    // TODO: provide full type
    #[schema(value_type = Option<Object>)]
    pub credential_offer: Option<CredentialOfferParameters>,
    #[schema(inline)]
    pub status: Status,
    // TODO: provide full type
    #[schema(value_type = Option<Object>)]
    pub credential_configurations: Option<HashMap<String, CredentialConfigurationsSupportedObject>>,
    // TODO: provide full type
    #[schema(value_type = Option<Object>)]
    pub token_response: Option<TokenResponse>,
    // TODO: These should not be part of this Aggregate. Instead, an Event Subscriber should be listening to the
    // `CredentialResponseReceived` event and then trigger the `CredentialCommand::AddCredential` command. We can do
    // this once we have a mechanism implemented that can both listen to events as well as trigger commands.
    pub credentials: Vec<OfferCredential>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, utoipa::ToSchema)]
pub struct Data {
    pub raw: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, utoipa::ToSchema)]
#[schema(as = CredentialView)]
pub struct Credential {
    #[serde(rename = "id")]
    pub holder_credential_id: String,
    pub received_offer_id: Option<String>,
    #[schema(value_type = Option<String>)]
    pub signed: Option<SignedCredential>,
    pub data: Option<Data>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, utoipa::ToSchema)]
#[schema(as = PresentationView)]
pub struct Presentation {
    #[serde(rename = "id")]
    pub presentation_id: String,
    #[schema(value_type = Option<String>)]
    pub signed: Option<Jwt>,
}
