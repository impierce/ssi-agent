use crate::offer::aggregate::{DeliveryMethod, DeliveryOptions};
use oid4vci::{
    credential_issuer::{
        authorization_server_metadata::AuthorizationServerMetadata,
        credential_issuer_metadata::CredentialIssuerMetadata,
    },
    credential_offer::{GrantType, TxCodeConstraints},
    credential_request::CredentialRequest,
};
use serde::Deserialize;
use shared_kernel::authorization::CommandOperation;

#[derive(Debug, Deserialize, strum::VariantNames)]
pub enum OfferCommand {
    CreateCredentialOffer {
        offer_id: String,
        template_ids: Vec<String>,
        grant_types: Vec<GrantType>,
        tx_code_constraints: Option<TxCodeConstraints>,
        delivery_options: Option<DeliveryOptions>,
    },
    AddCredentials {
        offer_id: String,
        credential_ids: Vec<String>,
        template_ids: Vec<String>,
    },
    SendCredentialOffer {
        offer_id: String,
        delivery_method: DeliveryMethod,
    },

    // OpenID4VCI Pre-Authorized Code Flow
    VerifyCredentialRequest {
        offer_id: String,
        credential_issuer_metadata: Box<CredentialIssuerMetadata>,
        authorization_server_metadata: Box<AuthorizationServerMetadata>,
        credential_request: CredentialRequest,
        /// A Public Offer is redeemable by any number of wallets, so it is not bound to the holder of its first
        /// verified Credential Request.
        is_public_offer: bool,
    },
    CreateCredentialResponse {
        offer_id: String,
        signed_credentials: Vec<(serde_json::Value, Option<String>)>,
    },
}

impl CommandOperation for OfferCommand {
    fn operation_name(&self) -> &'static str {
        match self {
            Self::CreateCredentialOffer { .. } => "issuance.offers.create",
            Self::AddCredentials { .. } => "issuance.offers.credentials.add",
            Self::SendCredentialOffer { .. } => "issuance.offers.send",
            Self::VerifyCredentialRequest { .. } => "issuance.offers.credential_request.verify",
            Self::CreateCredentialResponse { .. } => "issuance.offers.credential_response.create",
        }
    }
}
