//! Foreign types in the data of events.
//!
//! The `Event` derive derives the schema of an event from its fields, so every field type implements
//! [`architecturekit::Schema`]. The protocol types of `oid4vci` and `identity_kit` and the types of `agent_holder`
//! do not, and the orphan rule forbids implementing the trait for them here, so each enters an event through a
//! transparent newtype with a hand-written schema. The schemas follow the model under `model/holder`; they say no
//! more than it does, as `EventSourcingDB` refuses every event that does not match a registered schema, and a
//! registered schema cannot change.

use agent_holder::credential::aggregate::Data;
use agent_holder::credential::signed::SignedCredential;
use agent_holder::offer::aggregate::{OfferCredential, Status};
use architecturekit::Schema;
use identity_kit::vc::Jwt;
use oid4vci::credential_issuer::credential_configurations_supported::CredentialConfigurationsSupportedObject;
use oid4vci::credential_offer::CredentialOfferParameters;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

macro_rules! described {
    ($(#[$meta:meta])* $name:ident($inner:ty) => $schema:tt) => {
        $(#[$meta])*
        #[derive(Clone, Debug, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(pub $inner);

        impl Schema for $name {
            fn schema() -> Value {
                json!($schema)
            }
        }

        impl From<$inner> for $name {
            fn from(inner: $inner) -> Self {
                Self(inner)
            }
        }
    };
}

described!(
    /// The `OpenID4VCI` Credential Offer parameters.
    CredentialOffer(CredentialOfferParameters) => {
        "type": "object",
        "properties": {
            "credential_issuer": { "type": "string" },
            "credential_configuration_ids": { "type": "array", "items": { "type": "string" }, "minItems": 1 },
            "grants": { "type": "object" }
        },
        "required": ["credential_issuer", "credential_configuration_ids"]
    }
);

described!(
    /// A Credential Configuration of the credential issuer.
    CredentialConfiguration(CredentialConfigurationsSupportedObject) => { "type": "object" }
);

described!(
    /// The OAuth 2.0 token response, with the access token.
    TokenResponse(oid4vci::token_response::TokenResponse) => {
        "type": "object",
        "properties": { "access_token": { "type": "string" }, "token_type": { "type": "string" } },
        "required": ["access_token", "token_type"]
    }
);

described!(
    /// The status of a received offer.
    OfferStatus(Status) => { "type": "string", "enum": ["Pending", "Accepted", "CredentialsReceived", "Rejected"] }
);

described!(
    /// A credential JWT or a `vc+sd-jwt` credential.
    Credential(SignedCredential) => { "type": "string" }
);

described!(
    /// A credential the credential issuer sent for a received offer, with the ID it is kept under.
    ReceivedCredential(OfferCredential) => {
        "type": "object",
        "properties": { "holder_credential_id": { "type": "string" }, "credential": { "type": "string" } },
        "required": ["holder_credential_id", "credential"],
        "additionalProperties": false
    }
);

described!(
    /// The decoded credential.
    CredentialData(Data) => {
        "type": "object",
        "properties": { "raw": {} },
        "required": ["raw"],
        "additionalProperties": false
    }
);

described!(
    /// A signed presentation JWT.
    PresentationJwt(Jwt) => { "type": "string" }
);
