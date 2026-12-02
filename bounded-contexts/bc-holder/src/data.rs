//! The types in the data of the events, owned by this crate. Their serialization is the one the events of the
//! `cqrs-es` implementation had, since the scenarios of the model compare event data exactly, and the one of the
//! response types of [`crate::views`].
//!
//! The `Event` derive derives the schema of an event from its fields, so every field type implements
//! [`architecturekit::Schema`]. Types that hold only types the derive knows derive it as well. Two kinds of values
//! cannot:
//!
//! - the objects the credential issuer sends, which are typed by the `OpenID4VCI` library (`oid4vci`), and a signed
//!   credential or presentation, typed by [`crate::signed`] and `identity_kit`. The orphan rule forbids implementing
//!   `Schema` for them here, so each is held by a newtype of this crate with a hand-written schema. The newtype keeps
//!   its value private and hands out only what the deciders and read models need.
//! - the status of an offer, an enum, whose schema the derive refuses to derive.
//!
//! The hand-written schemas follow the model under `model/holder` and say no more than it does: `EventSourcingDB`
//! refuses every event that does not match a registered schema, and a registered schema cannot change.

use crate::signed::SignedCredential;
use crate::Id;
use architecturekit::Schema;
use identity_kit::vc::Jwt;
use oid4vci::credential_issuer::credential_configurations_supported::CredentialConfigurationsSupportedObject;
use oid4vci::credential_offer::CredentialOfferParameters;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// A value of another crate in the data of an event, with the schema `$schema`. The value is boxed where it is large,
/// so that the enums of events stay small.
macro_rules! held {
    ($(#[$meta:meta])* $name:ident($inner:ty) => $schema:tt) => {
        $(#[$meta])*
        #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name($inner);

        impl Schema for $name {
            fn schema() -> Value {
                json!($schema)
            }
        }
    };
}

held!(
    /// The `OpenID4VCI` Credential Offer parameters, as the credential issuer sent them.
    CredentialOffer(Box<CredentialOfferParameters>) => {
        "type": "object",
        "properties": {
            "credential_issuer": { "type": "string" },
            "credential_configuration_ids": { "type": "array", "items": { "type": "string" }, "minItems": 1 },
            "grants": { "type": "object" }
        },
        "required": ["credential_issuer", "credential_configuration_ids"]
    }
);

impl CredentialOffer {
    pub(crate) fn new(parameters: CredentialOfferParameters) -> Self {
        Self(Box::new(parameters))
    }

    pub(crate) fn parameters(&self) -> &CredentialOfferParameters {
        &self.0
    }
}

held!(
    /// A Credential Configuration of the credential issuer, as it sent it.
    CredentialConfiguration(Box<CredentialConfigurationsSupportedObject>) => { "type": "object" }
);

impl CredentialConfiguration {
    pub(crate) fn new(configuration: CredentialConfigurationsSupportedObject) -> Self {
        Self(Box::new(configuration))
    }

    pub(crate) fn configuration(&self) -> &CredentialConfigurationsSupportedObject {
        &self.0
    }
}

held!(
    /// The OAuth 2.0 token response of the issuer's authorization server, with the access token.
    TokenResponse(Box<oid4vci::token_response::TokenResponse>) => {
        "type": "object",
        "properties": { "access_token": { "type": "string" }, "token_type": { "type": "string" } },
        "required": ["access_token", "token_type"]
    }
);

impl TokenResponse {
    pub(crate) fn new(token_response: oid4vci::token_response::TokenResponse) -> Self {
        Self(Box::new(token_response))
    }

    pub(crate) fn token_response(&self) -> &oid4vci::token_response::TokenResponse {
        &self.0
    }
}

held!(
    /// A credential JWT or a `vc+sd-jwt` credential.
    Credential(SignedCredential) => { "type": "string" }
);

impl Credential {
    #[must_use]
    pub fn new(credential: SignedCredential) -> Self {
        Self(credential)
    }

    #[must_use]
    pub fn signed(&self) -> &SignedCredential {
        &self.0
    }
}

held!(
    /// A signed presentation JWT.
    PresentationJwt(Jwt) => { "type": "string" }
);

impl PresentationJwt {
    pub(crate) fn new(jwt: Jwt) -> Self {
        Self(jwt)
    }

    #[must_use]
    pub fn jwt(&self) -> &Jwt {
        &self.0
    }
}

/// The status of a received offer, written as the name of its variant.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum OfferStatus {
    #[default]
    Pending,
    Accepted,
    CredentialsReceived,
    Rejected,
}

/// The status an event of a received offer sets, which is the same for every event of its type: written as that
/// status, with the schema `{ "const": <status> }`, as the model says.
macro_rules! status_set_by_event {
    ($(#[$meta:meta])* $name:ident => $status:ident) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(into = "OfferStatus", try_from = "OfferStatus")]
        pub struct $name;

        impl From<$name> for OfferStatus {
            fn from(_: $name) -> Self {
                Self::$status
            }
        }

        impl TryFrom<OfferStatus> for $name {
            type Error = String;

            fn try_from(status: OfferStatus) -> Result<Self, String> {
                match status {
                    OfferStatus::$status => Ok(Self),
                    other => Err(format!("expected the status `{}`, not `{other:?}`", stringify!($status))),
                }
            }
        }

        impl Schema for $name {
            fn schema() -> Value {
                json!({ "const": stringify!($status) })
            }
        }
    };
}

status_set_by_event!(
    /// The status of `credential-offer-accepted`.
    AcceptedStatus => Accepted
);
status_set_by_event!(
    /// The status of `credential-response-received`.
    CredentialsReceivedStatus => CredentialsReceived
);
status_set_by_event!(
    /// The status of `credential-offer-rejected`.
    RejectedStatus => Rejected
);

/// A credential the credential issuer sent for a received offer, with the ID it is kept under as a holder credential.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, Schema)]
pub struct ReceivedCredential {
    pub holder_credential_id: Id,
    pub credential: Credential,
}

/// The decoded credential: the `vc` claim of a credential JWT, or the credential of a `vc+sd-jwt` credential with its
/// disclosures applied.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, Schema)]
pub struct CredentialData {
    pub raw: Value,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::views::{Data, OfferCredential, Status};

    /// The data keeps the serialization of the response types, which is the one the events of the `cqrs-es`
    /// implementation had.
    #[test]
    fn serializes_as_the_responses_do() {
        for (ours, theirs) in [
            (OfferStatus::Pending, Status::Pending),
            (OfferStatus::Accepted, Status::Accepted),
            (OfferStatus::CredentialsReceived, Status::CredentialsReceived),
            (OfferStatus::Rejected, Status::Rejected),
        ] {
            assert_eq!(
                serde_json::to_value(ours).unwrap(),
                serde_json::to_value(theirs).unwrap()
            );
        }

        let credential: SignedCredential = crate::signed::SD_JWT.parse().unwrap();
        let ours = ReceivedCredential {
            holder_credential_id: Id::new("credential-1").unwrap(),
            credential: Credential::new(credential.clone()),
        };
        let theirs = OfferCredential {
            holder_credential_id: "credential-1".to_string(),
            credential,
        };
        assert_eq!(
            serde_json::to_value(ours).unwrap(),
            serde_json::to_value(theirs).unwrap()
        );

        let raw = json!({ "type": ["VerifiableCredential"] });
        assert_eq!(
            serde_json::to_value(CredentialData { raw: raw.clone() }).unwrap(),
            serde_json::to_value(Data { raw }).unwrap()
        );
    }

    #[test]
    fn the_status_of_an_event_is_a_constant() {
        assert_eq!(AcceptedStatus::schema(), json!({ "const": "Accepted" }));
        assert_eq!(serde_json::to_value(RejectedStatus).unwrap(), json!("Rejected"));
        assert!(serde_json::from_value::<CredentialsReceivedStatus>(json!("CredentialsReceived")).is_ok());
        assert!(serde_json::from_value::<CredentialsReceivedStatus>(json!("Accepted")).is_err());
    }

    #[test]
    fn derives_the_schemas_of_owned_types() {
        assert_eq!(
            CredentialData::schema(),
            json!({
                "type": "object",
                "properties": { "raw": {} },
                "required": ["raw"],
                "additionalProperties": false
            })
        );
        assert_eq!(
            ReceivedCredential::schema()["required"],
            json!(["holder_credential_id", "credential"])
        );
    }
}
