use super::policy::CredentialSignatures;
use crate::generic_oid4vc::GenericAuthorizationRequest;
use cqrs_es::DomainEvent;
use oid4vp::token::vp_token_validator::DecodedVpToken;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, strum::Display)]
pub enum AuthorizationRequestEvent {
    AuthorizationRequestCreated {
        authorization_request: Box<GenericAuthorizationRequest>,
    },
    FormUrlEncodedAuthorizationRequestCreated {
        form_url_encoded_authorization_request: String,
    },
    AuthorizationRequestObjectSigned {
        signed_authorization_request_object: String,
    },
    SIOPv2AuthorizationResponseVerified {
        id_token: String,
        state: Option<String>,
        validated: bool,
    },
    OID4VPAuthorizationResponseVerified {
        vp_token: DecodedVpToken,
        /// What the Default Verification Policy decided about the signatures of the presented credentials. Only
        /// present when policies decided about the response.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        credential_signatures: Option<CredentialSignatures>,
        state: Option<String>,
        validated: bool,
    },
}

impl DomainEvent for AuthorizationRequestEvent {
    fn event_type(&self) -> String {
        self.to_string()
    }

    fn event_version(&self) -> String {
        "1".to_string()
    }
}
