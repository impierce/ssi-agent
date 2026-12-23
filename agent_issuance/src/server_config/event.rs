use agent_shared::{config::Authorization, signing_algorithms::deserialize_known_algorithms};
use cqrs_es::DomainEvent;
use identity_kit::jose::JwsAlgorithm;
use oid4vci::credential_issuer::{
    authorization_server_metadata::AuthorizationServerMetadata,
    credential_configurations_supported::CredentialConfigurationsSupportedObject,
    credential_issuer_metadata::CredentialIssuerMetadata,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use strum::Display;

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, Display)]
pub enum ServerConfigEvent {
    ServerMetadataInitialized {
        authorization_server_metadata: Box<AuthorizationServerMetadata>,
        credential_issuer_metadata: Box<CredentialIssuerMetadata>,
        cryptographic_binding_methods_supported: Vec<String>,
        #[serde(deserialize_with = "deserialize_known_algorithms")]
        signing_algorithms_supported: Vec<JwsAlgorithm>,
    },
    IssuerUrlUpdated {
        authorization_server_metadata: Box<AuthorizationServerMetadata>,
        credential_issuer_metadata: Box<CredentialIssuerMetadata>,
    },
    IssuerDisplayUpdated {
        credential_issuer_metadata: Box<CredentialIssuerMetadata>,
    },
    CryptographicBindingMethodsUpdated {
        cryptographic_binding_methods_supported: Vec<String>,
        credential_issuer_metadata: Box<CredentialIssuerMetadata>,
        credential_configurations: HashMap<String, (bool, CredentialConfigurationsSupportedObject, Authorization)>,
    },
    SigningAlgorithmsUpdated {
        #[serde(deserialize_with = "deserialize_known_algorithms")]
        signing_algorithms_supported: Vec<JwsAlgorithm>,
        credential_issuer_metadata: Box<CredentialIssuerMetadata>,
        credential_configurations: HashMap<String, (bool, CredentialConfigurationsSupportedObject, Authorization)>,
    },
    CredentialConfigurationUpdated {
        credential_configuration_id: String,
        credential_issuer_metadata: Box<CredentialIssuerMetadata>,
        credential_configurations: HashMap<String, (bool, CredentialConfigurationsSupportedObject, Authorization)>,
    },
    CredentialConfigurationRemoved {
        credential_configuration_id: String,
        credential_issuer_metadata: Box<CredentialIssuerMetadata>,
        credential_configurations: HashMap<String, (bool, CredentialConfigurationsSupportedObject, Authorization)>,
    },
}

impl DomainEvent for ServerConfigEvent {
    fn event_type(&self) -> String {
        self.to_string()
    }

    fn event_version(&self) -> String {
        "1".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Events stored when the algorithms were `jsonwebtoken`'s may name one that is no `JwsAlgorithm`.
    #[test]
    fn stored_signing_algorithms_events_still_load() {
        let stored = json!({
            "SigningAlgorithmsUpdated": {
                "signing_algorithms_supported": ["ES256", "HS256", "EdDSA", "RS512"],
                "credential_issuer_metadata": CredentialIssuerMetadata::default(),
                "credential_configurations": {}
            }
        });

        let event: ServerConfigEvent = serde_json::from_value(stored).unwrap();

        assert_eq!(
            event,
            ServerConfigEvent::SigningAlgorithmsUpdated {
                signing_algorithms_supported: vec![JwsAlgorithm::ES256, JwsAlgorithm::EdDSA],
                credential_issuer_metadata: Box::default(),
                credential_configurations: HashMap::new(),
            }
        );
    }
}
