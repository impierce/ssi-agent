//! The credential issuer metadata, the authorization server metadata and the credential configurations of the
//! instance, in one record. Subject `/issuance/server-config/SERVER-CONFIG-001`.
//!
//! The events carry what changed: the metadata of the initialization, the URL, the display, the binding methods, the
//! signing algorithms, one configuration, the ID of a configuration removed. The state derives the credential issuer
//! metadata, which advertise every configuration. A command that changes nothing writes nothing, so that the start and
//! the reaction to template events may send every command again. Every command declares "state as read".

use crate::error::ServerConfigError::{
    self, AlreadyInitialized, RemoveProvisionedCredentialConfigurationError, TooLarge,
    UnsupportedCredentialFormatIdentifierError, UpdateProvisionedCredentialConfigurationError,
};
use crate::schemas::event;
use crate::services::Services;
use crate::subjects::{self, SERVER_CONFIG_ID};
use agent_shared::config::{Authorization, CredentialConfiguration};
use agent_shared::UrlAppendHelpers as _;
use architecturekit::{Command, Decider, Events, Precondition, State, Subject};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use eventsourcingdb::EventSize;
use jsonwebtoken::Algorithm;
use oid4vci::credential_format_profiles::vc_jose_cose::vc_sd_jwt;
use oid4vci::credential_format_profiles::w3c_verifiable_credentials::jwt_vc_json;
use oid4vci::credential_format_profiles::{CredentialFormats, Parameters};
use oid4vci::credential_issuer::authorization_server_metadata::AuthorizationServerMetadata;
use oid4vci::credential_issuer::credential_configurations_supported::{
    AlgIdentifier, CredentialConfigurationsSupportedObject,
};
use oid4vci::credential_issuer::credential_issuer_metadata::CredentialIssuerMetadata;
use oid4vci::proof::{KeyProofMetadata, ProofType};
use serde::{Deserialize, Serialize};
use shared_kernel::authorization::CommandOperation;
use std::collections::{BTreeMap, HashMap};
use url::Url;

/// The metadata were set.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ServerMetadataInitialized {
    pub authorization_server_metadata: Box<AuthorizationServerMetadata>,
    pub credential_issuer_metadata: Box<CredentialIssuerMetadata>,
    pub cryptographic_binding_methods_supported: Vec<String>,
    pub signing_algorithms_supported: Vec<Algorithm>,
}
event!(
    ServerMetadataInitialized,
    "com.impierce.unicore.issuance.server-config.server-metadata-initialized"
);

/// The issuer and the endpoints were moved to `url`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct IssuerUrlUpdated {
    pub url: Url,
}
event!(
    IssuerUrlUpdated,
    "com.impierce.unicore.issuance.server-config.issuer-url-updated"
);

/// The display of the credential issuer metadata was replaced.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct IssuerDisplayUpdated {
    pub display: Option<Vec<serde_json::Value>>,
}
event!(
    IssuerDisplayUpdated,
    "com.impierce.unicore.issuance.server-config.issuer-display-updated"
);

/// The cryptographic binding methods were replaced, in every configuration too.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CryptographicBindingMethodsUpdated {
    pub cryptographic_binding_methods_supported: Vec<String>,
}
event!(
    CryptographicBindingMethodsUpdated,
    "com.impierce.unicore.issuance.server-config.cryptographic-binding-methods-updated"
);

/// The signing algorithms were replaced; every configuration got their proof signing algorithms and the credential
/// signing algorithms of the event.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SigningAlgorithmsUpdated {
    pub signing_algorithms_supported: Vec<Algorithm>,
    pub credential_signing_alg_values_supported: Vec<AlgIdentifier>,
}
event!(
    SigningAlgorithmsUpdated,
    "com.impierce.unicore.issuance.server-config.signing-algorithms-updated"
);

/// A credential configuration was added or replaced.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CredentialConfigurationUpdated {
    pub credential_configuration_id: String,
    pub provisioned: bool,
    pub credential_configuration: CredentialConfigurationsSupportedObject,
    pub authorization: Authorization,
}
event!(
    CredentialConfigurationUpdated,
    "com.impierce.unicore.issuance.server-config.credential-configuration-updated"
);

/// A credential configuration was removed.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CredentialConfigurationRemoved {
    pub credential_configuration_id: String,
}
event!(
    CredentialConfigurationRemoved,
    "com.impierce.unicore.issuance.server-config.credential-configuration-removed"
);

#[derive(Clone, Debug, PartialEq, Events)]
#[allow(
    clippy::large_enum_variant,
    reason = "the event types are written by name, as the other contexts write theirs; an event is decided rarely"
)]
pub enum ServerConfigEvent {
    ServerMetadataInitialized(ServerMetadataInitialized),
    IssuerUrlUpdated(IssuerUrlUpdated),
    IssuerDisplayUpdated(IssuerDisplayUpdated),
    CryptographicBindingMethodsUpdated(CryptographicBindingMethodsUpdated),
    SigningAlgorithmsUpdated(SigningAlgorithmsUpdated),
    CredentialConfigurationUpdated(CredentialConfigurationUpdated),
    CredentialConfigurationRemoved(CredentialConfigurationRemoved),
}

/// A credential configuration of the state: whether it was provisioned, its object and its holder authorization.
pub type Configuration = (bool, CredentialConfigurationsSupportedObject, Authorization);

/// The server config as its events say.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ServerConfig {
    /// Whether any event was written.
    pub exists: bool,
    pub initialized: bool,
    pub authorization_server_metadata: AuthorizationServerMetadata,
    /// The credential issuer metadata, advertising every configuration.
    pub credential_issuer_metadata: CredentialIssuerMetadata,
    pub credential_configurations: BTreeMap<String, Configuration>,
    pub cryptographic_binding_methods_supported: Vec<String>,
    pub signing_algorithms_supported: Vec<Algorithm>,
}

/// The algorithms as identifiers of the metadata.
fn alg_identifiers(algorithms: &[Algorithm]) -> Vec<AlgIdentifier> {
    algorithms
        .iter()
        .filter_map(|algorithm| {
            serde_json::to_value(algorithm)
                .ok()
                .and_then(|value| value.as_str().map(|name| AlgIdentifier::String(name.to_string())))
        })
        .collect()
}

/// The proof types of configurations with the signing algorithms `algorithms`.
fn proof_types_supported(algorithms: &[Algorithm]) -> HashMap<ProofType, KeyProofMetadata> {
    HashMap::from_iter([(
        ProofType::Jwt,
        KeyProofMetadata {
            proof_signing_alg_values_supported: alg_identifiers(algorithms),
        },
    )])
}

/// The credential signing algorithms of configurations: the preferred one only, as credentials are signed with it.
#[must_use]
pub fn credential_signing_alg_values_supported(preferred: Algorithm) -> Vec<AlgIdentifier> {
    alg_identifiers(&[preferred])
}

impl ServerConfig {
    /// The metadata with the issuer and every endpoint they have moved to `url`, and the credential endpoint.
    #[must_use]
    pub fn with_issuer_url(&self, url: &Url) -> (AuthorizationServerMetadata, CredentialIssuerMetadata) {
        let mut authorization_server_metadata = self.authorization_server_metadata.clone();
        authorization_server_metadata.issuer = url.clone();
        if authorization_server_metadata.authorization_endpoint.is_some() {
            authorization_server_metadata.authorization_endpoint = Some(url.append_path_segment("auth/authorize"));
        }
        if authorization_server_metadata.token_endpoint.is_some() {
            authorization_server_metadata.token_endpoint = Some(url.append_path_segment("auth/token"));
        }
        if authorization_server_metadata
            .pushed_authorization_request_endpoint
            .is_some()
        {
            authorization_server_metadata.pushed_authorization_request_endpoint =
                Some(url.append_path_segment("auth/par"));
        }
        if authorization_server_metadata
            .interactive_authorization_endpoint
            .is_some()
        {
            authorization_server_metadata.interactive_authorization_endpoint =
                Some(url.append_path_segment("auth/par"));
        }

        let mut credential_issuer_metadata = self.credential_issuer_metadata.clone();
        credential_issuer_metadata.credential_issuer = url.clone().into();
        credential_issuer_metadata.credential_endpoint = url.append_path_segment("openid4vci/credential");
        if credential_issuer_metadata.nonce_endpoint.is_some() {
            credential_issuer_metadata.nonce_endpoint = Some(url.append_path_segment("openid4vci/nonce"));
        }

        (authorization_server_metadata, credential_issuer_metadata)
    }

    /// The object a configuration of a template gets: the binding methods and proof signing algorithms of the state,
    /// `preferred` as credential signing algorithm and, for `dc+sd-jwt`, the `vct` under `public_url`.
    ///
    /// # Errors
    ///
    /// If the format is none of `jwt_vc_json`, `dc+sd-jwt` and `vc+sd-jwt`.
    pub fn configuration_object(
        &self,
        credential_configuration: &CredentialConfiguration,
        public_url: &Url,
        preferred: Algorithm,
    ) -> Result<CredentialConfigurationsSupportedObject, ServerConfigError> {
        let credential_format = match credential_configuration.format.as_str() {
            "jwt_vc_json" => CredentialFormats::JwtVcJson(Parameters {
                parameters: (jwt_vc_json::CredentialDefinition {
                    type_: credential_configuration.type_.clone(),
                })
                .into(),
            }),
            "dc+sd-jwt" => {
                let vct = format!(
                    "{}vct/{}/{version}",
                    public_url,
                    URL_SAFE_NO_PAD.encode(&credential_configuration.credential_configuration_id),
                    // TODO: support versioning of VCTs once we support versioning of Templates
                    version = 0
                );

                CredentialFormats::DcSdJwt(Parameters {
                    parameters: (vct).into(),
                })
            }
            "vc+sd-jwt" => CredentialFormats::VcSdJwt(Parameters {
                parameters: (vc_sd_jwt::CredentialDefinition {
                    type_: credential_configuration.type_.clone(),
                })
                .into(),
            }),
            _ => {
                return Err(UnsupportedCredentialFormatIdentifierError(format!(
                    "{:?}",
                    credential_configuration.format
                )))
            }
        };
        Ok(CredentialConfigurationsSupportedObject {
            credential_format,
            cryptographic_binding_methods_supported: self.cryptographic_binding_methods_supported.clone(),
            credential_signing_alg_values_supported: credential_signing_alg_values_supported(preferred),
            proof_types_supported: proof_types_supported(&self.signing_algorithms_supported),
            credential_metadata: Some(credential_configuration.credential_metadata.clone()),
            ..Default::default()
        })
    }

    /// Advertises every configuration in the credential issuer metadata.
    fn advertise(&mut self) {
        self.credential_issuer_metadata.credential_configurations_supported = self
            .credential_configurations
            .iter()
            .map(|(id, (_, configuration, _))| (id.clone(), configuration.clone()))
            .collect();
    }
}

impl State for ServerConfig {
    type Event = ServerConfigEvent;

    fn evolve(mut self, event: &ServerConfigEvent) -> Self {
        self.exists = true;
        match event {
            ServerConfigEvent::ServerMetadataInitialized(initialized) => {
                self.initialized = true;
                self.authorization_server_metadata = *initialized.authorization_server_metadata.clone();
                self.credential_issuer_metadata = *initialized.credential_issuer_metadata.clone();
                self.cryptographic_binding_methods_supported
                    .clone_from(&initialized.cryptographic_binding_methods_supported);
                self.signing_algorithms_supported
                    .clone_from(&initialized.signing_algorithms_supported);
            }
            ServerConfigEvent::IssuerUrlUpdated(updated) => {
                let (authorization_server_metadata, credential_issuer_metadata) = self.with_issuer_url(&updated.url);
                self.authorization_server_metadata = authorization_server_metadata;
                self.credential_issuer_metadata = credential_issuer_metadata;
            }
            ServerConfigEvent::IssuerDisplayUpdated(updated) => {
                self.credential_issuer_metadata.display.clone_from(&updated.display);
            }
            ServerConfigEvent::CryptographicBindingMethodsUpdated(updated) => {
                self.cryptographic_binding_methods_supported
                    .clone_from(&updated.cryptographic_binding_methods_supported);
                for (_, configuration, _) in self.credential_configurations.values_mut() {
                    configuration
                        .cryptographic_binding_methods_supported
                        .clone_from(&updated.cryptographic_binding_methods_supported);
                }
            }
            ServerConfigEvent::SigningAlgorithmsUpdated(updated) => {
                self.signing_algorithms_supported
                    .clone_from(&updated.signing_algorithms_supported);
                for (_, configuration, _) in self.credential_configurations.values_mut() {
                    configuration
                        .credential_signing_alg_values_supported
                        .clone_from(&updated.credential_signing_alg_values_supported);
                    configuration.proof_types_supported = proof_types_supported(&updated.signing_algorithms_supported);
                }
            }
            ServerConfigEvent::CredentialConfigurationUpdated(updated) => {
                self.credential_configurations.insert(
                    updated.credential_configuration_id.clone(),
                    (
                        updated.provisioned,
                        updated.credential_configuration.clone(),
                        updated.authorization.clone(),
                    ),
                );
            }
            ServerConfigEvent::CredentialConfigurationRemoved(removed) => {
                self.credential_configurations
                    .remove(&removed.credential_configuration_id);
            }
        }
        self.advertise();
        self
    }
}

/// The commands of the server config. The values the decisions take from the configuration of the instance (the
/// public URL, the preferred signing algorithm) are read by the facade when it sends a command, and carried by it.
#[derive(Clone, Debug)]
pub enum ServerConfigCommand {
    InitializeServerMetadata(Box<ServerMetadataInitialized>),
    UpdateIssuerUrl {
        url: Url,
    },
    UpdateIssuerDisplay {
        display: Option<Vec<serde_json::Value>>,
    },
    UpdateCryptographicBindingMethods {
        cryptographic_binding_methods_supported: Vec<String>,
    },
    UpdateSigningAlgorithms {
        signing_algorithms_supported: Vec<Algorithm>,
        preferred_signing_algorithm: Algorithm,
    },
    UpdateCredentialConfiguration {
        credential_configuration: Box<CredentialConfiguration>,
        provisioned: bool,
        public_url: Url,
        preferred_signing_algorithm: Algorithm,
    },
    RemoveCredentialConfiguration {
        credential_configuration_id: String,
        provisioned: bool,
    },
}

impl CommandOperation for ServerConfigCommand {
    fn operation_name(&self) -> &'static str {
        match self {
            Self::InitializeServerMetadata { .. } => "issuance.configurations.metadata.initialize",
            Self::UpdateIssuerUrl { .. } => "issuance.configurations.issuer_url.update",
            Self::UpdateIssuerDisplay { .. } => "issuance.configurations.issuer_display.update",
            Self::UpdateCryptographicBindingMethods { .. } => {
                "issuance.configurations.cryptographic_binding_methods.update"
            }
            Self::UpdateSigningAlgorithms { .. } => "issuance.configurations.signing_algorithms.update",
            Self::UpdateCredentialConfiguration { .. } => "issuance.configurations.credentials.update",
            Self::RemoveCredentialConfiguration { .. } => "issuance.configurations.credentials.remove",
        }
    }
}

impl Command for ServerConfigCommand {
    fn subject(&self) -> Subject {
        subjects::server_config()
    }

    fn preconditions(&self) -> Vec<Precondition> {
        vec![Precondition::on_state_read()]
    }
}

/// The ID of the server config in the questions to the checker and in the log.
pub const AGGREGATE_ID: &str = SERVER_CONFIG_ID;

/// The type of the decider of the server config.
pub type ServerConfigDecider = Decider<ServerConfigCommand, ServerConfig, ServerConfigError>;

/// Decides every command of the server config; a command that changes nothing writes nothing.
#[must_use]
pub fn decide(size: EventSize, services: Services) -> ServerConfigDecider {
    Decider::new(move |command: ServerConfigCommand, state: ServerConfig| {
        let size = size.clone();
        let services = services.clone();
        async move {
            services.decision_point().await;
            let events = events_of(command, &state)?;
            if size.all_fit(&subjects::server_config(), &events) {
                Ok(events)
            } else {
                Err(TooLarge)
            }
        }
    })
}

/// The events of `command` on `state`.
fn events_of(command: ServerConfigCommand, state: &ServerConfig) -> Result<Vec<ServerConfigEvent>, ServerConfigError> {
    use ServerConfigCommand as C;
    use ServerConfigEvent as E;

    let changed = |event: ServerConfigEvent| {
        let after = state.clone().evolve(&event);
        Ok(if after == state.clone().evolve_unchanged() {
            vec![]
        } else {
            vec![event]
        })
    };
    match command {
        C::InitializeServerMetadata(initialized) => {
            if state.initialized {
                return Err(AlreadyInitialized);
            }
            Ok(vec![E::ServerMetadataInitialized(*initialized)])
        }
        C::UpdateIssuerUrl { url } => changed(E::IssuerUrlUpdated(IssuerUrlUpdated { url })),
        C::UpdateIssuerDisplay { display } => changed(E::IssuerDisplayUpdated(IssuerDisplayUpdated { display })),
        C::UpdateCryptographicBindingMethods {
            cryptographic_binding_methods_supported,
        } => changed(E::CryptographicBindingMethodsUpdated(
            CryptographicBindingMethodsUpdated {
                cryptographic_binding_methods_supported,
            },
        )),
        C::UpdateSigningAlgorithms {
            signing_algorithms_supported,
            preferred_signing_algorithm,
        } => changed(E::SigningAlgorithmsUpdated(SigningAlgorithmsUpdated {
            signing_algorithms_supported,
            credential_signing_alg_values_supported: credential_signing_alg_values_supported(
                preferred_signing_algorithm,
            ),
        })),
        C::UpdateCredentialConfiguration {
            credential_configuration,
            provisioned,
            public_url,
            preferred_signing_algorithm,
        } => {
            let object =
                state.configuration_object(&credential_configuration, &public_url, preferred_signing_algorithm)?;
            let id = credential_configuration.credential_configuration_id.clone();
            if let Some((existing_provisioned, _, _)) = state.credential_configurations.get(&id) {
                if !provisioned && *existing_provisioned {
                    return Err(UpdateProvisionedCredentialConfigurationError);
                }
            }
            changed(E::CredentialConfigurationUpdated(CredentialConfigurationUpdated {
                credential_configuration_id: id,
                provisioned,
                credential_configuration: object,
                authorization: credential_configuration.authorization.clone(),
            }))
        }
        C::RemoveCredentialConfiguration {
            credential_configuration_id,
            provisioned,
        } => {
            let Some((existing_provisioned, _, _)) = state.credential_configurations.get(&credential_configuration_id)
            else {
                return Ok(vec![]);
            };
            if !provisioned && *existing_provisioned {
                return Err(RemoveProvisionedCredentialConfigurationError);
            }
            Ok(vec![E::CredentialConfigurationRemoved(
                CredentialConfigurationRemoved {
                    credential_configuration_id,
                },
            )])
        }
    }
}

impl ServerConfig {
    /// The state as an event would leave it that changes nothing: the same, but for `exists`, which every event sets.
    fn evolve_unchanged(mut self) -> Self {
        self.exists = true;
        self
    }
}
