//! A credential offer, from its creation for one or more templates through its delivery and the verified credential
//! request of a holder to the credential response. Subject `/issuance/offer/{segment}`, the segment derived from the
//! ID of the offer, which the API client chooses or the routes generate; the events carry the offer ID.
//!
//! An offer is created, again too (not checked to be new, unless the command asks for an offer only if none exists);
//! credentials are added, the offer sent, and a credential request verified only for an offer that was created. The
//! delivery to a wallet and the verification of the key proofs happen inside the decision, after the offer was found.
//! Every command declares "state as read".

use crate::error::OfferError::{
    self, CredentialOfferNotAcceptedError, HolderMismatchError, InvalidCredentialOfferUriError, InvalidProofError,
    MissingCredentialConfigurationIdsError, MissingCredentialError, MissingCredentialOfferError, MissingProofError,
    SendCredentialOfferError, TooLarge, UnknownCredentialConfiguration, UnsupportedCredentialIdentifierError,
};
use crate::schemas::event;
use crate::services::{Randomness, Services};
use crate::subjects;
use agent_secret_manager::subject::Subject as Issuer;
use agent_shared::sensitive_logging::sensitive;
use architecturekit::{Command, Decider, Events, Precondition, State, Subject};
use eventsourcingdb::EventSize;
use oid4vc_core::Validator;
use oid4vci::credential_issuer::authorization_server_metadata::AuthorizationServerMetadata;
use oid4vci::credential_issuer::credential_issuer_metadata::CredentialIssuerMetadata;
use oid4vci::credential_issuer::{CredentialIssuer, ProofKey};
use oid4vci::credential_offer::{
    AuthorizationCode, CredentialConfigurationIds, CredentialOffer, CredentialOfferParameters, GrantType, Grants,
    InputMode, PreAuthorizedCode, TxCodeConstraints,
};
use oid4vci::credential_request::{CredentialIdentifierOrCredentialConfigurationId, CredentialRequest};
use oid4vci::credential_response::{CredentialResponse, CredentialResponseObject, CredentialResponseType};
use serde::{Deserialize, Serialize};
use shared_kernel::authorization::CommandOperation;
use std::sync::Arc;
use tracing::debug;
use url::Url;

// Where an offer is in its life, as the read model shows it.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq, utoipa::ToSchema)]
pub enum OfferStatus {
    #[default]
    Created,
    Pending,
    Issued,
}

// How an offer was asked to be delivered when it was created.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, utoipa::ToSchema)]
pub struct DeliveryOptions {
    pub recipient_email: Option<String>,
}

/// How to send an offer: to a wallet's URL, or by email (an event a subscriber acts on).
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(untagged)]
pub enum DeliveryMethod {
    TargetUrl {
        #[serde(rename = "targetUrl")]
        target_url: Url,
    },
    Email {
        #[serde(rename = "recipientEmail")]
        recipient_email: String,
    },
}

/// A credential offer was created.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CredentialOfferCreated {
    pub offer_id: String,
    pub grant_types: Vec<GrantType>,
    pub credential_offer: CredentialOffer,
    pub credential_offer_uri: CredentialOffer,
    pub pre_authorized_code: String,
    pub status: OfferStatus,
    pub tx_code: Option<String>,
    pub delivery_options: Option<DeliveryOptions>,
}
event!(
    CredentialOfferCreated,
    "com.impierce.unicore.issuance.offer.credential-offer-created"
);

/// Credentials were added to an offer, and their templates to its credential configurations.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CredentialsAdded {
    pub offer_id: String,
    /// The credentials of the command only.
    pub credential_ids: Vec<String>,
    pub credential_offer: CredentialOffer,
}
event!(
    CredentialsAdded,
    "com.impierce.unicore.issuance.offer.credentials-added"
);

/// The credential offer string of an offer was set.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FormUrlEncodedCredentialOfferCreated {
    pub offer_id: String,
    pub form_url_encoded_credential_offer: String,
    pub status: OfferStatus,
}
event!(
    FormUrlEncodedCredentialOfferCreated,
    "com.impierce.unicore.issuance.offer.form-url-encoded-credential-offer-created"
);

/// An offer was delivered to a wallet's URL.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CredentialOfferSent {
    pub offer_id: String,
    pub target_url: Url,
    pub status: OfferStatus,
}
event!(
    CredentialOfferSent,
    "com.impierce.unicore.issuance.offer.credential-offer-sent"
);

/// An email with an offer was requested.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CredentialOfferEmailSent {
    pub offer_id: String,
    pub recipient_email: String,
    pub form_url_encoded_credential_offer: String,
    pub offer_link: Url,
    pub status: OfferStatus,
}
event!(
    CredentialOfferEmailSent,
    "com.impierce.unicore.issuance.offer.credential-offer-email-sent"
);

/// A holder's credential request for an offer was verified.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CredentialRequestVerified {
    pub offer_id: String,
    pub subject_id: Option<String>,
}
event!(
    CredentialRequestVerified,
    "com.impierce.unicore.issuance.offer.credential-request-verified"
);

/// The credential response of an offer was created.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CredentialResponseCreated {
    pub offer_id: String,
    pub credential_response: CredentialResponse,
    pub status: OfferStatus,
}
event!(
    CredentialResponseCreated,
    "com.impierce.unicore.issuance.offer.credential-response-created"
);

/// The transaction code of a pre-authorized offer was generated.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TxCodeGenerated {
    pub offer_id: String,
    pub tx_code: String,
    pub delivery_options: Option<DeliveryOptions>,
}
event!(TxCodeGenerated, "com.impierce.unicore.issuance.offer.tx-code-generated");

#[derive(Clone, Debug, PartialEq, Events)]
#[allow(
    clippy::large_enum_variant,
    reason = "the event types are written by name, as the other contexts write theirs"
)]
pub enum OfferEvent {
    CredentialOfferCreated(CredentialOfferCreated),
    CredentialsAdded(CredentialsAdded),
    FormUrlEncodedCredentialOfferCreated(FormUrlEncodedCredentialOfferCreated),
    CredentialOfferSent(CredentialOfferSent),
    CredentialOfferEmailSent(CredentialOfferEmailSent),
    CredentialRequestVerified(CredentialRequestVerified),
    CredentialResponseCreated(CredentialResponseCreated),
    TxCodeGenerated(TxCodeGenerated),
}

impl OfferEvent {
    /// The ID of the offer the event is about.
    #[must_use]
    pub fn offer_id(&self) -> &str {
        match self {
            Self::CredentialOfferCreated(CredentialOfferCreated { offer_id, .. })
            | Self::CredentialsAdded(CredentialsAdded { offer_id, .. })
            | Self::FormUrlEncodedCredentialOfferCreated(FormUrlEncodedCredentialOfferCreated { offer_id, .. })
            | Self::CredentialOfferSent(CredentialOfferSent { offer_id, .. })
            | Self::CredentialOfferEmailSent(CredentialOfferEmailSent { offer_id, .. })
            | Self::CredentialRequestVerified(CredentialRequestVerified { offer_id, .. })
            | Self::CredentialResponseCreated(CredentialResponseCreated { offer_id, .. })
            | Self::TxCodeGenerated(TxCodeGenerated { offer_id, .. }) => offer_id,
        }
    }
}

// An offer as its events say, which is also what `get-offer` answers and the `offers` read model keeps, in the shape
// the routes answered before. Unlike the aggregate of `agent_issuance`, it keeps the delivery options, as its read
// model did; no decision reads them.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, utoipa::ToSchema)]
pub struct Offer {
    #[serde(rename = "id")]
    pub offer_id: String,
    // TODO: provide full type
    #[schema(value_type = Vec<String>)]
    pub grant_types: Vec<GrantType>,
    // TODO: provide full type
    #[schema(value_type = Option<Object>)]
    pub credential_offer_uri: Option<CredentialOffer>,
    // TODO: provide full type
    #[schema(value_type = Option<Object>)]
    pub credential_offer: Option<CredentialOffer>,
    pub subject_id: Option<String>,
    pub credential_ids: Vec<String>,
    pub form_url_encoded_credential_offer: Option<String>,
    pub pre_authorized_code: String,
    // TODO: provide full type
    #[schema(value_type = Option<Object>)]
    pub credential_response: Option<CredentialResponse>,
    #[schema(inline)]
    pub status: OfferStatus,
    pub tx_code: Option<String>,
    pub delivery_options: Option<DeliveryOptions>,
    // Never set, as before.
    pub offer_link: Option<Url>,
    #[serde(default)]
    pub successful_issuances: u32,
}

impl Offer {
    /// Whether the offer was created.
    #[must_use]
    pub fn is_created(&self) -> bool {
        self.credential_offer.is_some()
    }
}

impl State for Offer {
    type Event = OfferEvent;

    fn evolve(mut self, event: &OfferEvent) -> Self {
        self.offer_id = event.offer_id().to_string();
        match event {
            OfferEvent::CredentialOfferCreated(created) => {
                self.grant_types.clone_from(&created.grant_types);
                self.status = created.status.clone();
                self.credential_offer = Some(created.credential_offer.clone());
                self.credential_offer_uri = Some(created.credential_offer_uri.clone());
                self.pre_authorized_code.clone_from(&created.pre_authorized_code);
                self.tx_code.clone_from(&created.tx_code);
                self.delivery_options.clone_from(&created.delivery_options);
            }
            OfferEvent::CredentialsAdded(added) => {
                // The event carries only the IDs added by this command, so extend rather than replace.
                for credential_id in &added.credential_ids {
                    if !self.credential_ids.contains(credential_id) {
                        self.credential_ids.push(credential_id.clone());
                    }
                }
                self.credential_offer = Some(added.credential_offer.clone());
            }
            OfferEvent::FormUrlEncodedCredentialOfferCreated(created) => {
                self.form_url_encoded_credential_offer = Some(created.form_url_encoded_credential_offer.clone());
                self.status = created.status.clone();
            }
            OfferEvent::CredentialOfferSent(CredentialOfferSent { status, .. })
            | OfferEvent::CredentialOfferEmailSent(CredentialOfferEmailSent { status, .. }) => {
                self.status = status.clone();
            }
            OfferEvent::CredentialRequestVerified(verified) => {
                self.subject_id.clone_from(&verified.subject_id);
            }
            OfferEvent::CredentialResponseCreated(created) => {
                self.credential_response = Some(created.credential_response.clone());
                self.status = created.status.clone();
                self.successful_issuances = self.successful_issuances.saturating_add(1);
            }
            OfferEvent::TxCodeGenerated(generated) => {
                self.tx_code = Some(generated.tx_code.clone());
                self.delivery_options.clone_from(&generated.delivery_options);
            }
        }
        self
    }
}

/// Creates a credential offer for templates. The credential issuer, the base of the `credential_offer_uri` and whether
/// offers are sent by value are those of the configuration, which the facade reads. With `only_if_new`, it writes
/// nothing for an offer that exists.
#[derive(Clone, Debug)]
pub struct CreateCredentialOffer {
    pub offer_id: String,
    pub template_ids: Vec<String>,
    pub grant_types: Vec<GrantType>,
    pub tx_code_constraints: Option<TxCodeConstraints>,
    pub delivery_options: Option<DeliveryOptions>,
    pub credential_issuer: Url,
    pub credential_offer_uri: Url,
    pub by_value: bool,
    pub only_if_new: bool,
}

/// Adds credentials to an offer, and their templates to its credential configurations.
#[derive(Clone, Debug)]
pub struct AddCredentials {
    pub offer_id: String,
    pub credential_ids: Vec<String>,
    pub template_ids: Vec<String>,
    pub by_value: bool,
}

/// Sends an offer to a wallet's URL, or records a request to email it with a link under `public_url`.
#[derive(Clone, Debug)]
pub struct SendCredentialOffer {
    pub offer_id: String,
    pub delivery_method: DeliveryMethod,
    pub public_url: Url,
}

/// Verifies a holder's credential request for an offer and records the holder.
#[derive(Clone, Debug)]
pub struct VerifyCredentialRequest {
    pub offer_id: String,
    pub credential_issuer_metadata: Box<CredentialIssuerMetadata>,
    pub authorization_server_metadata: Box<AuthorizationServerMetadata>,
    pub credential_request: CredentialRequest,
    /// A Public Offer is redeemable by any number of wallets, so it is not bound to the holder of its first
    /// verified Credential Request.
    pub is_public_offer: bool,
}

/// Creates the credential response of an offer from its signed credentials, each with its notification ID.
#[derive(Clone, Debug)]
pub struct CreateCredentialResponse {
    pub offer_id: String,
    pub signed_credentials: Vec<(serde_json::Value, Option<String>)>,
}

macro_rules! command {
    ($command:ty, $operation:literal) => {
        impl $command {
            /// The operation name of the command, for authorization and the log, as published before.
            pub const OPERATION: &'static str = $operation;
        }

        impl CommandOperation for $command {
            fn operation_name(&self) -> &'static str {
                Self::OPERATION
            }
        }

        impl Command for $command {
            fn subject(&self) -> Subject {
                subjects::offer(&self.offer_id)
            }

            fn preconditions(&self) -> Vec<Precondition> {
                vec![Precondition::on_state_read()]
            }
        }
    };
}

command!(CreateCredentialOffer, "issuance.offers.create");
command!(AddCredentials, "issuance.offers.credentials.add");
command!(SendCredentialOffer, "issuance.offers.send");
command!(VerifyCredentialRequest, "issuance.offers.credential_request.verify");
command!(CreateCredentialResponse, "issuance.offers.credential_response.create");

/// The type of the deciders of an offer.
pub type OfferDecider<C> = Decider<C, Offer, OfferError>;

fn fitting(size: &EventSize, offer_id: &str, events: Vec<OfferEvent>) -> Result<Vec<OfferEvent>, OfferError> {
    if size.all_fit(&subjects::offer(offer_id), &events) {
        Ok(events)
    } else {
        Err(TooLarge)
    }
}

/// A transaction code of `constraints`: of their length, 6 without, of digits or, for the input mode `text`, of letters,
/// drawn from `randomness`.
#[must_use]
pub fn tx_code(constraints: &TxCodeConstraints, randomness: &dyn Randomness) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let length = constraints.length.unwrap_or(6) as usize;
    match constraints.input_mode.as_ref().unwrap_or(&InputMode::Numeric) {
        InputMode::Numeric => (0..length).map(|_| randomness.below(10).to_string()).collect(),
        InputMode::Text => (0..length)
            .map(|_| {
                let index = usize::try_from(randomness.below(ALPHABET.len() as u64)).unwrap_or_default();
                char::from(ALPHABET[index])
            })
            .collect(),
    }
}

/// Creates an offer with a pre-authorized code of 32 random bytes, also for the authorization code flow, and, with
/// transaction code constraints, a random transaction code; with `only_if_new`, writes nothing for an existing offer.
#[must_use]
pub fn create_credential_offer(size: EventSize, services: Services) -> OfferDecider<CreateCredentialOffer> {
    Decider::new(move |command: CreateCredentialOffer, offer: Offer| {
        let size = size.clone();
        let services = services.clone();
        async move {
            services.decision_point().await;
            if command.only_if_new && offer.is_created() {
                return Ok(vec![]);
            }
            let CreateCredentialOffer {
                offer_id,
                template_ids,
                grant_types,
                tx_code_constraints,
                delivery_options,
                credential_issuer,
                mut credential_offer_uri,
                by_value,
                only_if_new: _,
            } = command;
            let pre_authorized_code = services.random_hex(32);

            let grants = Grants {
                authorization_code: grant_types
                    .contains(&GrantType::AuthorizationCode)
                    .then(|| AuthorizationCode {
                        issuer_state: Some(offer_id.clone()),
                        authorization_server: None,
                    }),
                pre_authorized_code: grant_types
                    .contains(&GrantType::PreAuthorizedCode)
                    .then(|| PreAuthorizedCode {
                        pre_authorized_code: pre_authorized_code.clone(),
                        tx_code: tx_code_constraints.clone(),
                        ..Default::default()
                    }),
            };

            // If TxCode constraints are provided, generate a transaction code.
            let tx_code = tx_code_constraints
                .as_ref()
                .map(|constraints| tx_code(constraints, services.randomness()));

            let credential_offer = CredentialOffer::CredentialOffer(Box::new(CredentialOfferParameters {
                credential_issuer: credential_issuer.into(),
                credential_configuration_ids: CredentialConfigurationIds::try_new(template_ids)
                    .map_err(|_| MissingCredentialConfigurationIdsError)?,
                grants: Some(grants),
            }));

            if let Ok(mut path_segments) = credential_offer_uri.path_segments_mut() {
                path_segments.pop_if_empty();
                path_segments.push(&offer_id);
            }
            let credential_offer_uri = CredentialOffer::CredentialOfferUri(credential_offer_uri);

            let form_url_encoded_credential_offer = if by_value {
                credential_offer.to_string()
            } else {
                credential_offer_uri.to_string()
            };

            let mut events = vec![
                OfferEvent::CredentialOfferCreated(CredentialOfferCreated {
                    offer_id: offer_id.clone(),
                    grant_types,
                    credential_offer,
                    credential_offer_uri,
                    pre_authorized_code,
                    status: OfferStatus::Created,
                    tx_code: tx_code.clone(),
                    delivery_options: delivery_options.clone(),
                }),
                OfferEvent::FormUrlEncodedCredentialOfferCreated(FormUrlEncodedCredentialOfferCreated {
                    offer_id: offer_id.clone(),
                    form_url_encoded_credential_offer,
                    status: OfferStatus::Pending,
                }),
            ];

            // Emit TxCodeGenerated event if a transaction code was generated
            if let Some(tx_code) = tx_code {
                events.push(OfferEvent::TxCodeGenerated(TxCodeGenerated {
                    offer_id: offer_id.clone(),
                    tx_code,
                    delivery_options,
                }));
            }
            fitting(&size, &offer_id, events)
        }
    })
}

/// Adds credentials to an offer that was created; the templates of the command not offered yet are offered after
/// those of the offer, in their order. With offers by value, the credential offer string is written again.
#[must_use]
pub fn add_credentials(size: EventSize, services: Services) -> OfferDecider<AddCredentials> {
    Decider::new(move |command: AddCredentials, offer: Offer| {
        let size = size.clone();
        let services = services.clone();
        async move {
            services.decision_point().await;
            let mut credential_offer = offer.credential_offer.ok_or(MissingCredentialOfferError)?;
            if let CredentialOffer::CredentialOffer(parameters) = &mut credential_offer {
                let mut credential_configuration_ids: Vec<String> =
                    parameters.credential_configuration_ids.iter().cloned().collect();
                for template_id in command.template_ids {
                    if !credential_configuration_ids.contains(&template_id) {
                        credential_configuration_ids.push(template_id);
                    }
                }
                parameters.credential_configuration_ids =
                    CredentialConfigurationIds::try_new(credential_configuration_ids)
                        .map_err(|_| MissingCredentialConfigurationIdsError)?;
            }

            let mut events = vec![OfferEvent::CredentialsAdded(CredentialsAdded {
                offer_id: command.offer_id.clone(),
                credential_ids: command.credential_ids,
                credential_offer: credential_offer.clone(),
            })];

            // If Credential Offer by Value is enabled, the form URL encoded Credential Offer needs to be updated.
            if command.by_value {
                events.push(OfferEvent::FormUrlEncodedCredentialOfferCreated(
                    FormUrlEncodedCredentialOfferCreated {
                        offer_id: command.offer_id.clone(),
                        form_url_encoded_credential_offer: credential_offer.to_string(),
                        status: OfferStatus::Pending,
                    },
                ));
            }
            fitting(&size, &command.offer_id, events)
        }
    })
}

/// Sends the credential offer string of an offer that was created to a wallet's URL with `GET`, through `client`, or
/// records a request to email it. The wallet must answer `2xx`, after redirects.
#[must_use]
pub fn send_credential_offer(
    size: EventSize,
    services: Services,
    client: reqwest::Client,
) -> OfferDecider<SendCredentialOffer> {
    Decider::new(move |command: SendCredentialOffer, offer: Offer| {
        let size = size.clone();
        let services = services.clone();
        let client = client.clone();
        async move {
            services.decision_point().await;
            let form_url_encoded_credential_offer = offer
                .form_url_encoded_credential_offer
                .ok_or(MissingCredentialOfferError)?;
            let offer_id = command.offer_id;
            let events = match command.delivery_method {
                DeliveryMethod::TargetUrl { target_url } => {
                    // TODO: Currently, we are hardcoding the `/credential_offer` endpoint on the target URL.
                    // According to the OpenID4VCI specification, we should instead retrieve the `credential_offer_endpoint`
                    // from the Wallet's Client Metadata.
                    // See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#name-client-metadata
                    let target = form_url_encoded_credential_offer.replace(
                        "openid-credential-offer://",
                        target_url
                            .join("credential_offer")
                            .map_err(InvalidCredentialOfferUriError)?
                            .as_str(),
                    );

                    debug!(
                        target_host = target_url.host_str(),
                        target = sensitive(&target),
                        "Sending credential offer"
                    );

                    let response = client
                        .get(target)
                        .send()
                        .await
                        .map_err(|error| SendCredentialOfferError(eventsourcingdb::error_chain(&error)))?;
                    // Redirects are followed; a final `304` or other non-2xx response is not a delivery.
                    if !response.status().is_success() {
                        return Err(CredentialOfferNotAcceptedError(response.status().as_u16()));
                    }

                    vec![OfferEvent::CredentialOfferSent(CredentialOfferSent {
                        offer_id: offer_id.clone(),
                        target_url,
                        status: OfferStatus::Pending,
                    })]
                }
                DeliveryMethod::Email { recipient_email } => {
                    debug!(
                        recipient_email = sensitive(&recipient_email),
                        "Sending credential offer via email"
                    );

                    // TODO: Remove this client-side logic.
                    let offer_link = command
                        .public_url
                        .join(&format!("public/offers/{offer_id}"))
                        .map_err(InvalidCredentialOfferUriError)?;

                    vec![OfferEvent::CredentialOfferEmailSent(CredentialOfferEmailSent {
                        offer_id: offer_id.clone(),
                        recipient_email,
                        form_url_encoded_credential_offer,
                        offer_link,
                        status: OfferStatus::Pending,
                    })]
                }
            };
            fitting(&size, &offer_id, events)
        }
    })
}

/// The DID of a DID URL: what precedes its path, query and fragment.
fn did(did_url: &str) -> &str {
    did_url.split(['/', '?', '#']).next().unwrap_or(did_url)
}

/// Verifies a credential request for an offer that was created, with the key proofs verified by the `OpenID4VCI`
/// library against the metadata of the command, `issuer` resolving their keys; records the DID of the key of the
/// first proof as the holder. An offer that is no public offer belongs to the holder of its first verified request.
#[must_use]
pub fn verify_credential_request(
    size: EventSize,
    services: Services,
    issuer: Arc<Issuer>,
) -> OfferDecider<VerifyCredentialRequest> {
    Decider::new(move |command: VerifyCredentialRequest, offer: Offer| {
        let size = size.clone();
        let services = services.clone();
        let issuer = Arc::clone(&issuer);
        async move {
            services.decision_point().await;
            let credential_offer = offer.credential_offer.ok_or(MissingCredentialOfferError)?;
            let VerifyCredentialRequest {
                offer_id,
                credential_issuer_metadata,
                authorization_server_metadata,
                credential_request,
                is_public_offer,
            } = command;

            let CredentialIdentifierOrCredentialConfigurationId::CredentialConfigurationId(request_configuration_id) =
                credential_request.credential_identifier_or_credential_configuration_id
            else {
                return Err(UnsupportedCredentialIdentifierError);
            };

            // Validate that the requested Credential Offer ID is contained in the Credential Offer.
            if let CredentialOffer::CredentialOffer(credential_offer) = credential_offer {
                if !credential_offer
                    .credential_configuration_ids
                    .contains(&request_configuration_id)
                {
                    return Err(UnknownCredentialConfiguration(request_configuration_id));
                }
            }

            let credential_issuer = CredentialIssuer {
                subject: Arc::clone(&issuer) as _,
                metadata: *credential_issuer_metadata,
                authorization_server_metadata: *authorization_server_metadata,
            };

            let validated_proofs = credential_issuer
                .validate_proofs_for_configuration(
                    credential_request.proofs.ok_or(MissingProofError)?,
                    Validator::Subject(Arc::clone(&issuer) as _),
                    &request_configuration_id,
                )
                .await
                .map_err(|error| InvalidProofError(error.to_string()))?;

            // The holder is the DID of the key the proof was verified with, not a claim of the proof such as `iss`:
            // anyone can sign any claim with their own key.
            let subject_id = match validated_proofs.first().map(|proof| &proof.key) {
                Some(ProofKey::Kid(kid)) => did(kid).to_string(),
                // Only accepted for Credential Configurations that bind to `jwk`; UniCore's bind to DIDs.
                Some(ProofKey::Jwk(_)) => {
                    return Err(InvalidProofError(
                        "A key proof has to name its key by `kid`".to_string(),
                    ))
                }
                None => return Err(MissingProofError),
            };

            // A Credential Offer is not shared between holders: it belongs to the holder of its first verified
            // Credential Request.
            if !is_public_offer
                && offer
                    .subject_id
                    .as_deref()
                    .is_some_and(|holder| did(holder) != subject_id)
            {
                return Err(HolderMismatchError);
            }

            let events = vec![OfferEvent::CredentialRequestVerified(CredentialRequestVerified {
                offer_id: offer_id.clone(),
                subject_id: Some(subject_id),
            })];
            fitting(&size, &offer_id, events)
        }
    })
}

/// Creates the credential response with the last signed credential of the command and its notification ID; a signed
/// credential that is no string is answered as the empty string.
#[must_use]
pub fn create_credential_response(size: EventSize, services: Services) -> OfferDecider<CreateCredentialResponse> {
    Decider::new(move |command: CreateCredentialResponse, _offer: Offer| {
        let size = size.clone();
        let services = services.clone();
        async move {
            services.decision_point().await;
            let CreateCredentialResponse {
                offer_id,
                mut signed_credentials,
            } = command;
            let (signed_credential, notification_id) = signed_credentials.pop().ok_or(MissingCredentialError)?;
            let credential_response = CredentialResponse {
                credential: CredentialResponseType::Immediate {
                    credentials: vec![CredentialResponseObject {
                        // TODO: Apply strong typing to signed credentials.
                        credential: signed_credential.as_str().unwrap_or_default().to_string(),
                    }],
                    notification_id,
                },
            };
            let events = vec![OfferEvent::CredentialResponseCreated(CredentialResponseCreated {
                offer_id: offer_id.clone(),
                credential_response,
                status: OfferStatus::Issued,
            })];
            fitting(&size, &offer_id, events)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::SystemRandomness;

    /// Ported from `agent_issuance` (`utils/generate_tx_code.rs`): a code has the length and the alphabet of its
    /// constraints.
    #[test]
    fn a_transaction_code_has_the_length_and_alphabet_of_its_constraints() {
        let numeric = tx_code(
            &TxCodeConstraints {
                input_mode: Some(InputMode::Numeric),
                length: Some(6),
                description: None,
            },
            &SystemRandomness,
        );
        assert_eq!(numeric.len(), 6);
        assert!(numeric.chars().all(|c| c.is_ascii_digit()), "{numeric}");

        let text = tx_code(
            &TxCodeConstraints {
                input_mode: Some(InputMode::Text),
                length: Some(8),
                description: None,
            },
            &SystemRandomness,
        );
        assert_eq!(text.len(), 8);
        assert!(text.chars().all(|c| c.is_ascii_alphabetic()), "{text}");
    }

    /// Ported from `agent_issuance` (`offer/aggregate.rs`, `did_of_did_url`).
    #[test]
    fn the_did_of_a_did_url_drops_path_query_and_fragment() {
        assert_eq!(did("did:key:z6Mk#z6Mk"), "did:key:z6Mk");
        assert_eq!(
            did("did:web:example.com:user/path?query#key-1"),
            "did:web:example.com:user"
        );
        assert_eq!(did("did:key:z6Mk"), "did:key:z6Mk");
    }
}
