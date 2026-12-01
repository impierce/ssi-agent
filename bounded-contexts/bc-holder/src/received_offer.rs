//! The received offer: a credential offer delivered to the holder, from its receipt to the credentials obtained for
//! it or its rejection. Subject `/holder/received-offer/{received_offer_id}`.

use crate::schema::{CredentialConfiguration, CredentialOffer, OfferStatus, ReceivedCredential, TokenResponse};
use crate::subjects::RECEIVED_OFFERS;
use crate::{Dependencies, Id, Refusal};
use agent_holder::credential::signed::{verify_sd_jwt_credential, SdJwtCredentialError, SignedCredential};
use agent_holder::offer::aggregate::{OfferCredential, Status};
use agent_holder::offer::error::OfferError::{
    self, AuthorizationServerMetadataRetrievalError, BatchCredentialRequestError,
    CredentialIssuerMetadataRetrievalError, CredentialOfferByReferenceRetrievalError,
    CredentialOfferStatusNotAcceptedError, CredentialOfferStatusNotPendingError, CredentialResponseError,
    InvalidCredentialError, MissingCredentialConfigurationError, MissingCredentialConfigurationsError,
    MissingCredentialOfferError, MissingPreAuthorizedCodeError, MissingTokenEndpointError, MissingTokenResponseError,
    TokenResponseError, UnsupportedCredentialFormatError, UnsupportedDeferredCredentialResponseError,
};
use architecturekit::{Command, Decider, Event, Events, Precondition, State, Subject};
use oid4vci::credential_issuer::credential_configurations_supported::CredentialConfigurationsSupportedObject;
use oid4vci::credential_offer::{CredentialOfferParameters, Grants};
use oid4vci::credential_response::CredentialResponseType;
use oid4vci::token_request::TokenRequest;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use tracing::{debug, warn};

// Events. Their data repeats `received_offer_id` and the new `status`, which the subject and the event type already
// say, because the model's scenarios expect the data the `cqrs-es` events wrote.

#[derive(Clone, Debug, Serialize, Deserialize, Event)]
#[event(type = "com.impierce.unicore.holder.received-offer.credential-offer-received")]
pub struct CredentialOfferReceived {
    pub received_offer_id: String,
    pub credential_offer: CredentialOffer,
    pub credential_configurations: HashMap<String, CredentialConfiguration>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Event)]
#[event(type = "com.impierce.unicore.holder.received-offer.credential-offer-accepted")]
pub struct CredentialOfferAccepted {
    pub received_offer_id: String,
    pub status: OfferStatus,
}

#[derive(Clone, Debug, Serialize, Deserialize, Event)]
#[event(type = "com.impierce.unicore.holder.received-offer.token-response-received")]
pub struct TokenResponseReceived {
    pub received_offer_id: String,
    pub token_response: TokenResponse,
}

#[derive(Clone, Debug, Serialize, Deserialize, Event)]
#[event(type = "com.impierce.unicore.holder.received-offer.credential-response-received")]
pub struct CredentialResponseReceived {
    pub received_offer_id: String,
    pub status: OfferStatus,
    pub credentials: Vec<ReceivedCredential>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Event)]
#[event(type = "com.impierce.unicore.holder.received-offer.credential-offer-rejected")]
pub struct CredentialOfferRejected {
    pub received_offer_id: String,
    pub status: OfferStatus,
}

#[derive(Clone, Debug, Events)]
#[allow(
    clippy::large_enum_variant,
    reason = "the `Events` derive takes one event per variant, not a `Box` of one"
)]
pub enum ReceivedOfferEvent {
    CredentialOfferReceived(CredentialOfferReceived),
    CredentialOfferAccepted(CredentialOfferAccepted),
    TokenResponseReceived(TokenResponseReceived),
    CredentialResponseReceived(CredentialResponseReceived),
    CredentialOfferRejected(CredentialOfferRejected),
}

/// What the decisions on a received offer need. The credentials it received are not needed by any decision, so they
/// live in the read model only.
#[derive(Clone, Debug, Default)]
pub struct ReceivedOffer {
    pub credential_offer: Option<CredentialOfferParameters>,
    pub credential_configurations: Option<HashMap<String, CredentialConfigurationsSupportedObject>>,
    pub status: Status,
    pub token_response: Option<oid4vci::token_response::TokenResponse>,
}

impl State for ReceivedOffer {
    type Event = ReceivedOfferEvent;

    fn evolve(self, event: &ReceivedOfferEvent) -> Self {
        use ReceivedOfferEvent as E;
        match event {
            E::CredentialOfferReceived(received) => Self {
                credential_offer: Some(received.credential_offer.0.clone()),
                credential_configurations: Some(
                    received
                        .credential_configurations
                        .iter()
                        .map(|(id, configuration)| (id.clone(), configuration.0.clone()))
                        .collect(),
                ),
                ..self
            },
            E::CredentialOfferAccepted(CredentialOfferAccepted { status, .. })
            | E::CredentialResponseReceived(CredentialResponseReceived { status, .. })
            | E::CredentialOfferRejected(CredentialOfferRejected { status, .. }) => Self {
                status: status.0.clone(),
                ..self
            },
            E::TokenResponseReceived(received) => Self {
                token_response: Some(received.token_response.0.clone()),
                ..self
            },
        }
    }
}

fn subject(received_offer_id: &Id) -> Subject {
    RECEIVED_OFFERS.build(&[received_offer_id])
}

/// The type of the deciders of the received offer.
pub type ReceivedOfferDecider<C> = Decider<C, ReceivedOffer, Refusal<OfferError>>;

/// Takes in a credential offer a credential issuer delivered, by value or by reference.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiveCredentialOffer {
    pub received_offer_id: Id,
    pub credential_offer: oid4vci::credential_offer::CredentialOffer,
}

/// As is, an offer received again replaces the earlier one, and the decision reads no state, so nothing is
/// required of the subject. The ID is a new UUID anyway.
impl Command for ReceiveCredentialOffer {
    fn subject(&self) -> Subject {
        subject(&self.received_offer_id)
    }

    fn preconditions(&self) -> Vec<Precondition> {
        vec![Precondition::unconditionally()]
    }
}

#[must_use]
pub fn receive_credential_offer(dependencies: &Dependencies) -> ReceivedOfferDecider<ReceiveCredentialOffer> {
    let services = dependencies.services.clone();
    Decider::new(move |command: ReceiveCredentialOffer, _offer: ReceivedOffer| {
        let services = services.clone();
        async move {
            let wallet = &services.wallet;
            let credential_offer = match command.credential_offer {
                oid4vci::credential_offer::CredentialOffer::CredentialOfferUri(uri) => wallet
                    .get_credential_offer(uri)
                    .await
                    .map_err(|_| CredentialOfferByReferenceRetrievalError)?,
                oid4vci::credential_offer::CredentialOffer::CredentialOffer(credential_offer) => *credential_offer,
            };
            let metadata = wallet
                .get_credential_issuer_metadata(credential_offer.credential_issuer.url().clone())
                .await
                .map_err(|_| CredentialIssuerMetadataRetrievalError)?;
            let credential_configurations = metadata
                .credential_configurations_supported
                .into_iter()
                .filter(|(id, _)| credential_offer.credential_configuration_ids.contains(id))
                .map(|(id, configuration)| (id, CredentialConfiguration(configuration)))
                .collect();

            Ok(vec![ReceivedOfferEvent::CredentialOfferReceived(
                CredentialOfferReceived {
                    received_offer_id: command.received_offer_id.into(),
                    credential_offer: CredentialOffer(credential_offer),
                    credential_configurations,
                },
            )])
        }
    })
}

/// Accepts a received offer and obtains an access token from the issuer's authorization server.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptCredentialOffer {
    pub received_offer_id: Id,
}

/// The decision depends on the offer read; nothing may have been written to it since. That the offer exists is
/// checked by the decider (`OfferError::MissingCredentialOfferError`), not with `on_populated_subject`, whose
/// failure would be a conflict rather than the refusal the model names.
impl Command for AcceptCredentialOffer {
    fn subject(&self) -> Subject {
        subject(&self.received_offer_id)
    }

    fn preconditions(&self) -> Vec<Precondition> {
        vec![Precondition::on_state_read()]
    }
}

#[must_use]
pub fn accept_credential_offer(dependencies: &Dependencies) -> ReceivedOfferDecider<AcceptCredentialOffer> {
    let services = dependencies.services.clone();
    Decider::new(move |command: AcceptCredentialOffer, offer: ReceivedOffer| {
        let services = services.clone();
        async move {
            // As is: an offer in any status is accepted again.
            if offer.status != Status::Pending {
                warn!(status = ?offer.status, "Accepting a received offer that is not pending");
            }
            let wallet = &services.wallet;
            let credential_offer = offer.credential_offer.ok_or(MissingCredentialOfferError)?;
            let authorization_server_metadata = wallet
                .get_authorization_server_metadata(credential_offer.credential_issuer.url().clone())
                .await
                .map_err(|_| AuthorizationServerMetadataRetrievalError)?;
            let token_request = match credential_offer.grants {
                Some(Grants {
                    pre_authorized_code: Some(pre_authorized_code),
                    ..
                }) => TokenRequest::PreAuthorizedCode {
                    pre_authorized_code: pre_authorized_code.pre_authorized_code,
                    tx_code: None,
                    authorization_details: None,
                },
                _ => return Err(MissingPreAuthorizedCodeError.into()),
            };
            let token_endpoint = authorization_server_metadata
                .token_endpoint
                .ok_or(MissingTokenEndpointError)?;
            debug!(grant_type = "pre-authorized_code", "Requesting access token");
            let token_response = wallet
                .get_access_token(token_endpoint, token_request)
                .await
                .map_err(|_| TokenResponseError)?;
            debug!(token_type = %token_response.token_type, "Received token response");

            let received_offer_id = String::from(command.received_offer_id);
            Ok(vec![
                ReceivedOfferEvent::CredentialOfferAccepted(CredentialOfferAccepted {
                    received_offer_id: received_offer_id.clone(),
                    status: OfferStatus(Status::Accepted),
                }),
                ReceivedOfferEvent::TokenResponseReceived(TokenResponseReceived {
                    received_offer_id,
                    token_response: TokenResponse(token_response),
                }),
            ])
        }
    })
}

/// Requests the offered credential from the credential issuer with the access token of the offer.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SendCredentialRequest {
    pub received_offer_id: Id,
}

impl Command for SendCredentialRequest {
    fn subject(&self) -> Subject {
        subject(&self.received_offer_id)
    }

    fn preconditions(&self) -> Vec<Precondition> {
        vec![Precondition::on_state_read()]
    }
}

#[must_use]
pub fn send_credential_request(dependencies: &Dependencies) -> ReceivedOfferDecider<SendCredentialRequest> {
    let (services, generate_id) = (dependencies.services.clone(), dependencies.generate_id.clone());
    Decider::new(move |command: SendCredentialRequest, offer: ReceivedOffer| {
        let (services, generate_id) = (services.clone(), generate_id.clone());
        async move {
            if offer.status != Status::Accepted {
                return Err(CredentialOfferStatusNotAcceptedError.into());
            }
            let wallet = &services.wallet;
            let credential_offer = offer.credential_offer.ok_or(MissingCredentialOfferError)?;
            let issuer_url = credential_offer.credential_issuer.url().clone();
            let token_response = offer.token_response.ok_or(MissingTokenResponseError)?;
            let credential_issuer_metadata = wallet
                .get_credential_issuer_metadata(issuer_url.clone())
                .await
                .map_err(|_| CredentialIssuerMetadataRetrievalError)?;
            let authorization_server_metadata = wallet
                .get_authorization_server_metadata(issuer_url)
                .await
                .map_err(|_| AuthorizationServerMetadataRetrievalError)?;
            let credential_configurations = offer
                .credential_configurations
                .ok_or(MissingCredentialConfigurationsError)?;

            let credentials = match credential_offer.credential_configuration_ids.as_slice() {
                [] => vec![],
                [credential_configuration_id] => {
                    let nonce = match &credential_issuer_metadata.nonce_endpoint {
                        Some(nonce_endpoint) => wallet.get_nonce(nonce_endpoint.clone()).await.ok(),
                        None => None,
                    };
                    let with_anonymous_access = authorization_server_metadata
                        .pre_authorized_grant_anonymous_access_supported
                        .unwrap_or(false);
                    let credential_configuration = credential_configurations
                        .get(credential_configuration_id)
                        .ok_or(MissingCredentialConfigurationError)?;
                    let credential_response = wallet
                        .get_credential(
                            credential_issuer_metadata,
                            &token_response,
                            nonce,
                            credential_configuration_id.clone(),
                            credential_configuration,
                            with_anonymous_access,
                        )
                        .await
                        .map_err(|_| CredentialResponseError)?;
                    let credential = match credential_response.credential {
                        CredentialResponseType::Immediate { credentials, .. } => {
                            let credential = credentials
                                .first()
                                .ok_or(CredentialResponseError)?
                                .credential
                                .parse::<SignedCredential>()
                                .map_err(|_| UnsupportedCredentialFormatError)?;
                            if let SignedCredential::SdJwt(sd_jwt) = &credential {
                                verify_sd_jwt_credential(sd_jwt, &*services.holder).await.map_err(
                                    |error| match error {
                                        SdJwtCredentialError::UnsupportedFormat(_) => UnsupportedCredentialFormatError,
                                        SdJwtCredentialError::Invalid(reason) => InvalidCredentialError(reason),
                                    },
                                )?;
                            }
                            credential
                        }
                        CredentialResponseType::Deferred { .. } => {
                            return Err(UnsupportedDeferredCredentialResponseError.into())
                        }
                    };
                    vec![ReceivedCredential(OfferCredential {
                        holder_credential_id: generate_id(),
                        credential,
                    })]
                }
                _batch => return Err(BatchCredentialRequestError.into()),
            };
            debug!(count = credentials.len(), "Received credentials");

            Ok(vec![ReceivedOfferEvent::CredentialResponseReceived(
                CredentialResponseReceived {
                    received_offer_id: command.received_offer_id.into(),
                    status: OfferStatus(Status::CredentialsReceived),
                    credentials,
                },
            )])
        }
    })
}

/// Rejects a received offer that has not been accepted.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RejectCredentialOffer {
    pub received_offer_id: Id,
}

impl Command for RejectCredentialOffer {
    fn subject(&self) -> Subject {
        subject(&self.received_offer_id)
    }

    fn preconditions(&self) -> Vec<Precondition> {
        vec![Precondition::on_state_read()]
    }
}

#[must_use]
pub fn reject_credential_offer() -> ReceivedOfferDecider<RejectCredentialOffer> {
    Decider::new(|command: RejectCredentialOffer, offer: ReceivedOffer| async move {
        if offer.credential_offer.is_none() {
            return Err(MissingCredentialOfferError.into());
        }
        if offer.status != Status::Pending {
            return Err(CredentialOfferStatusNotPendingError.into());
        }
        Ok(vec![ReceivedOfferEvent::CredentialOfferRejected(
            CredentialOfferRejected {
                received_offer_id: command.received_offer_id.into(),
                status: OfferStatus(Status::Rejected),
            },
        )])
    })
}
