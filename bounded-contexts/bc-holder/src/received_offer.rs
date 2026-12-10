//! The received offer: a credential offer delivered to the holder, from its receipt to the credentials obtained for
//! it or its rejection. Subject `/holder/received-offer/{received_offer_id}`.

use crate::data::CredentialData;
use crate::data::{
    AcceptedStatus, CredentialConfiguration, CredentialOffer, CredentialsReceivedStatus, OfferStatus,
    ReceivedCredential, RejectedStatus, TokenResponse,
};
use crate::error::OfferError::{
    self, AuthorizationServerMetadataRetrievalError, BatchCredentialRequestError,
    CredentialIssuerMetadataRetrievalError, CredentialOfferAlreadyReceivedError,
    CredentialOfferByReferenceRetrievalError, CredentialOfferNotAcceptableError, CredentialOfferStatusNotAcceptedError,
    CredentialOfferStatusNotPendingError, CredentialOfferTooLargeError, CredentialResponseError,
    CredentialTooLargeError, InvalidCredentialError, MissingCredentialConfigurationError,
    MissingCredentialConfigurationsError, MissingCredentialOfferError, MissingPreAuthorizedCodeError,
    MissingTokenEndpointError, MissingTokenResponseError, TokenResponseError, TokenResponseTooLargeError,
    UnsupportedCredentialFormatError, UnsupportedDeferredCredentialResponseError,
};
use crate::holder_credential::CredentialAdded;
use crate::services::HolderServices;
use crate::signed::{verify_sd_jwt_credential_at, SdJwtCredentialError, SignedCredential};
use crate::size::EventSize;
use crate::subjects::{HOLDER_CREDENTIALS, RECEIVED_OFFERS};
use crate::Id;
use agent_shared::sensitive_logging::sensitive_debug;
use architecturekit::{Command, Decider, Event, Events, Precondition, State, Subject};
use chrono::{DateTime, Utc};
use oid4vc_core::utils::jwt::get_unverified_jwt_claims;
use oid4vci::credential_offer::{CredentialOfferParameters, Grants};
use oid4vci::credential_response::CredentialResponseType;
use oid4vci::token_request::TokenRequest;
use serde::{Deserialize, Serialize};
use shared_kernel::authorization::CommandOperation;
use std::collections::HashMap;
use std::sync::Arc;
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
    pub status: AcceptedStatus,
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
    pub status: CredentialsReceivedStatus,
    pub credentials: Vec<ReceivedCredential>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Event)]
#[event(type = "com.impierce.unicore.holder.received-offer.credential-offer-rejected")]
pub struct CredentialOfferRejected {
    pub received_offer_id: String,
    pub status: RejectedStatus,
}

#[derive(Clone, Debug, Events)]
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
    pub credential_offer: Option<CredentialOffer>,
    pub credential_configurations: Option<HashMap<String, CredentialConfiguration>>,
    pub status: OfferStatus,
    pub token_response: Option<TokenResponse>,
}

impl State for ReceivedOffer {
    type Event = ReceivedOfferEvent;

    fn evolve(self, event: &ReceivedOfferEvent) -> Self {
        use ReceivedOfferEvent as E;
        match event {
            E::CredentialOfferReceived(received) => Self {
                credential_offer: Some(received.credential_offer.clone()),
                credential_configurations: Some(received.credential_configurations.clone()),
                ..self
            },
            E::CredentialOfferAccepted(_) => Self {
                status: OfferStatus::Accepted,
                ..self
            },
            E::CredentialResponseReceived(_) => Self {
                status: OfferStatus::CredentialsReceived,
                ..self
            },
            E::CredentialOfferRejected(_) => Self {
                status: OfferStatus::Rejected,
                ..self
            },
            E::TokenResponseReceived(received) => Self {
                token_response: Some(received.token_response.clone()),
                ..self
            },
        }
    }
}

/// The offer that was received; refuses a command on an offer that never was.
fn require_received(offer: &ReceivedOffer) -> Result<&CredentialOfferParameters, OfferError> {
    offer
        .credential_offer
        .as_ref()
        .map(CredentialOffer::parameters)
        .ok_or(MissingCredentialOfferError)
}

fn subject(received_offer_id: &Id) -> Subject {
    RECEIVED_OFFERS.build(&[received_offer_id])
}

/// The type of the deciders of the received offer.
pub type ReceivedOfferDecider<C> = Decider<C, ReceivedOffer, OfferError>;

/// Takes in a credential offer a credential issuer delivered, by value or by reference.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiveCredentialOffer {
    pub received_offer_id: Id,
    pub credential_offer: oid4vci::credential_offer::CredentialOffer,
}

/// The decider refuses an offer received before (`OfferError::CredentialOfferAlreadyReceivedError`), so the decision
/// depends on the state read: a subject without events must still be pristine when the event is written. A receipt
/// that loses that race fails with a conflict instead of replacing the other one.
impl ReceiveCredentialOffer {
    /// The operation name of the command, for authorization and the log, as the `cqrs-es` implementation named it.
    pub const OPERATION: &'static str = "holder.offers.receive";
}

impl CommandOperation for ReceiveCredentialOffer {
    fn operation_name(&self) -> &'static str {
        Self::OPERATION
    }
}

impl Command for ReceiveCredentialOffer {
    fn subject(&self) -> Subject {
        subject(&self.received_offer_id)
    }

    fn preconditions(&self) -> Vec<Precondition> {
        vec![Precondition::on_state_read()]
    }
}

/// Fetches the offer if it is sent by reference, and the issuer's metadata, through the wallet of `services`, unless
/// an offer was received under the ID before. An offer whose event, with the credential configurations of the
/// issuer, would not fit into the database (`size`) is refused.
#[must_use]
pub fn receive_credential_offer(
    services: Arc<HolderServices>,
    size: EventSize,
) -> ReceivedOfferDecider<ReceiveCredentialOffer> {
    Decider::new(move |command: ReceiveCredentialOffer, offer: ReceivedOffer| {
        let services = Arc::clone(&services);
        let size = size.clone();
        async move {
            if offer.credential_offer.is_some() {
                return Err(CredentialOfferAlreadyReceivedError);
            }
            let subject = command.subject();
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
                .map(|(id, configuration)| (id, CredentialConfiguration::new(configuration)))
                .collect();

            let received = CredentialOfferReceived {
                received_offer_id: command.received_offer_id.into(),
                credential_offer: CredentialOffer::new(credential_offer),
                credential_configurations,
            };
            if !size.fits(&subject, &received) {
                return Err(CredentialOfferTooLargeError);
            }
            Ok(vec![ReceivedOfferEvent::CredentialOfferReceived(received)])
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
impl AcceptCredentialOffer {
    /// The operation name of the command, for authorization and the log, as the `cqrs-es` implementation named it.
    pub const OPERATION: &'static str = "holder.offers.accept";
}

impl CommandOperation for AcceptCredentialOffer {
    fn operation_name(&self) -> &'static str {
        Self::OPERATION
    }
}

impl Command for AcceptCredentialOffer {
    fn subject(&self) -> Subject {
        subject(&self.received_offer_id)
    }

    fn preconditions(&self) -> Vec<Precondition> {
        vec![Precondition::on_state_read()]
    }
}

/// Requests an access token with the pre-authorized code of the offer, through the wallet of `services`. The token
/// request redeems the code, so the decision must not be repeated (see [`crate::facade::Holder::start`]).
///
/// An offer is accepted while it is pending, and again while it is accepted, which retries a flow that failed after
/// acceptance; a rejected offer and one whose credentials were received are refused. An offer of several credential
/// configurations, and one whose configuration the issuer's metadata did not list when it was received, are refused
/// before the issuer is called, since their credentials cannot be requested. A token response whose event would not
/// fit into the database (`size`) is refused after the token request, which has redeemed the code.
#[must_use]
pub fn accept_credential_offer(
    services: Arc<HolderServices>,
    size: EventSize,
) -> ReceivedOfferDecider<AcceptCredentialOffer> {
    Decider::new(move |command: AcceptCredentialOffer, offer: ReceivedOffer| {
        let services = Arc::clone(&services);
        let size = size.clone();
        async move {
            let credential_offer = require_received(&offer)?;
            match offer.status {
                OfferStatus::Pending => {}
                OfferStatus::Accepted => {
                    warn!(
                        received_offer_id = %command.received_offer_id,
                        "Accepting a received offer that is not pending"
                    );
                }
                OfferStatus::CredentialsReceived | OfferStatus::Rejected => {
                    return Err(CredentialOfferNotAcceptableError);
                }
            }
            let [credential_configuration_id] = credential_offer.credential_configuration_ids.as_slice() else {
                return Err(BatchCredentialRequestError);
            };
            if !offer
                .credential_configurations
                .as_ref()
                .is_some_and(|configurations| configurations.contains_key(credential_configuration_id))
            {
                return Err(MissingCredentialConfigurationError);
            }
            let wallet = &services.wallet;
            let authorization_server_metadata = wallet
                .get_authorization_server_metadata(credential_offer.credential_issuer.url().clone())
                .await
                .map_err(|_| AuthorizationServerMetadataRetrievalError)?;
            let token_request = match &credential_offer.grants {
                Some(Grants {
                    pre_authorized_code: Some(pre_authorized_code),
                    ..
                }) => TokenRequest::PreAuthorizedCode {
                    pre_authorized_code: pre_authorized_code.pre_authorized_code.clone(),
                    tx_code: None,
                    authorization_details: None,
                },
                _ => return Err(MissingPreAuthorizedCodeError),
            };
            let token_endpoint = authorization_server_metadata
                .token_endpoint
                .ok_or(MissingTokenEndpointError)?;
            debug!(
                grant_type = "pre-authorized_code",
                token_request = sensitive_debug(&token_request),
                "Requesting access token"
            );
            let token_response = wallet
                .get_access_token(token_endpoint, token_request)
                .await
                .map_err(|_| TokenResponseError)?;
            debug!(
                token_type = %token_response.token_type,
                expires_in = ?token_response.expires_in,
                refresh_token = token_response.refresh_token.is_some(),
                response = sensitive_debug(&token_response),
                "Received token response"
            );

            let subject = command.subject();
            let received_offer_id = String::from(command.received_offer_id);
            let events = vec![
                ReceivedOfferEvent::CredentialOfferAccepted(CredentialOfferAccepted {
                    received_offer_id: received_offer_id.clone(),
                    status: AcceptedStatus,
                }),
                ReceivedOfferEvent::TokenResponseReceived(TokenResponseReceived {
                    received_offer_id,
                    token_response: TokenResponse::new(token_response),
                }),
            ];
            if !size.all_fit(&subject, &events) {
                return Err(TokenResponseTooLargeError);
            }
            Ok(events)
        }
    })
}

/// Requests the offered credential from the credential issuer with the access token of the offer.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SendCredentialRequest {
    pub received_offer_id: Id,
}

impl SendCredentialRequest {
    /// The operation name of the command, for authorization and the log, as the `cqrs-es` implementation named it.
    pub const OPERATION: &'static str = "holder.offers.credential_request.send";
}

impl CommandOperation for SendCredentialRequest {
    fn operation_name(&self) -> &'static str {
        Self::OPERATION
    }
}

impl Command for SendCredentialRequest {
    fn subject(&self) -> Subject {
        subject(&self.received_offer_id)
    }

    fn preconditions(&self) -> Vec<Precondition> {
        vec![Precondition::on_state_read()]
    }
}

/// Requests the credential through the wallet of `services` and verifies a `vc+sd-jwt` credential with the keys of
/// `services` at the time it was received: `now` is read once per decision, after the credential response has arrived.
/// The holder credential ID of a received credential comes from `generate_id`, read once per decision, before the
/// decision. The credential request uses the access token, so the decision must not be repeated either.
///
/// A received credential that could not be kept, since its `credential-response-received` or the `credential-added`
/// of the accept flow would not fit into the database (`size`), is refused before anything is written. The issuer
/// has issued it all the same.
#[must_use]
pub fn send_credential_request(
    services: Arc<HolderServices>,
    generate_id: impl Fn() -> Id + Send + Sync + 'static,
    now: impl Fn() -> DateTime<Utc> + Send + Sync + 'static,
    size: EventSize,
) -> ReceivedOfferDecider<SendCredentialRequest> {
    let now = Arc::new(now);
    Decider::new(move |command: SendCredentialRequest, offer: ReceivedOffer| {
        let services = Arc::clone(&services);
        let size = size.clone();
        let holder_credential_id = generate_id();
        let now = Arc::clone(&now);
        async move {
            if offer.status != OfferStatus::Accepted {
                return Err(CredentialOfferStatusNotAcceptedError);
            }
            let wallet = &services.wallet;
            let credential_offer = require_received(&offer)?;
            let issuer_url = credential_offer.credential_issuer.url().clone();
            let token_response = offer.token_response.as_ref().ok_or(MissingTokenResponseError)?;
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
                .as_ref()
                .ok_or(MissingCredentialConfigurationsError)?;

            let [credential_configuration_id] = credential_offer.credential_configuration_ids.as_slice() else {
                return Err(BatchCredentialRequestError);
            };
            let nonce = match &credential_issuer_metadata.nonce_endpoint {
                Some(nonce_endpoint) => wallet.get_nonce(nonce_endpoint.clone()).await.ok(),
                None => None,
            };
            // The nonce is the body of the issuer's answer, so only its presence is logged as a rule.
            debug!(
                received = nonce.is_some(),
                nonce = sensitive_debug(&nonce),
                "Requested nonce"
            );
            let with_anonymous_access = authorization_server_metadata
                .pre_authorized_grant_anonymous_access_supported
                .unwrap_or(false);
            let credential_configuration = credential_configurations
                .get(credential_configuration_id)
                .ok_or(MissingCredentialConfigurationError)?;
            let credential_response = wallet
                .get_credential(
                    credential_issuer_metadata,
                    token_response.token_response(),
                    nonce,
                    credential_configuration_id.clone(),
                    credential_configuration.configuration(),
                    with_anonymous_access,
                )
                .await
                .map_err(|_| CredentialResponseError)?;
            let received_at = now();
            let (credential, raw) = received_credential(credential_response.credential, &services, received_at).await?;
            // The accept flow keeps the credential as `credential-added`. A credential it cannot decode is refused
            // there, as before.
            if let Some(raw) = raw {
                let added = CredentialAdded {
                    holder_credential_id: holder_credential_id.to_string(),
                    received_offer_id: Some(command.received_offer_id.to_string()),
                    credential: credential.clone(),
                    data: CredentialData { raw },
                };
                if !size.fits(&HOLDER_CREDENTIALS.build(&[&holder_credential_id]), &added) {
                    return Err(CredentialTooLargeError);
                }
            }
            let credentials = vec![ReceivedCredential {
                holder_credential_id,
                credential,
            }];
            debug!(
                count = credentials.len(),
                holder_credential_ids = ?credentials
                    .iter()
                    .map(|credential| credential.holder_credential_id.as_str())
                    .collect::<Vec<_>>(),
                credentials = sensitive_debug(&credentials),
                "Received credentials"
            );

            let received = CredentialResponseReceived {
                received_offer_id: command.received_offer_id.to_string(),
                status: CredentialsReceivedStatus,
                credentials,
            };
            if !size.fits(&command.subject(), &received) {
                return Err(CredentialTooLargeError);
            }
            Ok(vec![ReceivedOfferEvent::CredentialResponseReceived(received)])
        }
    })
}

/// The first credential of an immediate credential response, verified at `now` if it is a `vc+sd-jwt` credential,
/// with its decoded content as `credential-added` keeps it, if it can be decoded.
async fn received_credential(
    response: CredentialResponseType,
    services: &HolderServices,
    now: DateTime<Utc>,
) -> Result<(crate::data::Credential, Option<serde_json::Value>), OfferError> {
    let CredentialResponseType::Immediate { credentials, .. } = response else {
        return Err(UnsupportedDeferredCredentialResponseError);
    };
    let credential = credentials
        .first()
        .ok_or(CredentialResponseError)?
        .credential
        .parse::<SignedCredential>()
        .map_err(|_| UnsupportedCredentialFormatError)?;
    let raw = match &credential {
        SignedCredential::SdJwt(sd_jwt) => {
            let verified = verify_sd_jwt_credential_at(sd_jwt, &*services.holder, now)
                .await
                .map_err(|error| match error {
                    SdJwtCredentialError::UnsupportedFormat(_) => UnsupportedCredentialFormatError,
                    SdJwtCredentialError::Invalid(reason) => InvalidCredentialError(reason),
                })?;
            serde_json::to_value(verified.credential()).ok()
        }
        SignedCredential::Jwt(jwt) => get_unverified_jwt_claims(&serde_json::json!(jwt))
            .ok()
            .and_then(|claims| claims.get("vc").cloned()),
    };
    Ok((crate::data::Credential::new(credential), raw))
}

/// Rejects a received offer that has not been accepted.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RejectCredentialOffer {
    pub received_offer_id: Id,
}

impl RejectCredentialOffer {
    /// The operation name of the command, for authorization and the log, as the `cqrs-es` implementation named it.
    pub const OPERATION: &'static str = "holder.offers.reject";
}

impl CommandOperation for RejectCredentialOffer {
    fn operation_name(&self) -> &'static str {
        Self::OPERATION
    }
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
        require_received(&offer)?;
        if offer.status != OfferStatus::Pending {
            return Err(CredentialOfferStatusNotPendingError);
        }
        Ok(vec![ReceivedOfferEvent::CredentialOfferRejected(
            CredentialOfferRejected {
                received_offer_id: command.received_offer_id.into(),
                status: RejectedStatus,
            },
        )])
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use architecturekit::testing::given;

    fn id() -> Id {
        Id::new("offer-1").unwrap()
    }

    /// Every command decides on the state it reads, and guards it.
    #[test]
    fn commands_declare_their_preconditions() {
        let on_state_read = vec![Precondition::on_state_read()];
        assert_eq!(
            ReceiveCredentialOffer {
                received_offer_id: id(),
                credential_offer: serde_json::from_value(serde_json::json!({
                    "credential_offer_uri": "https://issuer.example/offer"
                }))
                .unwrap(),
            }
            .preconditions(),
            on_state_read
        );
        assert_eq!(
            AcceptCredentialOffer {
                received_offer_id: id()
            }
            .preconditions(),
            on_state_read
        );
        assert_eq!(
            SendCredentialRequest {
                received_offer_id: id()
            }
            .preconditions(),
            on_state_read
        );
        assert_eq!(
            RejectCredentialOffer {
                received_offer_id: id()
            }
            .preconditions(),
            on_state_read
        );
    }

    /// An offer received under `id()` from an issuer at an address where nothing listens, so that a decision that
    /// calls the issuer fails with a retrieval error.
    async fn received_from_unreachable_issuer(credential_configuration_ids: &[&str]) -> ReceivedOfferEvent {
        let issuer = crate::test_utils::unreachable_url().await;
        ReceivedOfferEvent::CredentialOfferReceived(CredentialOfferReceived {
            received_offer_id: id().into(),
            credential_offer: CredentialOffer::new(
                serde_json::from_value(serde_json::json!({
                    "credential_issuer": issuer,
                    "credential_configuration_ids": credential_configuration_ids,
                    "grants": {
                        "urn:ietf:params:oauth:grant-type:pre-authorized_code": { "pre-authorized_code": "code-1" }
                    },
                }))
                .unwrap(),
            ),
            credential_configurations: credential_configuration_ids
                .iter()
                .map(|id| {
                    let configuration = serde_json::from_value(serde_json::json!({
                        "format": "jwt_vc_json",
                        "credential_definition": { "type": ["VerifiableCredential"] },
                    }))
                    .unwrap();
                    ((*id).to_string(), CredentialConfiguration::new(configuration))
                })
                .collect(),
        })
    }

    async fn services() -> Arc<HolderServices> {
        use agent_secret_manager::service::Service as _;
        HolderServices::default().await
    }

    fn size() -> EventSize {
        EventSize::new("https://unicore.test")
    }

    /// `credential-offer-rejected` and `credential-offer-accepted` hold only the ID and a status, so they fit into the
    /// database with the longest ID and a long source, and their deciders do not check them.
    #[test]
    fn events_of_bounded_size_fit_with_the_longest_id() {
        let longest = "a".repeat(Id::MAX_LEN);
        let subject = RECEIVED_OFFERS.build(&[&longest]);
        let size = EventSize::new(&format!("https://{}.example", "s".repeat(4_000)));
        assert!(size.fits(
            &subject,
            &CredentialOfferRejected {
                received_offer_id: longest.clone(),
                status: RejectedStatus,
            }
        ));
        assert!(size.fits(
            &subject,
            &CredentialOfferAccepted {
                received_offer_id: longest,
                status: AcceptedStatus,
            }
        ));
    }

    #[tokio::test]
    async fn refuses_a_second_receipt_before_calling_the_issuer() {
        let received = received_from_unreachable_issuer(&["badge"]).await;
        let ReceivedOfferEvent::CredentialOfferReceived(CredentialOfferReceived { credential_offer, .. }) = &received
        else {
            unreachable!()
        };
        let again = ReceiveCredentialOffer {
            received_offer_id: id(),
            credential_offer: oid4vci::credential_offer::CredentialOffer::CredentialOffer(Box::new(
                credential_offer.parameters().clone(),
            )),
        };

        given(&receive_credential_offer(services().await, size()), [received.clone()])
            .when(again.clone())
            .await
            .then_failed(CredentialOfferAlreadyReceivedError);
        given(&receive_credential_offer(services().await, size()), [])
            .when(again)
            .await
            .then_failed(CredentialIssuerMetadataRetrievalError);
    }

    #[tokio::test]
    async fn refuses_to_accept_an_offer_it_cannot_obtain_before_calling_the_issuer() {
        given(
            &accept_credential_offer(services().await, size()),
            [received_from_unreachable_issuer(&["badge", "diploma"]).await],
        )
        .when(AcceptCredentialOffer {
            received_offer_id: id(),
        })
        .await
        .then_failed(BatchCredentialRequestError);
        given(
            &accept_credential_offer(services().await, size()),
            [received_from_unreachable_issuer(&["badge"]).await],
        )
        .when(AcceptCredentialOffer {
            received_offer_id: id(),
        })
        .await
        .then_failed(AuthorizationServerMetadataRetrievalError);
        let ReceivedOfferEvent::CredentialOfferReceived(unlisted) = received_from_unreachable_issuer(&["badge"]).await
        else {
            unreachable!()
        };
        given(
            &accept_credential_offer(services().await, size()),
            [ReceivedOfferEvent::CredentialOfferReceived(CredentialOfferReceived {
                credential_configurations: HashMap::new(),
                ..unlisted
            })],
        )
        .when(AcceptCredentialOffer {
            received_offer_id: id(),
        })
        .await
        .then_failed(MissingCredentialConfigurationError);
    }

    /// The clock reads `requested_at` until the issuer has the credential request, and `received_at` from then on.
    /// The credential the issuer answers with is valid from a time between the two.
    #[tokio::test]
    #[serial_test::serial]
    async fn verifies_a_received_credential_at_the_time_it_was_received() {
        use chrono::TimeZone as _;
        use std::sync::atomic::{AtomicI64, Ordering};

        let services = services().await;
        let requested_at = Utc.with_ymd_and_hms(2025, 1, 1, 0, 0, 0).unwrap();
        let valid_from = requested_at + chrono::TimeDelta::seconds(1);
        let received_at = requested_at + chrono::TimeDelta::seconds(2);
        let credential =
            crate::signed::issue_vc_sd_jwt_valid_from(&services.holder, valid_from, valid_from + chrono::Days::new(1))
                .await;
        let configurations = serde_json::json!({
            "badge": { "format": "jwt_vc_json", "credential_definition": { "type": ["VerifiableCredential"] } },
        });
        let token_response = serde_json::json!({ "access_token": "token-1", "token_type": "bearer" });
        let seconds = Arc::new(AtomicI64::new(requested_at.timestamp()));
        let issuer = crate::test_utils::serve_fake_issuer_telling_of_credential_requests(
            configurations.clone(),
            token_response.clone(),
            serde_json::json!({ "credentials": [{ "credential": credential.to_string() }] }),
            {
                let seconds = Arc::clone(&seconds);
                move || seconds.store(received_at.timestamp(), Ordering::SeqCst)
            },
        )
        .await;
        let history = [
            ReceivedOfferEvent::CredentialOfferReceived(CredentialOfferReceived {
                received_offer_id: id().into(),
                credential_offer: CredentialOffer::new(
                    serde_json::from_value(serde_json::json!({
                        "credential_issuer": issuer.as_str().trim_end_matches('/'),
                        "credential_configuration_ids": ["badge"],
                        "grants": {
                            "urn:ietf:params:oauth:grant-type:pre-authorized_code": { "pre-authorized_code": "code-1" }
                        },
                    }))
                    .unwrap(),
                ),
                credential_configurations: serde_json::from_value(configurations).unwrap(),
            }),
            ReceivedOfferEvent::CredentialOfferAccepted(CredentialOfferAccepted {
                received_offer_id: id().into(),
                status: AcceptedStatus,
            }),
            ReceivedOfferEvent::TokenResponseReceived(TokenResponseReceived {
                received_offer_id: id().into(),
                token_response: TokenResponse::new(serde_json::from_value(token_response).unwrap()),
            }),
        ];
        let now = move || DateTime::from_timestamp(seconds.load(Ordering::SeqCst), 0).unwrap();

        let decision = given(
            &send_credential_request(services, || Id::new("credential-1").unwrap(), now, size()),
            history,
        )
        .when(SendCredentialRequest {
            received_offer_id: id(),
        })
        .await;

        match decision.result() {
            Ok(events) => {
                let [ReceivedOfferEvent::CredentialResponseReceived(received)] = events else {
                    panic!("published {events:?}");
                };
                assert_eq!(received.received_offer_id, id().to_string());
            }
            Err(refused) => panic!("the credential is not kept: {refused:?}"),
        }
    }

    #[tokio::test]
    async fn rejects_on_the_subject_of_the_offer() {
        given(&reject_credential_offer(), [])
            .when(RejectCredentialOffer {
                received_offer_id: id(),
            })
            .await
            .then_failed(MissingCredentialOfferError)
            .then_preconditions([Precondition::on_state_read()]);
        assert_eq!(
            RejectCredentialOffer {
                received_offer_id: id()
            }
            .subject()
            .as_str(),
            "/holder/received-offer/offer-1"
        );
    }
}
