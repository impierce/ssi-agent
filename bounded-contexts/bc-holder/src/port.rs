//! The adapter of the [`HolderPort`] of `agent_holder` on the facade, so that the HTTP API runs the holder context on
//! `EventSourcingDB`.
//!
//! - **Authorization:** the same requests as the adapter on `cqrs-es`, at the same points, with the operation names of
//!   the commands and views of `agent_holder`. The steps of the accept flow are checked as internal operations through
//!   [`Holder::accept_credential_offer_checked`].
//! - **Read your writes:** a command waits until the read models it answers from show the events it wrote, up to
//!   [`crate::facade::READ_YOUR_WRITES`], so that a query after it sees it, as with `cqrs-es`. A read model that does
//!   not catch up in time fails the call with [`StoreError::ReadModelBehind`], although the command was executed.
//! - **IDs:** an ID that is not a subject segment cannot name anything stored, so a command on it is refused as one on
//!   an unknown ID.

use crate::error::{CredentialError, OfferError, PresentationError};
use crate::facade::{AcceptError, AcceptFailure, AcceptStep, Accepted, Holder};
use crate::holder_credential::AddCredential;
use crate::presentation::CreatePresentation;
use crate::received_offer::ReceiveCredentialOffer;
use crate::{queries, Id};
use agent_holder::credential::aggregate::Credential as CredentialView;
use agent_holder::credential::command::CredentialCommand;
use agent_holder::credential::error::CredentialError as TheirCredentialError;
use agent_holder::credential::queries::all_credentials::AllHolderCredentialsView;
use agent_holder::credential::queries::HolderCredentialView;
use agent_holder::credential::signed::SignedCredential;
use agent_holder::offer::aggregate::Offer as OfferView;
use agent_holder::offer::command::OfferCommand;
use agent_holder::offer::error::OfferError as TheirOfferError;
use agent_holder::offer::queries::{all_offers::AllReceivedOffersView, ReceivedOfferView};
use agent_holder::port::{Access, HolderError, HolderPort, StoreError};
use agent_holder::presentation::aggregate::Presentation as PresentationView;
use agent_holder::presentation::command::PresentationCommand;
use agent_holder::presentation::error::PresentationError as TheirPresentationError;
use agent_holder::presentation::views::{
    all_presentations::AllPresentationsView, PresentationView as PresentationQuery,
};
use architecturekit::eventsourcingdb::Event as StoredEvent;
use architecturekit::{ExecuteError, Permanent, Revisioned, Transient};
use identity_kit::vc::Jwt;
use oid4vci::credential_offer::CredentialOffer;
use std::convert::Infallible;

/// A new ID, as the HTTP handlers generated it: a UUID, which is always a subject segment.
fn new_id() -> Id {
    Id::new(uuid::Uuid::new_v4().to_string()).unwrap_or_else(|_| unreachable!("a UUID is a subject segment"))
}

fn store_error<D>(error: ExecuteError<D>, decider: impl FnOnce(D) -> HolderError) -> HolderError {
    match error {
        ExecuteError::Decider(error) => decider(error),
        ExecuteError::Transient(Transient::Conflict(_)) => HolderError::Store(StoreError::Conflict),
        ExecuteError::Transient(error) => HolderError::Store(StoreError::Unavailable(Box::new(error))),
        ExecuteError::Permanent(error @ Permanent::Unverified(_)) => {
            HolderError::Store(StoreError::Unverified(Box::new(error)))
        }
        ExecuteError::Permanent(error) => HolderError::Store(StoreError::Unexpected(Box::new(error))),
        ExecuteError::OutcomeUnknown(failure) => {
            let message = match failure.cause() {
                Some(cause) => format!("{}: {cause}", failure.message()),
                None => failure.message().to_string(),
            };
            HolderError::Store(StoreError::OutcomeUnknown(message.into()))
        }
    }
}

fn offer_error(error: OfferError) -> HolderError {
    #[allow(clippy::enum_glob_use, reason = "an exhaustive match on every variant")]
    use OfferError::*;
    HolderError::Offer(match error {
        CredentialOfferByReferenceRetrievalError => TheirOfferError::CredentialOfferByReferenceRetrievalError,
        CredentialIssuerMetadataRetrievalError => TheirOfferError::CredentialIssuerMetadataRetrievalError,
        CredentialOfferStatusNotPendingError => TheirOfferError::CredentialOfferStatusNotPendingError,
        MissingCredentialOfferError => TheirOfferError::MissingCredentialOfferError,
        AuthorizationServerMetadataRetrievalError => TheirOfferError::AuthorizationServerMetadataRetrievalError,
        MissingPreAuthorizedCodeError => TheirOfferError::MissingPreAuthorizedCodeError,
        MissingTokenEndpointError => TheirOfferError::MissingTokenEndpointError,
        TokenResponseError => TheirOfferError::TokenResponseError,
        CredentialOfferStatusNotAcceptedError => TheirOfferError::CredentialOfferStatusNotAcceptedError,
        MissingTokenResponseError => TheirOfferError::MissingTokenResponseError,
        MissingCredentialConfigurationsError => TheirOfferError::MissingCredentialConfigurationsError,
        MissingCredentialConfigurationError => TheirOfferError::MissingCredentialConfigurationError,
        CredentialResponseError => TheirOfferError::CredentialResponseError,
        UnsupportedDeferredCredentialResponseError => TheirOfferError::UnsupportedDeferredCredentialResponseError,
        BatchCredentialRequestError => TheirOfferError::BatchCredentialRequestError,
        UnsupportedCredentialFormatError => TheirOfferError::UnsupportedCredentialFormatError,
        InvalidCredentialError(reason) => TheirOfferError::InvalidCredentialError(reason),
        CredentialOfferAlreadyReceivedError => return HolderError::OfferAlreadyReceived,
        CredentialOfferNotAcceptableError => return HolderError::OfferNotAcceptable,
    })
}

fn credential_error(error: CredentialError) -> HolderError {
    HolderError::Credential(match error {
        CredentialError::CredentialDecodingError => TheirCredentialError::CredentialDecodingError,
        CredentialError::InvalidCredential(reason) => TheirCredentialError::InvalidCredential(reason),
        CredentialError::InvalidCredentialStatus => TheirCredentialError::InvalidCredentialStatus,
    })
}

fn presentation_error(error: PresentationError) -> HolderError {
    HolderError::Presentation(match error {
        PresentationError::SerializationError(reason) => TheirPresentationError::SerializationError(reason),
        PresentationError::PresentationBuilderError(reason) => TheirPresentationError::PresentationBuilderError(reason),
        PresentationError::InvalidUrlError(reason) => TheirPresentationError::InvalidUrlError(reason),
        PresentationError::MissingIdentifierError(reason) => TheirPresentationError::MissingIdentifierError(reason),
        PresentationError::SigningError(reason) => TheirPresentationError::SigningError(reason),
        PresentationError::KeyIdError => TheirPresentationError::KeyIdError,
        PresentationError::MixedCredentialFormatsError => TheirPresentationError::MixedCredentialFormatsError,
    })
}

/// Waits until `view` shows `written`.
async fn caught_up<V: Revisioned<Error = Infallible>>(view: &V, written: &[StoredEvent]) -> Result<(), HolderError> {
    Holder::wait_for(view, written)
        .await
        .map_err(|error| HolderError::Store(StoreError::ReadModelBehind(Box::new(error))))
}

impl Holder {
    async fn read_offer(&self, received_offer_id: &str) -> Option<OfferView> {
        let Ok(item) = queries::received_offer(&self.received_offers.view, received_offer_id).await;
        item.map(OfferView::from)
    }

    async fn read_credential(&self, holder_credential_id: &str) -> Option<CredentialView> {
        let Ok(item) = queries::holder_credential(&self.holder_credentials.view, holder_credential_id).await;
        item.map(CredentialView::from)
    }

    async fn read_presentation(&self, presentation_id: &str) -> Option<PresentationView> {
        let Ok(item) = queries::presentation(&self.presentations.view, presentation_id).await;
        item.map(PresentationView::from)
    }

    /// Waits until the read models show what accepting wrote.
    async fn accepted_caught_up(&self, written: &Accepted) -> Result<(), HolderError> {
        caught_up(&self.received_offers.view, &written.received_offer).await?;
        caught_up(&self.holder_credentials.view, &written.holder_credentials).await
    }
}

/// Checks a step of the accept flow as the HTTP handler did, as an internal operation.
async fn check_step(internal: Access, received_offer_id: String, step: AcceptStep) -> Result<(), HolderError> {
    match step {
        AcceptStep::RequestCredential => {
            internal
                .authorize_command(
                    &received_offer_id,
                    &OfferCommand::SendCredentialRequest {
                        received_offer_id: received_offer_id.clone(),
                    },
                )
                .await
        }
        AcceptStep::KeepReceivedCredentials => {
            internal
                .authorize_query::<ReceivedOfferView>(Some(&received_offer_id))
                .await
        }
        AcceptStep::AddCredential(command) => {
            internal
                .authorize_command(
                    command.holder_credential_id.as_str(),
                    &CredentialCommand::AddCredential {
                        holder_credential_id: command.holder_credential_id.to_string(),
                        received_offer_id: command.received_offer_id,
                        credential: command.credential,
                    },
                )
                .await
        }
    }
}

#[async_trait::async_trait]
impl HolderPort for Holder {
    async fn receive_credential_offer(
        &self,
        access: &Access,
        credential_offer: CredentialOffer,
    ) -> Result<(), HolderError> {
        let received_offer_id = new_id();
        access
            .authorize_command(
                received_offer_id.as_str(),
                &OfferCommand::ReceiveCredentialOffer {
                    received_offer_id: received_offer_id.to_string(),
                    credential_offer: credential_offer.clone(),
                },
            )
            .await?;
        let written = Holder::receive_credential_offer(
            self,
            ReceiveCredentialOffer {
                received_offer_id,
                credential_offer,
            },
        )
        .await
        .map_err(|error| store_error(error, offer_error))?;
        caught_up(&self.received_offers.view, &written).await
    }

    async fn accept_credential_offer(
        &self,
        access: &Access,
        received_offer_id: &str,
    ) -> Result<OfferView, HolderError> {
        // The HTTP handler looked the offer up first. The decider refuses an unknown offer instead (B-5); the query
        // is still authorized, as before.
        access
            .authorize_query::<ReceivedOfferView>(Some(received_offer_id))
            .await?;
        access
            .authorize_command(
                received_offer_id,
                &OfferCommand::AcceptCredentialOffer {
                    received_offer_id: received_offer_id.to_string(),
                },
            )
            .await?;
        let id =
            Id::new(received_offer_id).map_err(|_| HolderError::Offer(TheirOfferError::MissingCredentialOfferError))?;

        let internal = access.internal();
        let accepted = Holder::accept_credential_offer_checked(self, id, |step| {
            check_step(internal.clone(), received_offer_id.to_string(), step)
        })
        .await;
        let written = match accepted {
            Ok(written) => written,
            Err(AcceptFailure { error, written }) => {
                // What was written before the failure is shown to a query after it, as with `cqrs-es`.
                let _ = self.accepted_caught_up(&written).await;
                return Err(match error {
                    AcceptError::Offer(error) => store_error(error, offer_error),
                    AcceptError::Credential(error) => store_error(error, credential_error),
                    AcceptError::Stopped(error) => error,
                });
            }
        };
        self.accepted_caught_up(&written).await?;

        internal
            .authorize_query::<ReceivedOfferView>(Some(received_offer_id))
            .await?;
        self.read_offer(received_offer_id)
            .await
            .ok_or(HolderError::MissingResult)
    }

    async fn reject_credential_offer(&self, access: &Access, received_offer_id: &str) -> Result<(), HolderError> {
        access
            .authorize_command(
                received_offer_id,
                &OfferCommand::RejectCredentialOffer {
                    received_offer_id: received_offer_id.to_string(),
                },
            )
            .await?;
        let id =
            Id::new(received_offer_id).map_err(|_| HolderError::Offer(TheirOfferError::MissingCredentialOfferError))?;
        let written = Holder::reject_credential_offer(self, id)
            .await
            .map_err(|error| store_error(error, offer_error))?;
        caught_up(&self.received_offers.view, &written).await
    }

    async fn add_credential(
        &self,
        access: &Access,
        credential: SignedCredential,
    ) -> Result<CredentialView, HolderError> {
        let holder_credential_id = new_id();
        let command = CredentialCommand::AddCredential {
            holder_credential_id: holder_credential_id.to_string(),
            received_offer_id: None,
            credential,
        };
        access
            .authorize_command(holder_credential_id.as_str(), &command)
            .await?;
        let CredentialCommand::AddCredential { credential, .. } = command;
        let written = Holder::add_credential(
            self,
            AddCredential {
                holder_credential_id: holder_credential_id.clone(),
                received_offer_id: None,
                credential,
            },
        )
        .await
        .map_err(|error| store_error(error, credential_error))?;
        caught_up(&self.holder_credentials.view, &written).await?;

        access
            .internal()
            .authorize_query::<HolderCredentialView>(Some(holder_credential_id.as_str()))
            .await?;
        self.read_credential(holder_credential_id.as_str())
            .await
            .ok_or(HolderError::MissingResult)
    }

    async fn create_presentation(
        &self,
        access: &Access,
        holder_credential_ids: Vec<String>,
    ) -> Result<PresentationView, HolderError> {
        let mut signed_credentials = vec![];
        for holder_credential_id in holder_credential_ids {
            access
                .authorize_query::<HolderCredentialView>(Some(&holder_credential_id))
                .await?;
            match self.read_credential(&holder_credential_id).await {
                Some(CredentialView {
                    signed: Some(credential),
                    ..
                }) => signed_credentials.push(credential),
                _ => return Err(HolderError::NotFound),
            }
        }

        let presentation_id = new_id();
        let command = PresentationCommand::CreatePresentation {
            presentation_id: presentation_id.to_string(),
            signed_credentials,
        };
        access.authorize_command(presentation_id.as_str(), &command).await?;
        let PresentationCommand::CreatePresentation { signed_credentials, .. } = command;
        let written = Holder::create_presentation(
            self,
            CreatePresentation {
                presentation_id: presentation_id.clone(),
                signed_credentials,
            },
        )
        .await
        .map_err(|error| store_error(error, presentation_error))?;
        caught_up(&self.presentations.view, &written).await?;

        access
            .internal()
            .authorize_query::<PresentationQuery>(Some(presentation_id.as_str()))
            .await?;
        self.read_presentation(presentation_id.as_str())
            .await
            .ok_or(HolderError::MissingResult)
    }

    async fn received_offers(&self, access: &Access) -> Result<Vec<OfferView>, HolderError> {
        access.authorize_query::<AllReceivedOffersView>(None).await?;
        let Ok(items) = queries::received_offers(&self.received_offers.view).await;
        Ok(items.into_iter().map(OfferView::from).collect())
    }

    async fn received_offer(&self, access: &Access, received_offer_id: &str) -> Result<Option<OfferView>, HolderError> {
        access
            .authorize_query::<ReceivedOfferView>(Some(received_offer_id))
            .await?;
        Ok(self.read_offer(received_offer_id).await)
    }

    async fn holder_credentials(&self, access: &Access) -> Result<Vec<CredentialView>, HolderError> {
        access.authorize_query::<AllHolderCredentialsView>(None).await?;
        let Ok(items) = queries::holder_credentials(&self.holder_credentials.view).await;
        Ok(items.into_iter().map(CredentialView::from).collect())
    }

    async fn holder_credential(
        &self,
        access: &Access,
        holder_credential_id: &str,
    ) -> Result<Option<CredentialView>, HolderError> {
        access
            .authorize_query::<HolderCredentialView>(Some(holder_credential_id))
            .await?;
        Ok(self.read_credential(holder_credential_id).await)
    }

    async fn presentations(&self, access: &Access) -> Result<Vec<PresentationView>, HolderError> {
        access.authorize_query::<AllPresentationsView>(None).await?;
        let Ok(items) = queries::presentations(&self.presentations.view).await;
        Ok(items.into_iter().map(PresentationView::from).collect())
    }

    async fn presentation(
        &self,
        access: &Access,
        presentation_id: &str,
    ) -> Result<Option<PresentationView>, HolderError> {
        access
            .authorize_query::<PresentationQuery>(Some(presentation_id))
            .await?;
        Ok(self.read_presentation(presentation_id).await)
    }

    async fn signed_presentation(&self, access: &Access, presentation_id: &str) -> Result<Option<Jwt>, HolderError> {
        access
            .authorize_query::<PresentationQuery>(Some(presentation_id))
            .await?;
        let Ok(signed) = queries::signed_presentation(&self.presentations.view, presentation_id).await;
        Ok(signed.map(|signed| signed.jwt().clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The refusals keep their variant, and the two only `bc-holder` makes get their own errors of the port.
    #[test]
    fn refusals_keep_their_variant() {
        assert!(matches!(
            offer_error(OfferError::MissingCredentialOfferError),
            HolderError::Offer(TheirOfferError::MissingCredentialOfferError)
        ));
        assert!(matches!(
            offer_error(OfferError::InvalidCredentialError("reason".to_string())),
            HolderError::Offer(TheirOfferError::InvalidCredentialError(reason)) if reason == "reason"
        ));
        assert!(matches!(
            offer_error(OfferError::CredentialOfferNotAcceptableError),
            HolderError::OfferNotAcceptable
        ));
        assert!(matches!(
            offer_error(OfferError::CredentialOfferAlreadyReceivedError),
            HolderError::OfferAlreadyReceived
        ));
        assert!(matches!(
            credential_error(CredentialError::InvalidCredentialStatus),
            HolderError::Credential(TheirCredentialError::InvalidCredentialStatus)
        ));
        assert!(matches!(
            presentation_error(PresentationError::MixedCredentialFormatsError),
            HolderError::Presentation(TheirPresentationError::MixedCredentialFormatsError)
        ));
        assert!(matches!(
            store_error(ExecuteError::Decider(OfferError::TokenResponseError), offer_error),
            HolderError::Offer(TheirOfferError::TokenResponseError)
        ));
    }

    #[test]
    fn new_ids_are_uuids() {
        assert!(uuid::Uuid::parse_str(new_id().as_str()).is_ok());
    }
}
