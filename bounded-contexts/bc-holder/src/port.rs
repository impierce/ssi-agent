//! The adapter of the [`HolderPort`] of `agent_holder` on the facade, so that the HTTP API runs the holder context on
//! `EventSourcingDB`.
//!
//! - **Authorization:** the same requests as the adapter on `cqrs-es`, at the same points, with the operation names of
//!   the commands, which are those of `agent_holder`, and of the views of `agent_holder`. The steps of the accept flow are checked as internal operations through
//!   [`Holder::accept_credential_offer_checked`].
//! - **Answers:** a command answers from what it wrote, not from a read model: adding a credential and creating a
//!   presentation from the written event, accepting an offer from the events of the offer in the database.
//! - **Read your writes:** a command then waits until the read models show the events it wrote, up to
//!   [`crate::facade::READ_YOUR_WRITES`], so that a query after it sees it, as with `cqrs-es`. A read model that does
//!   not catch up in time is logged, and the command answers as carried out, which it was.
//! - **IDs:** an ID that is not a subject segment cannot name anything stored, so a command on it is refused as one on
//!   an unknown ID.

use crate::error::{CredentialError, OfferError, PresentationError};
use crate::facade::{error_chain, AcceptError, AcceptFailure, AcceptStep, Accepted, Holder};
use crate::holder_credential::{AddCredential, CredentialAdded};
use crate::presentation::{CreatePresentation, PresentationCreated};
use crate::projections::{HolderCredentialItem, PresentationItem};
use crate::received_offer::{
    AcceptCredentialOffer, ReceiveCredentialOffer, RejectCredentialOffer, SendCredentialRequest,
};
use crate::{queries, Id};
use agent_holder::credential::aggregate::Credential as CredentialView;
use agent_holder::credential::error::CredentialError as TheirCredentialError;
use agent_holder::credential::queries::all_credentials::AllHolderCredentialsView;
use agent_holder::credential::queries::HolderCredentialView;
use agent_holder::credential::signed::SignedCredential;
use agent_holder::offer::aggregate::Offer as OfferView;
use agent_holder::offer::error::OfferError as TheirOfferError;
use agent_holder::offer::queries::{all_offers::AllReceivedOffersView, ReceivedOfferView};
use agent_holder::port::{Access, HolderError, HolderPort, StoreError};
use agent_holder::presentation::aggregate::Presentation as PresentationView;
use agent_holder::presentation::error::PresentationError as TheirPresentationError;
use agent_holder::presentation::views::{
    all_presentations::AllPresentationsView, PresentationView as PresentationQuery,
};
use architecturekit::eventsourcingdb::Event as StoredEvent;
use architecturekit::{decode, Envelope, ExecuteError, Permanent, Revisioned, Transient};
use identity_kit::vc::Jwt;
use oid4vci::credential_offer::CredentialOffer;
use std::convert::Infallible;
use tracing::warn;

/// Maps a failure of a command to the error of the port. The facade has logged it, with its causes.
pub(crate) fn store_error<D>(error: ExecuteError<D>, decider: impl FnOnce(D) -> HolderError) -> HolderError
where
    D: std::error::Error + 'static,
{
    match error {
        ExecuteError::Decider(error) => decider(error),
        ExecuteError::Transient(Transient::Conflict(_)) => HolderError::Store(StoreError::Conflict),
        ExecuteError::Transient(error) => HolderError::Store(StoreError::Unavailable(Box::new(error))),
        ExecuteError::Permanent(error @ Permanent::Unverified(_)) => {
            HolderError::Store(StoreError::Unverified(Box::new(error)))
        }
        ExecuteError::Permanent(error) => HolderError::Store(StoreError::Unexpected(Box::new(error))),
        ExecuteError::OutcomeUnknown(failure) => HolderError::Store(StoreError::OutcomeUnknown(
            error_chain(&ExecuteError::<D>::OutcomeUnknown(failure)).into(),
        )),
    }
}

pub(crate) fn offer_error(error: OfferError) -> HolderError {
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
        CredentialTooLargeError => return HolderError::ReceivedCredentialTooLarge,
    })
}

fn credential_error(error: CredentialError) -> HolderError {
    HolderError::Credential(match error {
        CredentialError::CredentialDecodingError => TheirCredentialError::CredentialDecodingError,
        CredentialError::InvalidCredential(reason) => TheirCredentialError::InvalidCredential(reason),
        CredentialError::InvalidCredentialStatus => TheirCredentialError::InvalidCredentialStatus,
        CredentialError::CredentialTooLarge => return HolderError::CredentialTooLarge,
    })
}

/// A credential added while an offer is accepted is the one the issuer sent.
fn received_credential_error(error: CredentialError) -> HolderError {
    match error {
        CredentialError::CredentialTooLarge => HolderError::ReceivedCredentialTooLarge,
        error => credential_error(error),
    }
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
        PresentationError::PresentationTooLargeError => return HolderError::PresentationTooLarge,
    })
}

/// Waits until `view` shows `written`, so that a query after the command sees it, as with `cqrs-es`. A view that does
/// not show it in time is no failure: the command was carried out, and its answer does not come from the view. It is
/// logged at `warn`, since it repeats while a projection reconnects.
async fn read_your_writes<V: Revisioned<Error = Infallible>>(view: &V, written: &[StoredEvent], read_model: &str) {
    if let Err(error) = Holder::wait_for(view, written).await {
        warn!(read_model, error = %error, "Holder read model behind a command");
    }
}

/// The event of type `E` among `written`, which a command wrote.
fn written_event<E: architecturekit::Event>(written: &[StoredEvent]) -> Result<Option<Envelope<E>>, Permanent> {
    written
        .iter()
        .find(|event| event.ty() == E::EVENT_TYPE)
        .map(decode::<E>)
        .transpose()
}

impl Holder {
    async fn read_offer(&self, received_offer_id: &str) -> Option<OfferView> {
        let Ok(item) = queries::received_offer(&self.received_offers.view, received_offer_id).await;
        item.map(OfferView::from)
    }

    async fn read_credential(&self, holder_credential_id: &str) -> Option<CredentialView> {
        let Ok(item) = queries::holder_credential(&self.credentials.view, holder_credential_id).await;
        item.map(CredentialView::from)
    }

    async fn read_presentation(&self, presentation_id: &str) -> Option<PresentationView> {
        let Ok(item) = queries::presentation(&self.presentations.view, presentation_id).await;
        item.map(PresentationView::from)
    }

    /// Waits until the read models show what accepting wrote.
    async fn accepted_read_your_writes(&self, written: &Accepted) {
        read_your_writes(&self.received_offers.view, &written.received_offer, "received-offers").await;
        read_your_writes(
            &self.credentials.view,
            &written.holder_credentials,
            "holder-credentials",
        )
        .await;
    }
}

/// Checks a step of the accept flow as the HTTP handler did, as an internal operation.
async fn check_step(internal: Access, received_offer_id: String, step: AcceptStep) -> Result<(), HolderError> {
    match step {
        AcceptStep::RequestCredential => {
            internal
                .authorize_command(&received_offer_id, SendCredentialRequest::OPERATION)
                .await
        }
        AcceptStep::ReadReceivedCredentials => {
            internal
                .authorize_query::<ReceivedOfferView>(Some(&received_offer_id))
                .await
        }
        AcceptStep::AddCredential(command) => {
            internal
                .authorize_command(command.holder_credential_id.as_str(), AddCredential::OPERATION)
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
        let received_offer_id = Id::generate();
        access
            .authorize_command(received_offer_id.as_str(), ReceiveCredentialOffer::OPERATION)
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
        read_your_writes(&self.received_offers.view, &written, "received-offers").await;
        Ok(())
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
            .authorize_command(received_offer_id, AcceptCredentialOffer::OPERATION)
            .await?;
        let id =
            Id::new(received_offer_id).map_err(|_| HolderError::Offer(TheirOfferError::MissingCredentialOfferError))?;

        let internal = access.internal();
        let accepted = Holder::accept_credential_offer_checked(self, id.clone(), |step| {
            check_step(internal.clone(), received_offer_id.to_string(), step)
        })
        .await;
        let written = match accepted {
            Ok(written) => written,
            Err(AcceptFailure { error, written }) => {
                // What was written before the failure is shown to a query after it, as with `cqrs-es`.
                self.accepted_read_your_writes(&written).await;
                return Err(match error {
                    AcceptError::Offer(error) => store_error(error, offer_error),
                    AcceptError::Credential(error) => store_error(error, received_credential_error),
                    AcceptError::Stopped(error) => error,
                });
            }
        };
        self.accepted_read_your_writes(&written).await;

        internal
            .authorize_query::<ReceivedOfferView>(Some(received_offer_id))
            .await?;
        // The answer is the offer as its events say, which does not lag behind as the read model may.
        let offer = self
            .load_received_offer(&id)
            .await
            .map_err(|error| store_error(ExecuteError::from(error), offer_error))?;
        Ok(OfferView::from(offer))
    }

    async fn reject_credential_offer(&self, access: &Access, received_offer_id: &str) -> Result<(), HolderError> {
        access
            .authorize_command(received_offer_id, RejectCredentialOffer::OPERATION)
            .await?;
        let id =
            Id::new(received_offer_id).map_err(|_| HolderError::Offer(TheirOfferError::MissingCredentialOfferError))?;
        let written = Holder::reject_credential_offer(self, id)
            .await
            .map_err(|error| store_error(error, offer_error))?;
        read_your_writes(&self.received_offers.view, &written, "received-offers").await;
        Ok(())
    }

    async fn add_credential(
        &self,
        access: &Access,
        credential: SignedCredential,
    ) -> Result<CredentialView, HolderError> {
        let holder_credential_id = Id::generate();
        access
            .authorize_command(holder_credential_id.as_str(), AddCredential::OPERATION)
            .await?;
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
        read_your_writes(&self.credentials.view, &written, "holder-credentials").await;

        access
            .internal()
            .authorize_query::<HolderCredentialView>(Some(holder_credential_id.as_str()))
            .await?;
        // The answer is the written event, which does not lag behind as the read model may.
        let added = written_event::<CredentialAdded>(&written)
            .map_err(|error| store_error(ExecuteError::Permanent(error), credential_error))?
            .ok_or(HolderError::MissingResult)?;
        Ok(CredentialView::from(HolderCredentialItem::added(
            holder_credential_id.as_str(),
            &added.data,
            Some(added.id),
        )))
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

        let presentation_id = Id::generate();
        access
            .authorize_command(presentation_id.as_str(), CreatePresentation::OPERATION)
            .await?;
        let written = Holder::create_presentation(
            self,
            CreatePresentation {
                presentation_id: presentation_id.clone(),
                signed_credentials,
            },
        )
        .await
        .map_err(|error| store_error(error, presentation_error))?;
        read_your_writes(&self.presentations.view, &written, "presentations").await;

        access
            .internal()
            .authorize_query::<PresentationQuery>(Some(presentation_id.as_str()))
            .await?;
        // The answer is the written event, which does not lag behind as the read model may.
        let created = written_event::<PresentationCreated>(&written)
            .map_err(|error| store_error(ExecuteError::Permanent(error), presentation_error))?
            .ok_or(HolderError::MissingResult)?;
        Ok(PresentationView::from(PresentationItem::created(
            presentation_id.as_str(),
            &created.data,
            Some(created.id),
        )))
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
        let Ok(items) = queries::holder_credentials(&self.credentials.view).await;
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
            offer_error(OfferError::CredentialTooLargeError),
            HolderError::ReceivedCredentialTooLarge
        ));
        assert!(matches!(
            credential_error(CredentialError::CredentialTooLarge),
            HolderError::CredentialTooLarge
        ));
        assert!(matches!(
            received_credential_error(CredentialError::CredentialTooLarge),
            HolderError::ReceivedCredentialTooLarge
        ));
        assert!(matches!(
            received_credential_error(CredentialError::InvalidCredentialStatus),
            HolderError::Credential(TheirCredentialError::InvalidCredentialStatus)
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

    /// The operation names of the commands, which authorization and the log use, are those of `agent_holder`.
    #[test]
    fn operation_names_are_those_of_agent_holder() {
        use agent_holder::credential::command::CredentialCommand;
        use agent_holder::offer::command::OfferCommand;
        use agent_holder::presentation::command::PresentationCommand;
        use shared_kernel::authorization::CommandOperation as _;

        let id = || "id".to_string();
        let offer: oid4vci::credential_offer::CredentialOffer =
            serde_json::from_value(serde_json::json!({ "credential_offer_uri": "https://issuer.example/offer" }))
                .unwrap();
        let credential: SignedCredential = crate::projections::tests::CREDENTIAL.parse().unwrap();
        for (ours, theirs) in [
            (
                ReceiveCredentialOffer::OPERATION,
                OfferCommand::ReceiveCredentialOffer {
                    received_offer_id: id(),
                    credential_offer: offer,
                }
                .operation_name(),
            ),
            (
                AcceptCredentialOffer::OPERATION,
                OfferCommand::AcceptCredentialOffer {
                    received_offer_id: id(),
                }
                .operation_name(),
            ),
            (
                SendCredentialRequest::OPERATION,
                OfferCommand::SendCredentialRequest {
                    received_offer_id: id(),
                }
                .operation_name(),
            ),
            (
                RejectCredentialOffer::OPERATION,
                OfferCommand::RejectCredentialOffer {
                    received_offer_id: id(),
                }
                .operation_name(),
            ),
            (
                AddCredential::OPERATION,
                CredentialCommand::AddCredential {
                    holder_credential_id: id(),
                    received_offer_id: None,
                    credential,
                }
                .operation_name(),
            ),
            (
                CreatePresentation::OPERATION,
                PresentationCommand::CreatePresentation {
                    presentation_id: id(),
                    signed_credentials: vec![],
                }
                .operation_name(),
            ),
        ] {
            assert_eq!(ours, theirs);
        }
    }

    #[test]
    fn generated_ids_are_uuids() {
        assert!(uuid::Uuid::parse_str(Id::generate().as_str()).is_ok());
    }
}
