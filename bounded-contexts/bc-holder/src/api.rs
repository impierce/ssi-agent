//! The use cases of the holder context, as the HTTP API and the identity context call them: the five commands and
//! seven queries of the model on [`Holder`], each with the [`Access`] it runs with.
//!
//! - **Authorization:** the requests the HTTP handlers of the `cqrs-es` implementation made, at the same points, with
//!   the same operation names (the commands' `OPERATION`, the queries of [`crate::access::queries`]). The steps of the
//!   accept flow are checked as internal operations through [`Holder::execute_accept_credential_offer_checked`].
//! - **Answers:** a command answers from what it wrote, not from a read model: adding a credential and creating a
//!   presentation from the written event, accepting an offer from the events of the offer in the database.
//! - **Read your writes:** a command then waits until the read models show the events it wrote, up to
//!   [`crate::facade::READ_YOUR_WRITES`], so that a query after it sees it. A read model that does not catch up in
//!   time is logged, and the command answers as carried out, which it was.
//! - **IDs:** an ID that is not a subject segment cannot name anything stored, so a command on it is refused as one on
//!   an unknown ID.

use crate::access::queries::{
    HolderCredential as HolderCredentialQuery, HolderCredentials as HolderCredentialsQuery,
    Presentation as PresentationQuery, Presentations as PresentationsQuery, ReceivedOffer as ReceivedOfferQuery,
    ReceivedOffers as ReceivedOffersQuery,
};
use crate::access::{Access, HolderError, StoreError};
use crate::error::{CredentialError, OfferError, PresentationError};
use crate::facade::{AcceptError, AcceptFailure, AcceptStep, Accepted, Holder};
use crate::holder_credential::{AddCredential, CredentialAdded};
use crate::presentation::{CreatePresentation, PresentationCreated};
use crate::projections::{HolderCredentialItem, PresentationItem};
use crate::received_offer::{
    AcceptCredentialOffer, ReceiveCredentialOffer, RejectCredentialOffer, SendCredentialRequest,
};
use crate::signed::SignedCredential;
use crate::views::{Credential as CredentialView, Offer as OfferView, Presentation as PresentationView};
use crate::{queries, Id};
use architecturekit::eventsourcingdb::Event as StoredEvent;
use architecturekit::{ExecuteError, Revisioned};
use eventsourcingdb::read_your_writes::written_event;
use eventsourcingdb::{classify, StoreFailure};
use identity_kit::vc::Jwt;
use oid4vci::credential_offer::CredentialOffer;
use std::convert::Infallible;
use tracing::warn;

/// Maps a failure of a command to the error of the use cases. The facade has logged it, with its causes.
pub(crate) fn store_error<D>(error: ExecuteError<D>, decider: impl FnOnce(D) -> HolderError) -> HolderError
where
    D: std::error::Error + 'static,
{
    match classify(error) {
        Ok(error) => decider(error),
        Err(StoreFailure::Conflict) => HolderError::Store(StoreError::Conflict),
        Err(StoreFailure::Unavailable(error)) => HolderError::Store(StoreError::Unavailable(Box::new(error))),
        Err(StoreFailure::WritesRefused { cause, .. }) => HolderError::Store(StoreError::WritesRefused(cause)),
        Err(StoreFailure::Unverified(error)) => HolderError::Store(StoreError::Unverified(Box::new(error))),
        Err(StoreFailure::Unexpected(error)) => HolderError::Store(StoreError::Unexpected(error)),
        Err(StoreFailure::OutcomeUnknown(chain)) => HolderError::Store(StoreError::OutcomeUnknown(chain.into())),
    }
}

pub(crate) fn offer_error(error: OfferError) -> HolderError {
    HolderError::Offer(error)
}

fn credential_error(error: CredentialError) -> HolderError {
    HolderError::Credential(error)
}

/// A credential added while an offer is accepted is the one the issuer sent: one too large is answered as the
/// credential request that received it.
fn received_credential_error(error: CredentialError) -> HolderError {
    match error {
        CredentialError::CredentialTooLarge => HolderError::Offer(OfferError::CredentialTooLargeError),
        error => credential_error(error),
    }
}

fn presentation_error(error: PresentationError) -> HolderError {
    HolderError::Presentation(error)
}

/// Waits until `view` shows `written`, so that a query after the command sees it. A view that does
/// not show it in time is no failure: the command was carried out, and its answer does not come from the view. It is
/// logged at `warn`, since it repeats while a projection reconnects.
async fn read_your_writes<V: Revisioned<Error = Infallible>>(view: &V, written: &[StoredEvent], read_model: &str) {
    if let Err(error) = Holder::wait_for(view, written).await {
        warn!(read_model, error = %error, "Holder read model behind a command");
    }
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
                .authorize_query::<ReceivedOfferQuery>(Some(&received_offer_id))
                .await
        }
        AcceptStep::AddCredential(command) => {
            internal
                .authorize_command(command.holder_credential_id.as_str(), AddCredential::OPERATION)
                .await
        }
    }
}

impl Holder {
    /// `receive-credential-offer` under a new ID, from the public credential offer endpoint.
    ///
    /// # Errors
    ///
    /// If the caller may not, or the command or query fails.
    pub async fn receive_credential_offer(
        &self,
        access: &Access,
        credential_offer: CredentialOffer,
    ) -> Result<(), HolderError> {
        let received_offer_id = Id::generate();
        access
            .authorize_command(received_offer_id.as_str(), ReceiveCredentialOffer::OPERATION)
            .await?;
        let written = self
            .execute_receive_credential_offer(ReceiveCredentialOffer {
                received_offer_id,
                credential_offer,
            })
            .await
            .map_err(|error| store_error(error, offer_error))?;
        read_your_writes(&self.received_offers.view, &written, "received-offers").await;
        Ok(())
    }

    /// `accept-credential-offer`, then, as is, the credential request (`request-credential-after-acceptance`) and
    /// the adding of every received credential (`keep-received-credentials`). Answers with the offer after them.
    ///
    /// # Errors
    ///
    /// If the caller may not, or the command or query fails.
    pub async fn accept_credential_offer(
        &self,
        access: &Access,
        received_offer_id: &str,
    ) -> Result<OfferView, HolderError> {
        // The HTTP handler looked the offer up first. The decider refuses an unknown offer instead (B-5); the query
        // is still authorized, as before.
        access
            .authorize_query::<ReceivedOfferQuery>(Some(received_offer_id))
            .await?;
        access
            .authorize_command(received_offer_id, AcceptCredentialOffer::OPERATION)
            .await?;
        let id = Id::new(received_offer_id).map_err(|_| HolderError::Offer(OfferError::MissingCredentialOfferError))?;

        let internal = access.internal();
        let accepted = self
            .execute_accept_credential_offer_checked(id.clone(), |step| {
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
            .authorize_query::<ReceivedOfferQuery>(Some(received_offer_id))
            .await?;
        // The answer is the offer as its events say, which does not lag behind as the read model may.
        let offer = self
            .load_received_offer(&id)
            .await
            .map_err(|error| store_error(ExecuteError::from(error), offer_error))?;
        Ok(OfferView::from(offer))
    }

    /// `reject-credential-offer`.
    ///
    /// # Errors
    ///
    /// If the caller may not, or the command or query fails.
    pub async fn reject_credential_offer(&self, access: &Access, received_offer_id: &str) -> Result<(), HolderError> {
        access
            .authorize_command(received_offer_id, RejectCredentialOffer::OPERATION)
            .await?;
        let id = Id::new(received_offer_id).map_err(|_| HolderError::Offer(OfferError::MissingCredentialOfferError))?;
        let written = self
            .execute_reject_credential_offer(id)
            .await
            .map_err(|error| store_error(error, offer_error))?;
        read_your_writes(&self.received_offers.view, &written, "received-offers").await;
        Ok(())
    }

    /// `add-credential` under a new ID, without a received offer. Answers with the holder credential.
    ///
    /// # Errors
    ///
    /// If the caller may not, or the command or query fails.
    pub async fn add_credential(
        &self,
        access: &Access,
        credential: SignedCredential,
    ) -> Result<CredentialView, HolderError> {
        let holder_credential_id = Id::generate();
        access
            .authorize_command(holder_credential_id.as_str(), AddCredential::OPERATION)
            .await?;
        let written = self
            .execute_add_credential(AddCredential {
                holder_credential_id: holder_credential_id.clone(),
                received_offer_id: None,
                credential,
            })
            .await
            .map_err(|error| store_error(error, credential_error))?;
        read_your_writes(&self.credentials.view, &written, "holder-credentials").await;

        access
            .internal()
            .authorize_query::<HolderCredentialQuery>(Some(holder_credential_id.as_str()))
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

    /// `create-presentation` under a new ID, of the holder credentials `holder_credential_ids` names. Answers with
    /// the presentation, or [`HolderError::NotFound`] if one of the holder credentials does not exist.
    ///
    /// # Errors
    ///
    /// If the caller may not, or the command or query fails.
    pub async fn create_presentation(
        &self,
        access: &Access,
        holder_credential_ids: Vec<String>,
    ) -> Result<PresentationView, HolderError> {
        let mut signed_credentials = vec![];
        for holder_credential_id in holder_credential_ids {
            access
                .authorize_query::<HolderCredentialQuery>(Some(&holder_credential_id))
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
        let written = self
            .execute_create_presentation(CreatePresentation {
                presentation_id: presentation_id.clone(),
                signed_credentials,
            })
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

    /// `get-all-holder-credential-offers`, newest first.
    ///
    /// # Errors
    ///
    /// If the caller may not, or the command or query fails.
    pub async fn received_offers(&self, access: &Access) -> Result<Vec<OfferView>, HolderError> {
        access.authorize_query::<ReceivedOffersQuery>(None).await?;
        let Ok(items) = queries::received_offers(&self.received_offers.view).await;
        Ok(items.into_iter().map(OfferView::from).collect())
    }

    /// `get-holder-offer-by-id`.
    ///
    /// # Errors
    ///
    /// If the caller may not, or the command or query fails.
    pub async fn received_offer(
        &self,
        access: &Access,
        received_offer_id: &str,
    ) -> Result<Option<OfferView>, HolderError> {
        access
            .authorize_query::<ReceivedOfferQuery>(Some(received_offer_id))
            .await?;
        Ok(self.read_offer(received_offer_id).await)
    }

    /// `get-all-holder-credentials`, newest first.
    ///
    /// # Errors
    ///
    /// If the caller may not, or the command or query fails.
    pub async fn holder_credentials(&self, access: &Access) -> Result<Vec<CredentialView>, HolderError> {
        access.authorize_query::<HolderCredentialsQuery>(None).await?;
        let Ok(items) = queries::holder_credentials(&self.credentials.view).await;
        Ok(items.into_iter().map(CredentialView::from).collect())
    }

    /// `get-holder-credential-by-id`.
    ///
    /// # Errors
    ///
    /// If the caller may not, or the command or query fails.
    pub async fn holder_credential(
        &self,
        access: &Access,
        holder_credential_id: &str,
    ) -> Result<Option<CredentialView>, HolderError> {
        access
            .authorize_query::<HolderCredentialQuery>(Some(holder_credential_id))
            .await?;
        Ok(self.read_credential(holder_credential_id).await)
    }

    /// `get-all-holder-presentations`, newest first.
    ///
    /// # Errors
    ///
    /// If the caller may not, or the command or query fails.
    pub async fn presentations(&self, access: &Access) -> Result<Vec<PresentationView>, HolderError> {
        access.authorize_query::<PresentationsQuery>(None).await?;
        let Ok(items) = queries::presentations(&self.presentations.view).await;
        Ok(items.into_iter().map(PresentationView::from).collect())
    }

    /// `get-holder-presentation-by-id`.
    ///
    /// # Errors
    ///
    /// If the caller may not, or the command or query fails.
    pub async fn presentation(
        &self,
        access: &Access,
        presentation_id: &str,
    ) -> Result<Option<PresentationView>, HolderError> {
        access
            .authorize_query::<PresentationQuery>(Some(presentation_id))
            .await?;
        Ok(self.read_presentation(presentation_id).await)
    }

    /// `get-signed-holder-presentation`: `None` for an unknown presentation and for one without signed form.
    ///
    /// # Errors
    ///
    /// If the caller may not, or the command or query fails.
    pub async fn signed_presentation(
        &self,
        access: &Access,
        presentation_id: &str,
    ) -> Result<Option<Jwt>, HolderError> {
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

    /// A credential the issuer sent that is too large to be kept is answered as the credential request that received
    /// it, unlike one added through the API; the other refusals keep their variant.
    #[test]
    fn a_received_credential_too_large_is_a_refusal_of_the_offer() {
        assert!(matches!(
            received_credential_error(CredentialError::CredentialTooLarge),
            HolderError::Offer(OfferError::CredentialTooLargeError)
        ));
        assert!(matches!(
            credential_error(CredentialError::CredentialTooLarge),
            HolderError::Credential(CredentialError::CredentialTooLarge)
        ));
        assert!(matches!(
            received_credential_error(CredentialError::InvalidCredentialStatus),
            HolderError::Credential(CredentialError::InvalidCredentialStatus)
        ));
        assert!(matches!(
            store_error(ExecuteError::Decider(OfferError::TokenResponseError), offer_error),
            HolderError::Offer(OfferError::TokenResponseError)
        ));
    }

    /// The operation names of the commands, which authorization rules and log searches use, stay those the `cqrs-es`
    /// implementation published.
    #[test]
    fn operation_names_are_those_published() {
        assert_eq!(ReceiveCredentialOffer::OPERATION, "holder.offers.receive");
        assert_eq!(AcceptCredentialOffer::OPERATION, "holder.offers.accept");
        assert_eq!(
            SendCredentialRequest::OPERATION,
            "holder.offers.credential_request.send"
        );
        assert_eq!(RejectCredentialOffer::OPERATION, "holder.offers.reject");
        assert_eq!(AddCredential::OPERATION, "holder.credentials.add");
        assert_eq!(CreatePresentation::OPERATION, "holder.presentations.create");
    }

    #[test]
    fn generated_ids_are_uuids() {
        assert!(uuid::Uuid::parse_str(Id::generate().as_str()).is_ok());
    }
}
