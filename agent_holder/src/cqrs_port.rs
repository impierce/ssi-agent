//! The adapter of the [`HolderPort`] on `cqrs-es`: what the holder handlers of `agent_api_http` did before the port,
//! step by step, with the same authorization requests.

use crate::credential::{aggregate::Credential, command::CredentialCommand, signed::SignedCredential};
use crate::offer::aggregate::{Offer, OfferCredential};
use crate::offer::{command::OfferCommand, error::OfferError};
use crate::port::{Access, HolderError, HolderPort, StoreError};
use crate::presentation::{aggregate::Presentation, command::PresentationCommand};
use crate::state::CqrsHolder;
use agent_shared::application_state::CommandHandler;
use agent_shared::custom_queries::newest_first;
use agent_shared::handlers::{command_handler, query_handler, CommandHandlerError, QueryHandlerError};
use cqrs_es::{persist::PersistenceError, Aggregate, AggregateError, View};
use identity_kit::vc::Jwt;
use oid4vci::credential_offer::CredentialOffer;
use shared_kernel::authorization::{CommandOperation, QueryOperation};
use shared_kernel::view_repository::DynViewRepository;
use std::sync::Arc;

impl<E: Into<HolderError> + std::error::Error> From<AggregateError<E>> for HolderError {
    fn from(error: AggregateError<E>) -> Self {
        match error {
            AggregateError::UserError(error) => error.into(),
            AggregateError::AggregateConflict => Self::Store(StoreError::Conflict),
            AggregateError::DatabaseConnectionError(error) => Self::Store(StoreError::Unavailable(error)),
            AggregateError::DeserializationError(error) => Self::Store(StoreError::Deserialization(error)),
            AggregateError::UnexpectedError(error) => Self::Store(StoreError::Unexpected(error)),
        }
    }
}

impl From<PersistenceError> for HolderError {
    fn from(error: PersistenceError) -> Self {
        AggregateError::<OfferError>::from(error).into()
    }
}

impl<E: std::error::Error + Into<HolderError>> From<CommandHandlerError<E>> for HolderError {
    fn from(error: CommandHandlerError<E>) -> Self {
        match error {
            CommandHandlerError::Authorization(error) => Self::Authorization(error),
            CommandHandlerError::Aggregate(error) => error.into(),
        }
    }
}

impl From<QueryHandlerError> for HolderError {
    fn from(error: QueryHandlerError) -> Self {
        match error {
            QueryHandlerError::Authorization(error) => Self::Authorization(error),
            QueryHandlerError::Persistence(error) => error.into(),
        }
    }
}

async fn execute<A>(
    access: &Access,
    aggregate_id: &str,
    handler: &CommandHandler<A>,
    command: A::Command,
) -> Result<(), HolderError>
where
    A: Aggregate,
    A::Command: Send + Sync + CommandOperation,
    A::Error: Into<HolderError>,
{
    command_handler(
        access.authorization_checker(),
        access.caller(),
        aggregate_id,
        handler,
        command,
    )
    .await
    .map_err(Into::into)
}

async fn query<A, V>(
    access: &Access,
    view_id: &str,
    resource_id: Option<&str>,
    repository: &Arc<dyn DynViewRepository<V, A>>,
) -> Result<Option<V>, HolderError>
where
    A: Aggregate,
    V: View<A> + QueryOperation,
{
    query_handler(
        access.authorization_checker(),
        access.caller(),
        view_id,
        resource_id,
        repository,
    )
    .await
    .map_err(Into::into)
}

#[async_trait::async_trait]
impl HolderPort for CqrsHolder {
    async fn receive_credential_offer(
        &self,
        access: &Access,
        credential_offer: CredentialOffer,
    ) -> Result<(), HolderError> {
        let received_offer_id = uuid::Uuid::new_v4().to_string();
        let command = OfferCommand::ReceiveCredentialOffer {
            received_offer_id: received_offer_id.clone(),
            credential_offer,
        };
        execute(access, &received_offer_id, &self.command.offer, command).await
    }

    async fn accept_credential_offer(&self, access: &Access, received_offer_id: &str) -> Result<Offer, HolderError> {
        // Check if the Credential Offer exists.
        query(
            access,
            received_offer_id,
            Some(received_offer_id),
            &self.query.received_offer,
        )
        .await?
        .ok_or(HolderError::Offer(OfferError::MissingCredentialOfferError))?;

        // Accept the Credential Offer
        let command = OfferCommand::AcceptCredentialOffer {
            received_offer_id: received_offer_id.to_string(),
        };
        execute(access, received_offer_id, &self.command.offer, command).await?;

        let internal = access.internal();

        // Send the Credential Request
        let command = OfferCommand::SendCredentialRequest {
            received_offer_id: received_offer_id.to_string(),
        };
        execute(&internal, received_offer_id, &self.command.offer, command).await?;

        let credentials = query(
            &internal,
            received_offer_id,
            Some(received_offer_id),
            &self.query.received_offer,
        )
        .await?
        // TODO: this *should* be an impossible error, what should we return here?
        .ok_or(HolderError::MissingResult)?
        .credentials;

        for OfferCredential {
            holder_credential_id,
            credential,
        } in credentials
        {
            let command = CredentialCommand::AddCredential {
                holder_credential_id: holder_credential_id.clone(),
                received_offer_id: Some(received_offer_id.to_string()),
                credential,
            };

            // Add the Credential to the state.
            execute(&internal, &holder_credential_id, &self.command.credential, command).await?;
        }

        query(
            &internal,
            received_offer_id,
            Some(received_offer_id),
            &self.query.received_offer,
        )
        .await?
        // TODO: this *should* be an impossible error, what should we return here?
        .ok_or(HolderError::MissingResult)
    }

    async fn reject_credential_offer(&self, access: &Access, received_offer_id: &str) -> Result<(), HolderError> {
        let command = OfferCommand::RejectCredentialOffer {
            received_offer_id: received_offer_id.to_string(),
        };
        execute(access, received_offer_id, &self.command.offer, command).await
    }

    async fn add_credential(&self, access: &Access, credential: SignedCredential) -> Result<Credential, HolderError> {
        let holder_credential_id = uuid::Uuid::new_v4().to_string();
        let command = CredentialCommand::AddCredential {
            holder_credential_id: holder_credential_id.clone(),
            received_offer_id: None,
            credential,
        };
        execute(access, &holder_credential_id, &self.command.credential, command).await?;

        query(
            &access.internal(),
            &holder_credential_id,
            Some(&holder_credential_id),
            &self.query.holder_credential,
        )
        .await?
        // TODO: this *should* be an impossible error, what should we return here?
        .ok_or(HolderError::MissingResult)
    }

    async fn create_presentation(
        &self,
        access: &Access,
        holder_credential_ids: Vec<String>,
    ) -> Result<Presentation, HolderError> {
        let mut credentials = vec![];
        for holder_credential_id in holder_credential_ids {
            match query(
                access,
                &holder_credential_id,
                Some(&holder_credential_id),
                &self.query.holder_credential,
            )
            .await?
            {
                Some(Credential {
                    signed: Some(credential),
                    ..
                }) => credentials.push(credential),
                _ => return Err(HolderError::NotFound),
            }
        }

        let presentation_id = uuid::Uuid::new_v4().to_string();
        let command = PresentationCommand::CreatePresentation {
            presentation_id: presentation_id.clone(),
            signed_credentials: credentials,
        };
        execute(access, &presentation_id, &self.command.presentation, command).await?;

        query(
            &access.internal(),
            &presentation_id,
            Some(&presentation_id),
            &self.query.presentation,
        )
        .await?
        // TODO: this *should* be an impossible error, what should we return here?
        .ok_or(HolderError::MissingResult)
    }

    async fn received_offers(&self, access: &Access) -> Result<Vec<Offer>, HolderError> {
        Ok(
            query(access, "all_received_offers", None, &self.query.all_received_offers)
                .await?
                .map(|view| newest_first(view.received_offers).collect())
                .unwrap_or_default(),
        )
    }

    async fn received_offer(&self, access: &Access, received_offer_id: &str) -> Result<Option<Offer>, HolderError> {
        query(
            access,
            received_offer_id,
            Some(received_offer_id),
            &self.query.received_offer,
        )
        .await
    }

    async fn holder_credentials(&self, access: &Access) -> Result<Vec<Credential>, HolderError> {
        Ok(query(
            access,
            "all_holder_credentials",
            None,
            &self.query.all_holder_credentials,
        )
        .await?
        .map(|view| newest_first(view.credentials).collect())
        .unwrap_or_default())
    }

    async fn holder_credential(
        &self,
        access: &Access,
        holder_credential_id: &str,
    ) -> Result<Option<Credential>, HolderError> {
        query(
            access,
            holder_credential_id,
            Some(holder_credential_id),
            &self.query.holder_credential,
        )
        .await
    }

    async fn presentations(&self, access: &Access) -> Result<Vec<Presentation>, HolderError> {
        Ok(query(access, "all_presentations", None, &self.query.all_presentations)
            .await?
            .map(|view| newest_first(view.presentations).collect())
            .unwrap_or_default())
    }

    async fn presentation(&self, access: &Access, presentation_id: &str) -> Result<Option<Presentation>, HolderError> {
        query(access, presentation_id, Some(presentation_id), &self.query.presentation).await
    }

    async fn signed_presentation(&self, access: &Access, presentation_id: &str) -> Result<Option<Jwt>, HolderError> {
        Ok(self
            .presentation(access, presentation_id)
            .await?
            .and_then(|presentation| presentation.signed))
    }
}
