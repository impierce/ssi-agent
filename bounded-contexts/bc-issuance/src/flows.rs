//! The use cases of the routes of the issuance context that send commands to several subjects: the policies of
//! `model/integration/issuance-policies.esdm.yaml`. Each keeps the order of its steps as `agent_issuance` had it, asks
//! the checker before each command, decides from the states of the subjects (never from a read model, but to find a
//! subject by something else than its ID), answers from the events it wrote, and waits for the read models the routes
//! read after it, once, with one deadline. What each step leaves behind when a later one fails is in
//! `model/issuance/FINDINGS.md`, section 8.

use crate::access::Access;
use crate::access_token::{self, AccessTokenValidationError};
use crate::credential::{
    status_list_id_of, AddNotification, CreateSignedCredential, CreateUnsignedCredential, Credential, CredentialExpiry,
    CredentialSigned, CredentialStatus, Data, SignCredential, SignedCredentialCreated, UnsignedCredentialCreated,
    UpdateCredentialStatus,
};
use crate::error::{CredentialError, NonceError, OfferError, PublicOfferError, ReissuanceError, StatusListError};
use crate::facade::{deadline, read_your_writes, status_list_url, Failure, Issuance, StatusListEntry};
use crate::offer::{
    AddCredentials, CreateCredentialOffer, CreateCredentialResponse, CredentialRequestVerified,
    CredentialResponseCreated, DeliveryMethod, DeliveryOptions, FormUrlEncodedCredentialOfferCreated, Offer,
    SendCredentialOffer, VerifyCredentialRequest,
};
use crate::public_offer::PublicOffer;
use crate::queries;
use crate::reissuance::NewReissuance;
use crate::server_config::ServerConfig;
use crate::services::ObservationPoint;
use crate::subjects::{self, CredentialId, StatusListId};
use crate::templates::{
    published_template, schema_has_only_consts, template_credential_expiry, validate_credential_against_template,
    ReissuancePolicyError, ReissuancePolicyRequest, TemplateIssuanceError, Templates,
};
use agent_shared::config::{config, get_preferred_did_method, get_preferred_signing_algorithm, Authorization};
use agent_shared::handlers::QueryHandlerError;
use agent_shared::signed_credential_format::{detect_signed_credential_format, SignedCredentialFormat};
use architecturekit::eventsourcingdb::Event as StoredEvent;
use architecturekit::{Event, ReadError, Subject};
use bc_library::views::Template;
use eventsourcingdb::read_your_writes::written_event;
use eventsourcingdb::StoreFailure;
use futures::StreamExt as _;
use identity_kit::status_list::StatusType;
use oid4vci::credential_format_profiles::CredentialFormats;
use oid4vci::credential_issuer::credential_configurations_supported::CredentialConfigurationsSupportedObject;
use oid4vci::credential_offer::{GrantType, TxCodeConstraints};
use oid4vci::credential_request::CredentialRequest;
use oid4vci::credential_response::CredentialResponse;
use oid4vci::notification_request::NotificationRequest;
use serde_json::{json, Value};
use shared_kernel::authorization::AuthorizationError;
use shared_kernel::authorization::Caller;
use std::time::Duration;
use tracing::debug;

/// How often a credential is added to an offer after another change of the offer was written at the same time, as
/// the index allocation tries again.
pub const ADD_ATTEMPTS: usize = crate::facade::ALLOCATION_ATTEMPTS;

/// The most rows a batch takes.
pub const MAX_BATCH_SIZE: usize = 1000;

/// What is wrong with a request, before anything is written.
#[derive(Debug, thiserror::Error, Clone, PartialEq)]
pub enum InvalidRequest {
    #[error("For unsigned credentials, the credential must be an object.")]
    CredentialNotObject,
    #[error("For signed credentials, the credential must be a string.")]
    CredentialNotString,
    #[error("{0}")]
    SignedCredentialFormatUndetected(String),
    #[error(
        "Signed credential format `{actual}` does not match template credential configuration format `{expected}`."
    )]
    SignedCredentialFormatMismatch { actual: String, expected: String },
    #[error("The template-backed credential configuration uses an unsupported credential format.")]
    UnsupportedConfigurationFormat,
    #[error("`claims` must be an object.")]
    ClaimsNotObject,
    #[error("The `credentials` array must contain at least one row.")]
    EmptyBatch,
    #[error("Batch size {0} exceeds the maximum of {MAX_BATCH_SIZE}.")]
    BatchTooLarge(usize),
    #[error("The `templateIds` field is required and all IDs must not be empty.")]
    MissingTemplateIds,
    #[error("No template found with id: `{0}`")]
    OfferTemplateNotFound(String),
    #[error("Template `{0}` must be Published to be used in an offer.")]
    OfferTemplateNotPublished(String),
    #[error("The status list holds statuses from 0 to 3.")]
    UnsupportedCredentialStatus,
    #[error("Credential payload must be a JSON object")]
    ReissuancePayloadNotObject,
    #[error("Credential format is not supported for reissuance: {0}")]
    ReissuanceFormatNotSupported(Value),
    #[error("Only issued credentials can be reissued")]
    OriginalCredentialNotIssued,
    #[error("The requested configuration must match the original credential configuration")]
    CredentialConfigurationMismatch,
    #[error("Template not found")]
    PublicOfferTemplateNotFound,
    #[error("Template schema invalid for public offers")]
    PublicOfferTemplateNotEligible,
}

/// Why a use case of the management routes failed.
#[derive(Debug, thiserror::Error)]
pub enum IssueError {
    #[error(transparent)]
    Unauthorized(#[from] AuthorizationError),
    #[error(transparent)]
    InvalidRequest(#[from] InvalidRequest),
    #[error(transparent)]
    Template(#[from] TemplateIssuanceError),
    #[error("No Credential Configuration found with id: `{0}`")]
    NoCredentialConfiguration(String),
    /// The credential, the offer, or the original credential of a reissuance does not exist.
    #[error("Not found")]
    NotFound,
    #[error(transparent)]
    Policy(#[from] ReissuancePolicyError),
    #[error(transparent)]
    Credential(CredentialError),
    #[error(transparent)]
    Offer(OfferError),
    #[error(transparent)]
    StatusList(StatusListError),
    #[error(transparent)]
    PublicOffer(PublicOfferError),
    #[error(transparent)]
    Reissuance(ReissuanceError),
    /// The checker refused a step of the index allocation of a signing at creation, which the routes answered `500`.
    #[error("The index allocation was refused")]
    IndexAllocationRefused(#[source] AuthorizationError),
    #[error(transparent)]
    Store(#[from] StoreFailure),
}

macro_rules! from_failure {
    ($($error:ident => $variant:ident),*) => {
        $(impl From<Failure<$error>> for IssueError {
            fn from(failure: Failure<$error>) -> Self {
                match failure {
                    Failure::Unauthorized(error) => Self::Unauthorized(error),
                    Failure::Refused(error) => Self::$variant(error),
                    Failure::Store(error) => Self::Store(error),
                }
            }
        })*
    };
}

from_failure!(
    CredentialError => Credential,
    OfferError => Offer,
    StatusListError => StatusList,
    PublicOfferError => PublicOffer,
    ReissuanceError => Reissuance
);

impl From<Failure<std::convert::Infallible>> for IssueError {
    fn from(failure: Failure<std::convert::Infallible>) -> Self {
        match failure {
            Failure::Unauthorized(error) => Self::Unauthorized(error),
            Failure::Store(error) => Self::Store(error),
            Failure::Refused(never) => match never {},
        }
    }
}

/// The failure of the store a failed read is.
fn read_failure(error: ReadError) -> StoreFailure {
    match error {
        ReadError::Transient(error) => StoreFailure::Unavailable(error),
        ReadError::Permanent(error) => StoreFailure::Unexpected(Box::new(error)),
        ReadError::EmptyRange(error) => StoreFailure::Unexpected(Box::new(error)),
    }
}

/// An unexpected outcome of the store: what it wrote does not hold the event the use case answers from.
fn not_written(what: &str) -> StoreFailure {
    StoreFailure::OutcomeUnknown(format!("no {what} was written"))
}

/// The event of type `E` among `written`.
fn written<E: Event + serde::de::DeserializeOwned>(written: &[StoredEvent], what: &str) -> Result<E, StoreFailure> {
    written_event::<E>(written)
        .map_err(|error| StoreFailure::Unexpected(Box::new(error)))?
        .map(|envelope| envelope.data)
        .ok_or_else(|| not_written(what))
}

/// The credential offer string an offer has after `written`, or else in `state`.
fn credential_offer_string(written: &[StoredEvent], state: Option<&Offer>) -> Option<String> {
    written_event::<FormUrlEncodedCredentialOfferCreated>(written)
        .ok()
        .flatten()
        .map(|envelope| envelope.data.form_url_encoded_credential_offer)
        .or_else(|| state.and_then(|offer| offer.form_url_encoded_credential_offer.clone()))
}

/// A credential to be created, unsigned with claims or signed by the API client.
#[derive(Clone, Debug)]
pub enum NewCredential {
    Unsigned {
        credential: Value,
        expires_at: Option<CredentialExpiry>,
    },
    Signed {
        credential: Value,
    },
}

/// A published template together with the credential configuration derived from it.
struct ResolvedTemplate {
    template: Template,
    credential_configuration: CredentialConfigurationsSupportedObject,
    authorization: Authorization,
    signs_at_creation: bool,
}

impl ResolvedTemplate {
    /// Wraps claims the way the template's format expects: `dc+sd-jwt` carries them flat, the
    /// W3C-based formats under `credentialSubject`.
    fn credential_from_claims(&self, claims: Value) -> Value {
        if matches!(
            self.credential_configuration.credential_format,
            CredentialFormats::DcSdJwt(_)
        ) {
            claims
        } else {
            json!({ "credentialSubject": claims })
        }
    }

    /// The grant types and transaction code constraints of an offer of the template.
    fn grants(&self) -> (Vec<GrantType>, Option<TxCodeConstraints>) {
        grants_of(&self.authorization)
    }
}

/// Derives an offer's grants and transaction-code constraints from the template authorization.
fn grants_of(authorization: &Authorization) -> (Vec<GrantType>, Option<TxCodeConstraints>) {
    let tx_code_constraints = authorization
        .pre_authorized
        .then(|| authorization.tx_code_constraints.clone())
        .flatten();
    let grant_types = vec![if authorization.pre_authorized {
        GrantType::PreAuthorizedCode
    } else {
        GrantType::AuthorizationCode
    }];
    (grant_types, tx_code_constraints)
}

/// What creating and offering a credential had done when it finished or stopped.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Issued {
    pub credential_id: Option<String>,
    pub offer_id: Option<String>,
    /// The `openid-credential-offer://…` string a wallet consumes.
    pub credential_offer: Option<String>,
    /// Whether an email with the offer was requested.
    pub email_requested: Option<bool>,
}

/// The answer of `POST /v0/credentials`: the ID of the credential and its body, the data of an unsigned one or the
/// signed credential.
#[derive(Clone, Debug, PartialEq)]
pub struct CreatedCredential {
    pub credential_id: String,
    pub body: Value,
}

/// A row of a batch: the claims for one holder.
#[derive(Clone, Debug)]
pub struct BatchRow {
    pub claims: Value,
    pub recipient_email: Option<String>,
}

/// The outcome of one row of a batch, in the order of the request: what it created, and why it failed if it did.
#[derive(Debug)]
pub struct BatchOutcome {
    pub index: usize,
    pub issued: Issued,
    pub error: Option<IssueError>,
}

/// A validated row, ready to execute.
struct ValidatedRow {
    credential_id: CredentialId,
    offer_id: String,
    create_credential: CreateUnsignedCredential,
    delivery_options: Option<DeliveryOptions>,
    recipient_email: Option<String>,
}

/// A request for the reissuance of a credential.
#[derive(Clone, Debug)]
pub struct ReissueRequest {
    pub original_credential_id: String,
    pub credential_configuration_id: String,
    pub credential: Value,
    pub expires_at: Option<CredentialExpiry>,
    pub reason: Option<String>,
    pub trigger_type: Option<String>,
    pub triggered_by: Option<String>,
}

/// The answer of a reissuance.
#[derive(Clone, Debug, PartialEq)]
pub struct Reissued {
    pub reissuance_id: String,
    pub original_credential_id: String,
    pub new_credential_id: String,
    pub offer_id: String,
    pub credential_configuration_id: String,
    pub credential_offer: Option<String>,
}

/// Why the credential endpoint answered no credential.
#[derive(Debug, thiserror::Error)]
pub enum CredentialEndpointError {
    #[error(transparent)]
    AccessToken(#[from] AccessTokenValidationError),
    /// The key proofs carry no nonce, different ones, or one that was never generated or is redeemed.
    #[error("The nonce is invalid")]
    InvalidNonce,
    /// The server config has no event yet.
    #[error("The server metadata are not initialized")]
    NoServerMetadata,
    /// The offer has no credentials in time, or one of them does not exist.
    #[error("The offer has no credentials to issue")]
    NoCredentials,
    #[error(transparent)]
    Unauthorized(#[from] AuthorizationError),
    #[error(transparent)]
    Offer(OfferError),
    #[error(transparent)]
    Credential(CredentialError),
    #[error(transparent)]
    StatusList(StatusListError),
    #[error(transparent)]
    Store(#[from] StoreFailure),
}

impl From<IssueError> for CredentialEndpointError {
    fn from(error: IssueError) -> Self {
        match error {
            IssueError::Unauthorized(error) => Self::Unauthorized(error),
            IssueError::Credential(error) => Self::Credential(error),
            IssueError::Offer(error) => Self::Offer(error),
            IssueError::StatusList(error) => Self::StatusList(error),
            IssueError::Store(error) => Self::Store(error),
            _ => Self::NoCredentials,
        }
    }
}

/// Why the notification endpoint took no notification.
#[derive(Debug, thiserror::Error)]
pub enum NotificationEndpointError {
    #[error(transparent)]
    AccessToken(#[from] AccessTokenValidationError),
    #[error("The notification request is invalid")]
    InvalidNotificationRequest,
    #[error("The notification ID is unknown")]
    InvalidNotificationId,
    #[error(transparent)]
    Unauthorized(#[from] AuthorizationError),
    #[error(transparent)]
    Credential(CredentialError),
    #[error(transparent)]
    Store(#[from] StoreFailure),
}

/// The nonces of the key proofs of `credential_request`, each from the `nonce` claim of a JWT proof.
///
/// # Errors
///
/// If a proof is no JWT or its claims cannot be read ([`CredentialEndpointError::InvalidNonce`]), or one has no nonce.
pub fn nonces_of(credential_request: &CredentialRequest) -> Result<Vec<String>, CredentialEndpointError> {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

    let Some(proofs) = &credential_request.proofs else {
        return Ok(vec![]);
    };
    proofs
        .jwt
        .iter()
        .map(|jwt| {
            let parts: Vec<&str> = jwt.split('.').collect();
            if parts.len() != 3 {
                return Err(CredentialEndpointError::InvalidNonce);
            }
            let payload = URL_SAFE_NO_PAD
                .decode(parts[1])
                .map_err(|_| CredentialEndpointError::InvalidNonce)?;
            let claims: Value = serde_json::from_slice(&payload).map_err(|_| CredentialEndpointError::InvalidNonce)?;
            claims
                .get("nonce")
                .and_then(|nonce| nonce.as_str())
                .map(ToString::to_string)
                .ok_or(CredentialEndpointError::InvalidNonce)
        })
        .collect()
}

/// How the credential endpoint signs a credential of the offer.
enum Signing {
    /// Hand it out as it is.
    Keep,
    /// Sign it for the holder on the status-list entry it has.
    ExistingIndex(StatusListId, usize),
    /// Sign it for the holder on a new status-list entry.
    NewIndex,
}

impl Issuance {
    /// The server config, from the state of its subject, read with the caller's question as `get-server-config`.
    async fn server_config_for(&self, access: &Access) -> Result<ServerConfig, IssueError> {
        access
            .authorize_query(Some(subjects::SERVER_CONFIG_ID), "issuance.configurations.get")
            .await?;
        Ok(self.server_config().await?)
    }

    /// The templates of the library context as the caller of `access` reads them: each read asks the checker of
    /// `access` `library.templates.get` for the template first, as the routes asked the checker of the library's routes.
    fn templates_for<'a>(&'a self, access: &'a Access) -> AskedTemplates<'a> {
        AskedTemplates {
            access,
            templates: self.inner.templates.as_ref(),
        }
    }

    /// Loads the template and its credential configuration, rejecting templates that cannot issue.
    async fn resolve_template(&self, access: &Access, template_id: &str) -> Result<ResolvedTemplate, IssueError> {
        let template = published_template(&self.templates_for(access), access.caller(), template_id).await?;
        let (_, credential_configuration, authorization) = self
            .server_config_for(access)
            .await?
            .credential_configurations
            .get(template_id)
            .cloned()
            .ok_or_else(|| IssueError::NoCredentialConfiguration(template_id.to_string()))?;
        let signs_at_creation = self.inner.signing_at_creation.signs_at_creation(template_id).await;
        Ok(ResolvedTemplate {
            template,
            credential_configuration,
            authorization,
            signs_at_creation,
        })
    }

    /// The command that creates an unsigned credential of `template` with `credential`, checked against its schema
    /// and its expiry.
    fn unsigned_credential_command(
        &self,
        resolved: &ResolvedTemplate,
        credential_id: &CredentialId,
        credential: &Value,
        expires_at: Option<CredentialExpiry>,
    ) -> Result<CreateUnsignedCredential, IssueError> {
        if !credential.is_object() {
            return Err(InvalidRequest::CredentialNotObject.into());
        }
        validate_credential_against_template(credential, &resolved.template)?;
        let expires_at = template_credential_expiry(&resolved.template, expires_at, self.inner.services.now())?;
        Ok(CreateUnsignedCredential {
            credential_id: credential_id.clone(),
            template_id: Some(resolved.template.template_id.clone()),
            data: Data {
                raw: credential.clone(),
            },
            credential_configuration: Box::new(resolved.credential_configuration.clone()),
            expires_at,
            issuer_name: issuer_name(),
        })
    }

    /// A new credential ID of the ID source.
    fn new_credential_id(&self) -> Result<CredentialId, StoreFailure> {
        CredentialId::new(self.inner.services.new_id().to_string())
            .map_err(|error| StoreFailure::Unexpected(Box::new(error)))
    }

    async fn create_unsigned(
        &self,
        access: &Access,
        command: CreateUnsignedCredential,
    ) -> Result<Vec<StoredEvent>, IssueError> {
        access
            .authorize_command(command.credential_id.as_str(), CreateUnsignedCredential::OPERATION)
            .await?;
        Ok(self
            .inner
            .execute_with_detail(
                &self.inner.deciders.create_unsigned_credential,
                command,
                CredentialError::detail,
            )
            .await?)
    }

    /// Creates the offer `offer_id` for `template_id`, or, with `only_if_new`, writes nothing for one that exists.
    async fn create_offer_of(
        &self,
        access: &Access,
        offer_id: &str,
        template_ids: Vec<String>,
        grants: (Vec<GrantType>, Option<TxCodeConstraints>),
        delivery_options: Option<DeliveryOptions>,
        only_if_new: bool,
    ) -> Result<Vec<StoredEvent>, IssueError> {
        access
            .authorize_command(offer_id, CreateCredentialOffer::OPERATION)
            .await?;
        let (credential_issuer, credential_offer_uri, by_value) = {
            let config = config();
            (
                config.public_url.clone(),
                config.credential_offer_uri.clone(),
                config.credential_offer_by_value_enabled,
            )
        };
        let (grant_types, tx_code_constraints) = grants;
        let command = CreateCredentialOffer {
            offer_id: offer_id.to_string(),
            template_ids,
            grant_types,
            tx_code_constraints,
            delivery_options,
            credential_issuer,
            credential_offer_uri,
            by_value,
            only_if_new,
        };
        Ok(self
            .inner
            .execute_with_detail(
                &self.inner.deciders.create_credential_offer,
                command,
                OfferError::detail,
            )
            .await?)
    }

    /// Whether the offer `offer_id` exists, from the state of its subject, read with the caller's question
    /// `issuance.offers.get`, as the routes asked before they reused an offer.
    async fn offer_exists(&self, access: &Access, offer_id: &str) -> Result<bool, IssueError> {
        access.authorize_query(Some(offer_id), "issuance.offers.get").await?;
        let state: Offer = self.inner.load(&subjects::offer(offer_id)).await?;
        Ok(queries::offer(&state).is_some())
    }

    /// Creates the offer `offer_id`, which did not exist when it was read; of two creations at once, the one that
    /// loses the race writes nothing, as for an offer that existed.
    pub(crate) async fn create_offer_if_new(
        &self,
        access: &Access,
        offer_id: &str,
        template_ids: Vec<String>,
        grants: (Vec<GrantType>, Option<TxCodeConstraints>),
        delivery_options: Option<DeliveryOptions>,
    ) -> Result<Vec<StoredEvent>, IssueError> {
        match self
            .create_offer_of(access, offer_id, template_ids, grants, delivery_options, true)
            .await
        {
            Err(IssueError::Store(StoreFailure::Conflict)) => Ok(vec![]),
            written => written,
        }
    }

    /// Adds the credential to the offer; when another change of the offer was written at the same time (a conflict), it
    /// decides again on the offer as it is then, at most [`ADD_ATTEMPTS`] times.
    pub(crate) async fn add_credential_to_offer(
        &self,
        access: &Access,
        offer_id: &str,
        credential_id: &str,
        template_id: &str,
    ) -> Result<Vec<StoredEvent>, IssueError> {
        access.authorize_command(offer_id, AddCredentials::OPERATION).await?;
        let command = AddCredentials {
            offer_id: offer_id.to_string(),
            credential_ids: vec![credential_id.to_string()],
            template_ids: vec![template_id.to_string()],
            by_value: config().credential_offer_by_value_enabled,
        };
        let mut attempt = 1;
        loop {
            match self
                .inner
                .execute_with_detail(
                    &self.inner.deciders.add_credentials,
                    command.clone(),
                    OfferError::detail,
                )
                .await
            {
                Err(Failure::Store(StoreFailure::Conflict)) if attempt < ADD_ATTEMPTS => attempt += 1,
                written => return Ok(written?),
            }
        }
    }

    /// Signs an unsigned credential without holder binding on a new status-list entry, so it is issued without an
    /// offer being redeemed, as the instance, with the checker of `access`.
    async fn sign_at_creation(
        &self,
        access: &Access,
        credential_id: &CredentialId,
        deadline: tokio::time::Instant,
    ) -> Result<Vec<StoredEvent>, IssueError> {
        let internal = access.as_internal();
        let entry = self
            .allocate_index_until(&internal, deadline)
            .await
            .map_err(|failure| match failure {
                Failure::Unauthorized(error) => IssueError::IndexAllocationRefused(error),
                failure => failure.into(),
            })?;
        self.sign(&internal, credential_id, None, false, None, &entry).await
    }

    /// Signs `credential_id` on `entry`, for `subject_id` with the key of the first of `proofs`.
    async fn sign(
        &self,
        access: &Access,
        credential_id: &CredentialId,
        subject_id: Option<String>,
        overwrite: bool,
        proofs: Option<oid4vci::proofs::Proofs>,
        entry: &StatusListEntry,
    ) -> Result<Vec<StoredEvent>, IssueError> {
        access
            .authorize_command(credential_id.as_str(), SignCredential::OPERATION)
            .await?;
        let status_list_url = status_list_url(&entry.status_list_id)
            .map_err(|_| IssueError::Credential(CredentialError::BuildCredentialError("the status list URL".into())))?;
        let command = SignCredential {
            credential_id: credential_id.clone(),
            subject_id,
            overwrite,
            proofs,
            status_list_id: entry.status_list_id.to_string(),
            index: entry.index,
            status_list_url,
            did_method: get_preferred_did_method().to_string(),
            algorithm: get_preferred_signing_algorithm(),
        };
        Ok(self
            .inner
            .execute_with_detail(&self.inner.deciders.sign_credential, command, CredentialError::detail)
            .await?)
    }

    /// Waits for the `credentials` and `offers` read models to show `written`, until `deadline` at the latest.
    async fn wait_for_credentials_and_offers(&self, written: &[StoredEvent], deadline: tokio::time::Instant) {
        let (credentials, offers): (Vec<StoredEvent>, Vec<StoredEvent>) = written.iter().cloned().partition(|event| {
            event
                .subject()
                .starts_with(subjects::Aggregate::Credential.root().as_str())
        });
        if !credentials.is_empty() {
            read_your_writes(
                &self.inner.credentials.view,
                &self.inner.credentials_run,
                &credentials,
                deadline,
                "credentials",
            )
            .await;
        }
        let offers: Vec<StoredEvent> = offers
            .into_iter()
            .filter(|event| event.subject().starts_with(subjects::Aggregate::Offer.root().as_str()))
            .collect();
        if !offers.is_empty() {
            read_your_writes(
                &self.inner.offers.view,
                &self.inner.offers_run,
                &offers,
                deadline,
                "offers",
            )
            .await;
        }
    }

    /// `POST /v0/credentials`: creates a credential of a published template under a new ID, unsigned with claims that
    /// satisfy the template's schema or signed by the API client in the format of the template's configuration; signs
    /// an unsigned one at creation if the template asks for it; creates the offer `offer_id` unless it exists, and adds
    /// the credential to it. Answers with the credential's ID and body.
    ///
    /// # Errors
    ///
    /// If the caller may not, the request or the template is refused, a command is refused, or the store fails; what
    /// was written before stays (`model/issuance/FINDINGS.md`, section 8).
    pub async fn create_credential(
        &self,
        access: &Access,
        template_id: &str,
        offer_id: &str,
        credential: NewCredential,
    ) -> Result<CreatedCredential, IssueError> {
        let deadline = deadline();
        let resolved = self.resolve_template(access, template_id).await?;
        let credential_id = self.new_credential_id()?;
        let mut all_written = vec![];

        let (created, is_signed) = match credential {
            NewCredential::Unsigned { credential, expires_at } => {
                let command = self.unsigned_credential_command(&resolved, &credential_id, &credential, expires_at)?;
                (self.create_unsigned(access, command).await?, false)
            }
            NewCredential::Signed { credential } => {
                let Some(signed_credential) = credential.as_str() else {
                    return Err(InvalidRequest::CredentialNotString.into());
                };
                validate_signed_credential_format(signed_credential, &resolved.credential_configuration)?;
                access
                    .authorize_command(credential_id.as_str(), CreateSignedCredential::OPERATION)
                    .await?;
                let command = CreateSignedCredential {
                    credential_id: credential_id.clone(),
                    template_id: Some(resolved.template.template_id.clone()),
                    signed_credential: credential.clone(),
                };
                let written = self
                    .inner
                    .execute_with_detail(
                        &self.inner.deciders.create_signed_credential,
                        command,
                        CredentialError::detail,
                    )
                    .await?;
                (written, true)
            }
        };
        let body = if is_signed {
            written::<SignedCredentialCreated>(&created, "signed credential")?.signed_credential
        } else {
            written::<UnsignedCredentialCreated>(&created, "credential")?.data.raw
        };
        all_written.extend(created);

        if !is_signed && resolved.signs_at_creation {
            all_written.extend(self.sign_at_creation(access, &credential_id, deadline).await?);
        }
        if !self.offer_exists(access, offer_id).await? {
            all_written.extend(
                self.create_offer_if_new(
                    access,
                    offer_id,
                    vec![resolved.template.template_id.clone()],
                    resolved.grants(),
                    None,
                )
                .await?,
            );
        }
        all_written.extend(
            self.add_credential_to_offer(access, offer_id, credential_id.as_str(), &resolved.template.template_id)
                .await?,
        );
        self.wait_for_credentials_and_offers(&all_written, deadline).await;
        Ok(CreatedCredential {
            credential_id: credential_id.to_string(),
            body,
        })
    }

    /// Validates the rows of a batch: rejects an empty or too large batch and a template that cannot issue; checks
    /// each row, wrapping its claims as the format of the template expects. The rows that fail are outcomes already.
    async fn validate_batch(
        &self,
        access: &Access,
        template_id: &str,
        expires_at: Option<&CredentialExpiry>,
        rows: Vec<BatchRow>,
    ) -> Result<(Vec<(usize, ValidatedRow)>, Vec<BatchOutcome>, ResolvedTemplate), IssueError> {
        if rows.is_empty() {
            return Err(InvalidRequest::EmptyBatch.into());
        }
        if rows.len() > MAX_BATCH_SIZE {
            return Err(InvalidRequest::BatchTooLarge(rows.len()).into());
        }
        let resolved = self.resolve_template(access, template_id).await?;
        let mut validated = Vec::with_capacity(rows.len());
        let mut outcomes = Vec::new();
        for (index, row) in rows.into_iter().enumerate() {
            match self.validate_row(&resolved, row, expires_at) {
                Ok(row) => validated.push((index, row)),
                Err(error) => outcomes.push(BatchOutcome {
                    index,
                    issued: Issued::default(),
                    error: Some(error),
                }),
            }
        }
        Ok((validated, outcomes, resolved))
    }

    fn validate_row(
        &self,
        resolved: &ResolvedTemplate,
        row: BatchRow,
        expires_at: Option<&CredentialExpiry>,
    ) -> Result<ValidatedRow, IssueError> {
        if !row.claims.is_object() {
            return Err(InvalidRequest::ClaimsNotObject.into());
        }
        let credential_id = self.new_credential_id()?;
        let offer_id = self.inner.services.new_id().to_string();
        let credential = resolved.credential_from_claims(row.claims);
        let create_credential =
            self.unsigned_credential_command(resolved, &credential_id, &credential, expires_at.cloned())?;
        // A blank address means "no email", so a CSV with an empty cell does not fail the row.
        let recipient_email = row
            .recipient_email
            .as_deref()
            .map(str::trim)
            .filter(|recipient_email| !recipient_email.is_empty())
            .map(str::to_owned);
        Ok(ValidatedRow {
            credential_id,
            offer_id,
            create_credential,
            delivery_options: recipient_email.clone().map(|recipient_email| DeliveryOptions {
                recipient_email: Some(recipient_email),
            }),
            recipient_email,
        })
    }

    /// Asks whether the caller may execute every command the rows would issue.
    async fn authorize_rows(&self, access: &Access, rows: &[(usize, ValidatedRow)]) -> Result<(), IssueError> {
        for (_, row) in rows {
            access
                .authorize_command(row.credential_id.as_str(), CreateUnsignedCredential::OPERATION)
                .await?;
            access
                .authorize_command(&row.offer_id, CreateCredentialOffer::OPERATION)
                .await?;
            access
                .authorize_command(&row.offer_id, AddCredentials::OPERATION)
                .await?;
            if row.recipient_email.is_some() {
                access
                    .authorize_command(&row.offer_id, SendCredentialOffer::OPERATION)
                    .await?;
            }
        }
        Ok(())
    }

    /// `POST /v0/verify-credentials-batch`: checks every row as [`Issuance::create_credentials_batch`] would, and
    /// whether the caller may execute every command, without writing anything. Answers the rows that fail.
    ///
    /// # Errors
    ///
    /// If the batch or the template is refused, or the caller may not execute a command of a valid row.
    pub async fn verify_credentials_batch(
        &self,
        access: &Access,
        template_id: &str,
        expires_at: Option<&CredentialExpiry>,
        rows: Vec<BatchRow>,
    ) -> Result<Vec<BatchOutcome>, IssueError> {
        let (validated, mut outcomes, _) = self.validate_batch(access, template_id, expires_at, rows).await?;
        self.authorize_rows(access, &validated).await?;
        outcomes.extend(validated.into_iter().map(|(index, _)| BatchOutcome {
            index,
            issued: Issued::default(),
            error: None,
        }));
        outcomes.sort_by_key(|outcome| outcome.index);
        Ok(outcomes)
    }

    /// `POST /v0/create-credentials-batch`: one credential and one offer under new IDs per row, in the order of the
    /// request; a row that fails holds back no other, and reports what it created. A row with an email has the offer
    /// sent to it.
    ///
    /// # Errors
    ///
    /// If the batch or the template is refused, or the caller may not execute a command of a valid row.
    pub async fn create_credentials_batch(
        &self,
        access: &Access,
        template_id: &str,
        expires_at: Option<&CredentialExpiry>,
        rows: Vec<BatchRow>,
    ) -> Result<Vec<BatchOutcome>, IssueError> {
        let deadline = deadline();
        let (validated, mut outcomes, resolved) = self.validate_batch(access, template_id, expires_at, rows).await?;
        self.authorize_rows(access, &validated).await?;
        let mut all_written = vec![];
        for (index, row) in validated {
            let mut issued = Issued::default();
            let result = self
                .execute_row(access, &resolved, row, &mut issued, &mut all_written, deadline)
                .await;
            outcomes.push(BatchOutcome {
                index,
                issued,
                error: result.err(),
            });
        }
        outcomes.sort_by_key(|outcome| outcome.index);
        self.wait_for_credentials_and_offers(&all_written, deadline).await;
        Ok(outcomes)
    }

    async fn execute_row(
        &self,
        access: &Access,
        resolved: &ResolvedTemplate,
        row: ValidatedRow,
        issued: &mut Issued,
        all_written: &mut Vec<StoredEvent>,
        deadline: tokio::time::Instant,
    ) -> Result<(), IssueError> {
        let ValidatedRow {
            credential_id,
            offer_id,
            create_credential,
            delivery_options,
            recipient_email,
        } = row;
        all_written.extend(self.create_unsigned(access, create_credential).await?);
        issued.credential_id = Some(credential_id.to_string());
        if resolved.signs_at_creation {
            all_written.extend(self.sign_at_creation(access, &credential_id, deadline).await?);
        }
        let mut offer_written = self
            .create_offer_of(
                access,
                &offer_id,
                vec![resolved.template.template_id.clone()],
                resolved.grants(),
                delivery_options,
                false,
            )
            .await?;
        issued.offer_id = Some(offer_id.clone());
        offer_written.extend(
            self.add_credential_to_offer(
                access,
                &offer_id,
                credential_id.as_str(),
                &resolved.template.template_id,
            )
            .await?,
        );
        issued.credential_offer = credential_offer_string(&offer_written, None);
        all_written.extend(offer_written);
        issued.email_requested = Some(false);
        if let Some(recipient_email) = recipient_email {
            all_written.extend(
                self.send_offer_unwaited(access, &offer_id, DeliveryMethod::Email { recipient_email })
                    .await?,
            );
            issued.email_requested = Some(true);
        }
        Ok(())
    }

    /// `POST /v0/offers`: creates the offer `offer_id` for published templates, with the grant and the transaction code
    /// constraints of the first template, unless it exists; answers with its credential offer string, also for an
    /// offer that existed, unchanged.
    ///
    /// # Errors
    ///
    /// If the template IDs are missing, a template does not exist or is not published, the caller may not, a command is
    /// refused, or the store fails.
    pub async fn create_offer(
        &self,
        access: &Access,
        offer_id: &str,
        template_ids: Vec<String>,
        delivery_options: Option<DeliveryOptions>,
    ) -> Result<String, IssueError> {
        let deadline = deadline();
        if template_ids.is_empty() || template_ids.iter().any(String::is_empty) {
            return Err(InvalidRequest::MissingTemplateIds.into());
        }
        let mut first_authorization = None;
        for template_id in &template_ids {
            let template = self
                .templates_for(access)
                .template(access.caller(), template_id)
                .await
                .map_err(TemplateIssuanceError::Query)?
                .ok_or_else(|| InvalidRequest::OfferTemplateNotFound(template_id.clone()))?;
            if template.status != bc_library::values::Status::Published {
                return Err(InvalidRequest::OfferTemplateNotPublished(template_id.clone()).into());
            }
            first_authorization.get_or_insert(template.holder_authorization);
        }
        let authorization = first_authorization.unwrap_or_default();
        let written = if self.offer_exists(access, offer_id).await? {
            vec![]
        } else {
            self.create_offer_if_new(
                access,
                offer_id,
                template_ids,
                grants_of(&authorization),
                delivery_options,
            )
            .await?
        };
        // The answer is the offer, which the route read for the caller before.
        access.authorize_query(Some(offer_id), "issuance.offers.get").await?;
        let credential_offer = if let Some(credential_offer) = credential_offer_string(&written, None) {
            credential_offer
        } else {
            let state: Offer = self.inner.load(&subjects::offer(offer_id)).await?;
            state
                .form_url_encoded_credential_offer
                .ok_or_else(|| not_written("credential offer string"))?
        };
        self.wait_for_credentials_and_offers(&written, deadline).await;
        Ok(credential_offer)
    }

    async fn send_offer_unwaited(
        &self,
        access: &Access,
        offer_id: &str,
        delivery_method: DeliveryMethod,
    ) -> Result<Vec<StoredEvent>, IssueError> {
        access
            .authorize_command(offer_id, SendCredentialOffer::OPERATION)
            .await?;
        let command = SendCredentialOffer {
            offer_id: offer_id.to_string(),
            delivery_method,
            public_url: config().public_url.clone(),
        };
        Ok(self
            .inner
            .execute_with_detail(&self.inner.deciders.send_credential_offer, command, OfferError::detail)
            .await?)
    }

    /// `POST /v0/offers/send-offer-to-organization` and `POST /v0/offers/send-offer-to-individual`: sends the offer to a
    /// wallet's URL, or records a request to email it.
    ///
    /// # Errors
    ///
    /// If the caller may not, the offer does not exist or cannot be delivered, or the store fails.
    pub async fn send_offer(
        &self,
        access: &Access,
        offer_id: &str,
        delivery_method: DeliveryMethod,
    ) -> Result<(), IssueError> {
        let deadline = deadline();
        let written = self.send_offer_unwaited(access, offer_id, delivery_method).await?;
        self.wait_for_credentials_and_offers(&written, deadline).await;
        Ok(())
    }

    /// `PATCH /v0/credentials/<credential_id>`: sets the status of the credential on its status list entry, the list
    /// first and then the credential, so that a failure between them leaves the status a verifier sees changed and the
    /// credential to be updated again (`model/issuance/FINDINGS.md`, section 8).
    ///
    /// # Errors
    ///
    /// If the status does not fit two bits, the caller may not, the credential does not exist ([`IssueError::NotFound`])
    /// or has no entry ([`CredentialError::NoStatusListEntry`]), a command is refused, or the store fails.
    pub async fn update_credential_status(
        &self,
        access: &Access,
        credential_id: &str,
        status: StatusType,
    ) -> Result<(), IssueError> {
        let deadline = deadline();
        if status.0 > 3 {
            return Err(InvalidRequest::UnsupportedCredentialStatus.into());
        }
        let credential = self
            .credential(access, credential_id)
            .await?
            .ok_or(IssueError::NotFound)?;
        let id = CredentialId::new(credential_id).map_err(|_| IssueError::NotFound)?;
        access
            .authorize_command(credential_id, UpdateCredentialStatus::OPERATION)
            .await?;
        let entry = credential.credential_status;
        let Some(status_list_id) = status_list_id_of(&entry.status_list_url) else {
            return Err(IssueError::Credential(CredentialError::NoStatusListEntry));
        };
        self.update_index(&access.as_internal(), &status_list_id, entry.index, status)
            .await?;
        let written = self
            .inner
            .execute_with_detail(
                &self.inner.deciders.update_credential_status,
                UpdateCredentialStatus {
                    credential_id: id,
                    credential_status: CredentialStatus { status, ..entry },
                },
                CredentialError::detail,
            )
            .await?;
        self.wait_for_credentials_and_offers(&written, deadline).await;
        Ok(())
    }

    /// `POST /v0/reissue-credential`: checks the original credential, issued, and the configuration, an SD-JWT one of
    /// the original's format, the template and the policy; records the reissuance, then creates the new credential and
    /// a new offer of it, under new IDs.
    ///
    /// # Errors
    ///
    /// If the caller may not, a check fails, the policy refuses, a command is refused, or the store fails; what was
    /// written before stays.
    #[allow(clippy::too_many_lines, reason = "the steps of the reissuance in their order")]
    pub async fn reissue_credential(&self, access: &Access, request: ReissueRequest) -> Result<Reissued, IssueError> {
        let deadline = deadline();
        let original = self
            .credential(access, &request.original_credential_id)
            .await?
            .ok_or(IssueError::NotFound)?;
        let (_, credential_configuration, authorization) = self
            .server_config_for(access)
            .await?
            .credential_configurations
            .get(&request.credential_configuration_id)
            .cloned()
            .ok_or_else(|| IssueError::NoCredentialConfiguration(request.credential_configuration_id.clone()))?;
        match &credential_configuration.credential_format {
            CredentialFormats::DcSdJwt(_) | CredentialFormats::VcSdJwt(_) => {}
            other => return Err(InvalidRequest::ReissuanceFormatNotSupported(json!(other)).into()),
        }
        if !request.credential.is_object() {
            return Err(InvalidRequest::ReissuancePayloadNotObject.into());
        }
        if original.status != crate::credential::Status::Issued {
            return Err(InvalidRequest::OriginalCredentialNotIssued.into());
        }
        if original.credential_configuration.credential_format != credential_configuration.credential_format {
            return Err(InvalidRequest::CredentialConfigurationMismatch.into());
        }
        let template = published_template(
            &self.templates_for(access),
            access.caller(),
            &request.credential_configuration_id,
        )
        .await?;
        validate_credential_against_template(&request.credential, &template)?;
        let expires_at = template_credential_expiry(&template, request.expires_at, self.inner.services.now())?;
        self.inner
            .reissuance_policy
            .authorize(&ReissuancePolicyRequest {
                original_credential_id: request.original_credential_id.clone(),
                credential_configuration_id: request.credential_configuration_id.clone(),
                triggered_by: request.triggered_by.clone(),
                trigger_type: request.trigger_type.clone(),
            })
            .await?;

        let new_credential_id = self.new_credential_id()?;
        let offer_id = self.inner.services.new_id().to_string();
        // Persist the audit relation before exposing a replacement through an offer.
        // These aggregates are not transactional: later failures may leave an incomplete relation.
        let reissuance = self
            .create_reissuance_until(
                access,
                NewReissuance {
                    original_credential_id: original.credential_id.clone(),
                    new_credential_id: new_credential_id.to_string(),
                    offer_id: offer_id.clone(),
                    credential_configuration_id: request.credential_configuration_id.clone(),
                    reason: request.reason,
                    trigger_type: request.trigger_type,
                    triggered_by: request.triggered_by,
                },
                deadline,
            )
            .await?;
        let create_credential = CreateUnsignedCredential {
            credential_id: new_credential_id.clone(),
            template_id: Some(request.credential_configuration_id.clone()),
            data: Data {
                raw: request.credential,
            },
            credential_configuration: Box::new(credential_configuration),
            expires_at,
            issuer_name: issuer_name(),
        };
        let mut all_written = self.create_unsigned(access, create_credential).await?;
        if self
            .inner
            .signing_at_creation
            .signs_at_creation(&request.credential_configuration_id)
            .await
        {
            all_written.extend(self.sign_at_creation(access, &new_credential_id, deadline).await?);
        }
        let mut offer_written = self
            .create_offer_of(
                access,
                &offer_id,
                vec![request.credential_configuration_id.clone()],
                grants_of(&authorization),
                None,
                false,
            )
            .await?;
        offer_written.extend(
            self.add_credential_to_offer(
                access,
                &offer_id,
                new_credential_id.as_str(),
                &request.credential_configuration_id,
            )
            .await?,
        );
        let credential_offer = credential_offer_string(&offer_written, None);
        all_written.extend(offer_written);
        // The answer holds the new offer's credential offer string, which the service read for the caller before.
        access.authorize_query(Some(&offer_id), "issuance.offers.get").await?;
        self.wait_for_credentials_and_offers(&all_written, deadline).await;
        Ok(Reissued {
            reissuance_id: reissuance.id,
            original_credential_id: request.original_credential_id,
            new_credential_id: new_credential_id.to_string(),
            offer_id,
            credential_configuration_id: request.credential_configuration_id,
            credential_offer,
        })
    }

    /// `POST /v0/create-public-offer`: makes the offer `offer_id`, which must exist, a public offer for `template_id`,
    /// whose schema must fix every leaf with `const`, unless it is one and not deleted.
    ///
    /// # Errors
    ///
    /// If the caller may not, the offer does not exist ([`IssueError::NotFound`]), the template cannot be read or does
    /// not exist, or is not eligible, the public offer exists, or the store fails.
    pub async fn create_public_offer(
        &self,
        access: &Access,
        offer_id: &str,
        template_id: &str,
    ) -> Result<(), IssueError> {
        if self.offer(access, offer_id).await?.is_none() {
            return Err(IssueError::NotFound);
        }
        let template = self
            .templates_for(access)
            .template(access.caller(), template_id)
            .await
            .ok()
            .flatten()
            .ok_or(InvalidRequest::PublicOfferTemplateNotFound)?;
        if !schema_has_only_consts(template.schema.as_ref().as_ref()) {
            return Err(InvalidRequest::PublicOfferTemplateNotEligible.into());
        }
        Ok(self.record_public_offer(access, offer_id, template_id).await?)
    }

    /// The ID of the last event of `subject`, if it has any.
    async fn last_event_id(&self, subject: &Subject) -> Result<Option<String>, StoreFailure> {
        use architecturekit::{Order, ReadOptions, Subjects};

        let subjects = Subjects::exact(subject.clone());
        let options = ReadOptions {
            order: Order::NewestFirst,
            ..ReadOptions::default()
        };
        let events = self.inner.store.read(&subjects, &options).await.map_err(read_failure)?;
        let mut events = std::pin::pin!(events);
        match events.next().await {
            Some(Ok(event)) => Ok(Some(event.id().to_string())),
            Some(Err(error)) => Err(read_failure(error)),
            None => Ok(None),
        }
    }

    /// The offer `offer_id` once it has credentials: its state if it has them, or else the state after the next event
    /// of its subject that gives it some, observed in the database from the last event before the state was read; until
    /// `timeout`, then [`CredentialEndpointError::NoCredentials`]. No read model is read.
    async fn offer_with_credentials(
        &self,
        offer_id: &str,
        timeout: Duration,
    ) -> Result<Offer, CredentialEndpointError> {
        use architecturekit::eventsourcingdb::request_options::{Bound, BoundType, ObserveEventsOptions};

        let until = tokio::time::Instant::now() + timeout;
        let subject = subjects::offer(offer_id);
        let last = self.last_event_id(&subject).await?;
        self.inner
            .services
            .observation_point(ObservationPoint::LastEventRead)
            .await;
        let offer: Offer = self.inner.load(&subject).await?;
        if !offer.credential_ids.is_empty() {
            return Ok(offer);
        }
        self.inner
            .services
            .observation_point(ObservationPoint::OfferLoaded)
            .await;
        let options = ObserveEventsOptions {
            from_latest_event: None,
            lower_bound: last.as_deref().map(|id| Bound {
                bound_type: BoundType::Exclusive,
                id,
            }),
            recursive: false,
        };
        let observed =
            tokio::time::timeout_at(until, self.inner.client.observe_events(subject.as_str(), Some(options)))
                .await
                .map_err(|_| CredentialEndpointError::NoCredentials)?
                .map_err(|error| StoreFailure::Unexpected(Box::new(error)))?;
        let mut observed = std::pin::pin!(observed);
        loop {
            match tokio::time::timeout_at(until, observed.next()).await {
                Err(_) => {
                    debug!(
                        aggregate_id = eventsourcingdb::aggregate_id(subject.as_str()),
                        "Offer has no credentials in time"
                    );
                    return Err(CredentialEndpointError::NoCredentials);
                }
                Ok(Some(Ok(_))) => {
                    let offer: Offer = self.inner.load(&subject).await?;
                    if !offer.credential_ids.is_empty() {
                        return Ok(offer);
                    }
                }
                Ok(Some(Err(error))) => return Err(StoreFailure::Unexpected(Box::new(error)).into()),
                Ok(None) => return Err(StoreFailure::Unexpected("the observation ended".into()).into()),
            }
        }
    }

    /// `POST /openid4vci/credential`, with the checker of the routes in `access`, which the index allocation asks as
    /// the instance; the other commands ask as [`Access::public`]: checks the access token, whose `issuer_state` names the offer; redeems the nonce
    /// of the key proofs; verifies the credential request against the metadata of the server config and whether the
    /// offer is a public offer; waits for the offer's credentials (D2), up to `external_server_response_timeout_ms`;
    /// signs each for the holder, on the entry it has or a new one (a public offer's on a new one each time, one signed
    /// by the API client handed out as it is); and answers with the credential response it wrote.
    ///
    /// # Errors
    ///
    /// At the first step that fails; what each leaves behind, and what a retry of the wallet meets, is in
    /// `model/issuance/FINDINGS.md`, section 8.
    #[allow(
        clippy::too_many_lines,
        reason = "the steps of the credential endpoint in their order"
    )]
    pub async fn issue_credentials(
        &self,
        access: &Access,
        access_token: &str,
        credential_request: CredentialRequest,
    ) -> Result<CredentialResponse, CredentialEndpointError> {
        let public = Access::public();
        let claims = access_token::validate(&self.inner.issuer, access_token).await?;
        // The Access Token must contain the `issuer_state` claim, which is used to identify the `offer_id`.
        let offer_id = claims.issuer_state.ok_or(AccessTokenValidationError::InvalidToken)?;

        let nonces = nonces_of(&credential_request)?;
        let Some(nonce) = nonces.first() else {
            return Err(CredentialEndpointError::InvalidNonce);
        };
        // All the c_nonces within the proofs of a singular CredentialRequest should be the same.
        if nonces.iter().any(|other| other != nonce) {
            return Err(CredentialEndpointError::InvalidNonce);
        }
        match self.redeem_nonce(&public, nonce).await {
            Ok(()) => {}
            Err(Failure::Refused(NonceError::TooLarge | NonceError::NotGenerated | NonceError::AlreadyRedeemed)) => {
                return Err(CredentialEndpointError::InvalidNonce)
            }
            Err(Failure::Refused(NonceError::AlreadyGenerated)) => return Err(CredentialEndpointError::InvalidNonce),
            Err(Failure::Unauthorized(error)) => return Err(error.into()),
            Err(Failure::Store(error)) => return Err(error.into()),
        }

        let server_config = self.server_config().await?;
        if !server_config.exists {
            return Err(CredentialEndpointError::NoServerMetadata);
        }
        let public_offer: PublicOffer = self.inner.load(&subjects::public_offer(&offer_id)).await?;
        let is_public_offer = public_offer.offer_id.is_some();

        let proofs = credential_request.proofs.clone();
        let command = VerifyCredentialRequest {
            offer_id: offer_id.clone(),
            credential_issuer_metadata: Box::new(server_config.credential_issuer_metadata),
            authorization_server_metadata: Box::new(server_config.authorization_server_metadata),
            credential_request,
            is_public_offer,
        };
        public
            .authorize_command(&offer_id, VerifyCredentialRequest::OPERATION)
            .await?;
        let mut all_written = self
            .inner
            .execute_with_detail(
                &self.inner.deciders.verify_credential_request,
                command,
                OfferError::detail,
            )
            .await
            .map_err(|failure| match failure {
                Failure::Unauthorized(error) => CredentialEndpointError::Unauthorized(error),
                Failure::Refused(error) => CredentialEndpointError::Offer(error),
                Failure::Store(error) => CredentialEndpointError::Store(error),
            })?;
        let subject_id = written::<CredentialRequestVerified>(&all_written, "verified credential request")?.subject_id;

        let timeout = Duration::from_millis(config().external_server_response_timeout_ms);
        // TODO: replace this polling solution with a call to the `TxChannelRegistry` as described here: https://github.com/impierce/ssi-agent/issues/75
        let offer = self.offer_with_credentials(&offer_id, timeout).await?;
        // The wait for the credentials may take longer than the read-your-writes deadline: that starts after it.
        let deadline = deadline();

        // A Credential signed at creation is signed again for the holder, keeping its status-list entry. The credentials of a
        // Public Offer are shared by all its holders: each one gets them signed for itself, with an index of its own. A
        // self-signed Credential has no status-list entry and is handed out as it is.
        let mut signed_credentials = vec![];
        for credential_id in &offer.credential_ids {
            let id = CredentialId::new(credential_id.clone()).map_err(|_| CredentialEndpointError::NoCredentials)?;
            let credential: Credential = self.inner.load(&subjects::credential(&id)).await?;
            if !credential.created {
                return Err(CredentialEndpointError::NoCredentials);
            }
            let signing = match &credential.signed {
                Some(_) if !is_public_offer => {
                    if credential.credential_status.status_list_url.is_empty() {
                        Signing::Keep
                    } else {
                        let status_list_id = status_list_id_of(&credential.credential_status.status_list_url)
                            .and_then(|id| StatusListId::new(id).ok())
                            .ok_or(CredentialEndpointError::NoCredentials)?;
                        Signing::ExistingIndex(status_list_id, credential.credential_status.index)
                    }
                }
                _ => Signing::NewIndex,
            };
            let entry = match signing {
                Signing::Keep => None,
                Signing::ExistingIndex(status_list_id, index) => Some(StatusListEntry { status_list_id, index }),
                Signing::NewIndex => {
                    // Find a status list which is not full
                    // TODO: this contains quite some domain logic and should actually be moved there.
                    Some(
                        self.allocate_index_until(&access.as_internal(), deadline)
                            .await
                            .map_err(|failure| match failure {
                                Failure::Unauthorized(error) => CredentialEndpointError::Unauthorized(error),
                                Failure::Refused(error) => CredentialEndpointError::StatusList(error),
                                Failure::Store(error) => CredentialEndpointError::Store(error),
                            })?,
                    )
                }
            };
            let signed_credential = match entry {
                None => credential.signed.clone().unwrap_or_default(),
                Some(entry) => {
                    let written_now = self
                        .sign(&public, &id, subject_id.clone(), true, proofs.clone(), &entry)
                        .await?;
                    let signed = written::<CredentialSigned>(&written_now, "signed credential")?.signed_credential;
                    all_written.extend(written_now);
                    signed
                }
            };
            signed_credentials.push((signed_credential, credential.notification_id.clone()));
        }

        public
            .authorize_command(&offer_id, CreateCredentialResponse::OPERATION)
            .await?;
        let written_now = self
            .inner
            .execute_with_detail(
                &self.inner.deciders.create_credential_response,
                CreateCredentialResponse {
                    offer_id: offer_id.clone(),
                    signed_credentials,
                },
                OfferError::detail,
            )
            .await
            .map_err(|failure| match failure {
                Failure::Unauthorized(error) => CredentialEndpointError::Unauthorized(error),
                Failure::Refused(error) => CredentialEndpointError::Offer(error),
                Failure::Store(error) => CredentialEndpointError::Store(error),
            })?;
        let response = written::<CredentialResponseCreated>(&written_now, "credential response")?.credential_response;
        all_written.extend(written_now);
        self.wait_for_credentials_and_offers(&all_written, deadline).await;
        Ok(response)
    }

    /// `POST /openid4vci/notification`: checks the access token, reads the notification request, finds the credential of
    /// its notification ID in the `credentials` read model and records the notification there.
    ///
    /// # Errors
    ///
    /// If the token is not accepted, the request is no notification request, no credential has the notification ID,
    /// the credential refuses it, or the store fails.
    pub async fn notify(&self, access_token: &str, request: Value) -> Result<(), NotificationEndpointError> {
        let deadline = deadline();
        let _claims = access_token::validate(&self.inner.issuer, access_token).await?;
        let notification: NotificationRequest =
            serde_json::from_value(request).map_err(|_| NotificationEndpointError::InvalidNotificationRequest)?;
        debug!(
            notification_id = %notification.notification_id,
            event = ?notification.event,
            request = agent_shared::sensitive_logging::sensitive_debug(&notification),
            "Received notification"
        );
        let credential_id =
            queries::credential_of_notification(&self.inner.credentials.view, &notification.notification_id)
                .await
                .and_then(|id| CredentialId::new(id).ok())
                .ok_or(NotificationEndpointError::InvalidNotificationId)?;
        let public = Access::public();
        public
            .authorize_command(credential_id.as_str(), AddNotification::OPERATION)
            .await?;
        let written = self
            .inner
            .execute_with_detail(
                &self.inner.deciders.add_notification,
                AddNotification {
                    credential_id,
                    notification,
                },
                CredentialError::detail,
            )
            .await
            .map_err(|failure| match failure {
                Failure::Unauthorized(error) => NotificationEndpointError::Unauthorized(error),
                Failure::Refused(error) => NotificationEndpointError::Credential(error),
                Failure::Store(error) => NotificationEndpointError::Store(error),
            })?;
        self.wait_for_credentials_and_offers(&written, deadline).await;
        Ok(())
    }
}

/// The issuer's name of the configuration: the name of its first display entry.
fn issuer_name() -> Option<String> {
    config().display.first().map(|display| display.name.clone())
}

/// Checks that a signed credential is of the format of the template's configuration.
fn validate_signed_credential_format(
    signed_credential: &str,
    credential_configuration: &CredentialConfigurationsSupportedObject,
) -> Result<(), IssueError> {
    let actual = detect_signed_credential_format(signed_credential)
        .map_err(|error| InvalidRequest::SignedCredentialFormatUndetected(error.to_string()))?;
    let expected = match &credential_configuration.credential_format {
        CredentialFormats::JwtVcJson(_) => SignedCredentialFormat::JwtVcJson,
        CredentialFormats::VcSdJwt(_) => SignedCredentialFormat::VcSdJwt,
        CredentialFormats::DcSdJwt(_) => SignedCredentialFormat::DcSdJwt,
        _ => return Err(InvalidRequest::UnsupportedConfigurationFormat.into()),
    };
    if actual == expected {
        Ok(())
    } else {
        Err(InvalidRequest::SignedCredentialFormatMismatch {
            actual: actual.as_str().to_string(),
            expected: expected.as_str().to_string(),
        }
        .into())
    }
}

/// The templates of the library context read through [`AskedTemplates::templates`], each after the question
/// `library.templates.get` for its ID to the checker of [`AskedTemplates::access`].
struct AskedTemplates<'a> {
    access: &'a Access,
    templates: &'a dyn Templates,
}

#[async_trait::async_trait]
impl Templates for AskedTemplates<'_> {
    async fn template(&self, caller: Caller, template_id: &str) -> Result<Option<Template>, QueryHandlerError> {
        self.access
            .authorize_query(Some(template_id), "library.templates.get")
            .await
            .map_err(QueryHandlerError::Authorization)?;
        self.templates.template(caller, template_id).await
    }
}
