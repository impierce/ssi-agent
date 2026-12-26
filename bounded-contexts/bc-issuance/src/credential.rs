//! A credential of a template, from its creation, unsigned with the claims of the API client or signed by the API
//! client, to its signing for a holder and the changes of its status. Subject `/issuance/credential/{id}`, the UUID the
//! routes and the reissuance generate.
//!
//! A credential is created unsigned or signed, again too (the routes generate a new UUID each time, so it does not
//! happen); it is signed by the instance with the issuer's key on a status list entry, the issuer's key reached
//! through the secret manager inside the decision, since a missing issuer DID is refused before missing data; a
//! notification is added only to a credential that was created; its status changes only on the entry it has. Every
//! command declares "state as read".

use crate::error::CredentialError::{
    self, BuildCredentialError, InvalidCredentialDataError, InvalidCredentialPayloadError, NoSigningKeyForAlgorithm,
    NoStatusListEntry, NotFound, SigningError, TooLarge, UnsupportedCredentialFormat,
    UnsupportedPreferredSigningAlgorithm, UnsupportedSigningAlgorithmForFormat,
};
use crate::schemas::event;
use crate::services::Services;
use crate::subjects::{self, CredentialId};
use agent_secret_manager::signer::SubjectSigner;
use agent_secret_manager::subject::Subject as Issuer;
use agent_shared::config::SupportedDidMethod;
use agent_shared::serde_json_value_ext::SerdeJsonValueExt as _;
use agent_shared::signing_algorithms::credential_signing_algorithm_schema;
use architecturekit::{Command, Decider, Events, Precondition, State, Subject};
use bc_library::json_schema_validation::{CredentialType, JsonSchemaError};
use chrono::{DateTime, Utc};
use eventsourcingdb::EventSize;
use identity_kit::jose::{JwsAlgorithm, JwsError, JwsHeader, Signer as _};
use identity_kit::sd_jwt_vc::{
    Confirmation, SdJwtBuilder, SdJwtCredentialV2, SdJwtError, SdJwtVcBuilder, SdJwtVcClaims, SdJwtVcError,
};
use identity_kit::status_list::{StatusListRef, StatusListToken, StatusType};
use identity_kit::vc::Timestamp;
use jsonwebtoken::{Algorithm, Header};
use oid4vc_core::jwt;
use oid4vci::credential_format_profiles::ietf_sd_jwt_vc::dc_sd_jwt::{DcSdJwt, DcSdJwtParameters};
use oid4vci::credential_format_profiles::vc_jose_cose::vc_sd_jwt::{self, VcSdJwt, VcSdJwtParameters};
use oid4vci::credential_format_profiles::w3c_verifiable_credentials::jwt_vc_json::{
    CredentialDefinition, JwtVcJson, JwtVcJsonParameters,
};
use oid4vci::credential_format_profiles::{CredentialFormats, Parameters};
use oid4vci::credential_issuer::credential_configurations_supported::CredentialConfigurationsSupportedObject;
use oid4vci::notification_request::NotificationRequest;
use oid4vci::proofs::Proofs;
use oid4vci::VerifiableCredentialJwt;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use shared_kernel::authorization::CommandOperation;
use std::sync::Arc;
use url::Url;

// Whether the instance has signed a credential.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq, utoipa::ToSchema)]
pub enum Status {
    #[default]
    Pending,
    Issued,
}

// The claims of a credential, as they will be signed, under `raw`.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, utoipa::ToSchema)]
pub struct Data {
    pub raw: Value,
}

// When a credential expires: at a time, or never (`"never"`).
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, utoipa::ToSchema)]
#[serde(untagged)]
pub enum CredentialExpiry {
    Fixed(DateTime<Utc>),
    #[serde(with = "never_as_str")]
    Never,
}

mod never_as_str {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str("never")
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<(), D::Error>
    where
        D: Deserializer<'de>,
    {
        let text = String::deserialize(deserializer)?;
        if text == "never" {
            Ok(())
        } else {
            Err(serde::de::Error::custom("expected 'never'"))
        }
    }
}

// The status list entry of a credential and its status there; an empty URL before the instance signed it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, utoipa::ToSchema)]
pub struct CredentialStatus {
    pub index: usize,
    #[schema(schema_with = crate::openapi::status_type)]
    pub status: StatusType,
    pub status_list_url: String,
}

impl Default for CredentialStatus {
    fn default() -> Self {
        Self {
            index: 0,
            status: StatusType::VALID,
            status_list_url: String::new(),
        }
    }
}

// TODO: rename to `DataCredentialCreated`?
/// An unsigned credential was created from a template's configuration and claims.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct UnsignedCredentialCreated {
    pub credential_id: String,
    pub template_id: Option<String>,
    pub data: Data,
    pub notification_id: Option<String>,
    pub credential_configuration: Box<CredentialConfigurationsSupportedObject>,
    pub created_at: Option<DateTime<Utc>>,
    pub expires_at: Option<DateTime<Utc>>,
    /// The algorithm the credential is signed with, its template's. Absent: the preferred signing algorithm at the time
    /// it is signed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_algorithm: Option<JwsAlgorithm>,
}
event!(
    UnsignedCredentialCreated,
    "com.impierce.unicore.issuance.credential.unsigned-credential-created"
);

/// A credential signed by the API client was kept.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SignedCredentialCreated {
    pub credential_id: String,
    pub template_id: Option<String>,
    pub signed_credential: Value,
    pub notification_id: Option<String>,
}
event!(
    SignedCredentialCreated,
    "com.impierce.unicore.issuance.credential.signed-credential-created"
);

/// A credential was signed by the instance on a status list entry. `status` is always `Issued`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CredentialSigned {
    pub credential_id: String,
    pub signed_credential: Value,
    pub credential_status: CredentialStatus,
    pub status: Status,
}
event!(CredentialSigned, "com.impierce.unicore.issuance.credential.signed");

/// A wallet notified the outcome of the issuance of a credential.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NotificationReceived {
    pub credential_id: String,
    pub notification: NotificationRequest,
}
event!(
    NotificationReceived,
    "com.impierce.unicore.issuance.credential.notification-received"
);

/// The status of a credential on its status list entry was changed.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CredentialStatusUpdated {
    pub credential_id: String,
    pub credential_status: CredentialStatus,
}
event!(
    CredentialStatusUpdated,
    "com.impierce.unicore.issuance.credential.status-updated"
);

#[derive(Clone, Debug, PartialEq, Events)]
#[allow(
    clippy::large_enum_variant,
    reason = "the event types are written by name, as the other contexts write theirs"
)]
pub enum CredentialEvent {
    UnsignedCredentialCreated(UnsignedCredentialCreated),
    SignedCredentialCreated(SignedCredentialCreated),
    Signed(CredentialSigned),
    NotificationReceived(NotificationReceived),
    StatusUpdated(CredentialStatusUpdated),
}

impl CredentialEvent {
    /// The ID of the credential the event is about.
    #[must_use]
    pub fn credential_id(&self) -> &str {
        match self {
            Self::UnsignedCredentialCreated(UnsignedCredentialCreated { credential_id, .. })
            | Self::SignedCredentialCreated(SignedCredentialCreated { credential_id, .. })
            | Self::Signed(CredentialSigned { credential_id, .. })
            | Self::NotificationReceived(NotificationReceived { credential_id, .. })
            | Self::StatusUpdated(CredentialStatusUpdated { credential_id, .. }) => credential_id,
        }
    }
}

// Plain comments on the types the routes answer: their `OpenAPI` schemas carry no description, as before.
// A credential as its events say, which is also what `get-credential` answers and the `credentials` read model keeps,
// in the shape the routes answered before.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, utoipa::ToSchema)]
pub struct Credential {
    #[serde(rename = "id")]
    pub credential_id: String,
    pub template_id: Option<String>,
    pub notification_id: Option<String>,
    pub data: Option<Data>,
    #[schema(schema_with = crate::openapi::credential_configurations_supported)]
    pub credential_configuration: CredentialConfigurationsSupportedObject,
    pub signed: Option<Value>,
    #[schema(inline)]
    pub status: Status,
    #[schema(schema_with = crate::openapi::holder_notifications)]
    pub holder_notifications: Vec<NotificationRequest>,
    pub credential_status: CredentialStatus,
    #[schema(value_type = Option<String>)]
    pub created_at: Option<DateTime<Utc>>,
    #[schema(value_type = Option<String>)]
    pub expires_at: Option<DateTime<Utc>>,
    /// The algorithm the credential is signed with, its template's. Absent: the preferred signing algorithm at the time
    /// it is signed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(schema_with = credential_signing_algorithm_schema)]
    pub signing_algorithm: Option<JwsAlgorithm>,
    /// Whether the credential was created, unsigned or signed.
    #[serde(skip)]
    #[schema(ignore)]
    pub created: bool,
}

impl State for Credential {
    type Event = CredentialEvent;

    fn evolve(mut self, event: &CredentialEvent) -> Self {
        match event {
            CredentialEvent::UnsignedCredentialCreated(created) => {
                self.credential_id.clone_from(&created.credential_id);
                self.template_id.clone_from(&created.template_id);
                self.data = Some(created.data.clone());
                self.credential_configuration = (*created.credential_configuration).clone();
                self.notification_id.clone_from(&created.notification_id);
                self.created_at = created.created_at;
                self.expires_at = created.expires_at;
                self.signing_algorithm = created.signing_algorithm;
                self.created = true;
            }
            CredentialEvent::SignedCredentialCreated(created) => {
                self.credential_id.clone_from(&created.credential_id);
                self.template_id.clone_from(&created.template_id);
                self.signed = Some(created.signed_credential.clone());
                self.notification_id.clone_from(&created.notification_id);
                self.created = true;
            }
            CredentialEvent::Signed(signed) => {
                self.credential_id.clone_from(&signed.credential_id);
                self.signed = Some(signed.signed_credential.clone());
                self.credential_status = signed.credential_status.clone();
                self.status = signed.status.clone();
            }
            CredentialEvent::NotificationReceived(received) => {
                self.credential_id.clone_from(&received.credential_id);
                self.holder_notifications.push(received.notification.clone());
            }
            CredentialEvent::StatusUpdated(updated) => {
                self.credential_id.clone_from(&updated.credential_id);
                self.credential_status = updated.credential_status.clone();
            }
        }
        self
    }
}

/// Creates a credential to be signed when a wallet redeems its offer. `issuer_name` is the name of the first display
/// entry of the configuration and `did_method` its preferred DID method, which the facade reads.
#[derive(Clone, Debug)]
pub struct CreateUnsignedCredential {
    pub credential_id: CredentialId,
    pub template_id: Option<String>,
    pub data: Data,
    pub credential_configuration: Box<CredentialConfigurationsSupportedObject>,
    pub expires_at: CredentialExpiry,
    pub issuer_name: Option<String>,
    /// The algorithm the credential is signed with, its template's; without one, the preferred signing algorithm at the
    /// time it is signed.
    pub signing_algorithm: Option<JwsAlgorithm>,
    pub did_method: SupportedDidMethod,
}

/// Keeps a credential the API client signed.
#[derive(Clone, Debug)]
pub struct CreateSignedCredential {
    pub credential_id: CredentialId,
    pub template_id: Option<String>,
    pub signed_credential: Value,
}

/// Signs a credential on a status list entry, for a holder or without holder binding. The status list URL, the DID
/// method and the preferred signing algorithm, which signs a credential without one of its own, are those of the
/// configuration, which the facade reads.
#[derive(Clone, Debug)]
pub struct SignCredential {
    pub credential_id: CredentialId,
    pub subject_id: Option<String>,
    /// Whether a signed credential is signed again.
    pub overwrite: bool,
    pub proofs: Option<Proofs>,
    pub status_list_id: String,
    pub index: usize,
    pub status_list_url: Url,
    pub did_method: SupportedDidMethod,
    pub preferred_algorithm: Algorithm,
}

/// Records a wallet's notification.
#[derive(Clone, Debug)]
pub struct AddNotification {
    pub credential_id: CredentialId,
    pub notification: NotificationRequest,
}

/// Changes the status of a credential on its entry.
#[derive(Clone, Debug)]
pub struct UpdateCredentialStatus {
    pub credential_id: CredentialId,
    pub credential_status: CredentialStatus,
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
                subjects::credential(&self.credential_id)
            }

            fn preconditions(&self) -> Vec<Precondition> {
                vec![Precondition::on_state_read()]
            }
        }
    };
}

command!(CreateUnsignedCredential, "issuance.credentials.unsigned.create");
command!(CreateSignedCredential, "issuance.credentials.signed.create");
command!(SignCredential, "issuance.credentials.sign");
command!(AddNotification, "issuance.credentials.notifications.add");
command!(UpdateCredentialStatus, "issuance.credentials.status.update");

/// The type of the deciders of a credential.
pub type CredentialDecider<C> = Decider<C, Credential, CredentialError>;

fn fitting(
    size: &EventSize,
    id: &CredentialId,
    events: Vec<CredentialEvent>,
) -> Result<Vec<CredentialEvent>, CredentialError> {
    if size.all_fit(&subjects::credential(id), &events) {
        Ok(events)
    } else {
        Err(TooLarge)
    }
}

/// Creates an unsigned credential with a random notification ID, at the time of the clock: the claims get what the
/// format and the type of the configuration ask for, and a W3C credential is checked against the schema of its type. A
/// signing algorithm the format can't be signed with, or `issuer` has no key for, is refused: the credential could only
/// fail once its offer is redeemed. Without one, the preferred algorithm signs, whose key is looked up on signing.
#[must_use]
pub fn create_unsigned_credential(
    size: EventSize,
    services: Services,
    issuer: Arc<Issuer>,
) -> CredentialDecider<CreateUnsignedCredential> {
    Decider::new(move |command: CreateUnsignedCredential, _credential: Credential| {
        let size = size.clone();
        let services = services.clone();
        let issuer = Arc::clone(&issuer);
        async move {
            services.decision_point().await;
            if let (Some(algorithm), CredentialFormats::JwtVcJson(_)) = (
                command.signing_algorithm,
                &command.credential_configuration.credential_format,
            ) {
                jwt_vc_json_algorithm(algorithm)?;
            }
            let notification_id = services.random_hex(32);
            let created_at = services.now();
            let expires_at = match command.expires_at {
                CredentialExpiry::Fixed(fixed) => Some(fixed),
                CredentialExpiry::Never => None,
            };
            let data = unsigned_data(
                command.data.raw,
                &command.credential_configuration,
                command.credential_id.as_str(),
                expires_at,
                command.issuer_name.as_deref(),
            )?;
            if let Some(algorithm) = command.signing_algorithm {
                signer_for(&issuer, command.did_method, algorithm).await?;
            }
            let events = vec![CredentialEvent::UnsignedCredentialCreated(UnsignedCredentialCreated {
                credential_id: command.credential_id.to_string(),
                template_id: command.template_id,
                data: Data { raw: data },
                notification_id: Some(notification_id),
                credential_configuration: command.credential_configuration,
                created_at: Some(created_at),
                expires_at,
                signing_algorithm: command.signing_algorithm,
            })];
            fitting(&size, &command.credential_id, events)
        }
    })
}

/// The claims of an unsigned credential of `credential_configuration`, as `create-unsigned-credential` records them.
///
/// # Errors
///
/// If the format is not supported, the type cannot be entered, or the claims of a W3C credential do not satisfy the
/// schema of its type, apart from what signing adds.
#[allow(
    clippy::match_same_arms,
    reason = "ported as it was: the formats have parameters of different types"
)]
pub fn unsigned_data(
    mut credential_data: Value,
    credential_configuration: &CredentialConfigurationsSupportedObject,
    credential_id: &str,
    expires_at: Option<DateTime<Utc>>,
    issuer_name: Option<&str>,
) -> Result<Value, CredentialError> {
    match &credential_configuration.credential_format {
        CredentialFormats::JwtVcJson(Parameters::<JwtVcJson> {
            parameters:
                JwtVcJsonParameters {
                    credential_definition: CredentialDefinition { type_, .. },
                    ..
                },
        }) => {
            // Set the type to the original credential configuration type. // TODO: More enforcement that the credential adheres to the credential_configuration which has been offered to the receiving party.
            credential_data
                .insert_at_path(&["type"], json!(type_))
                .ok_or(BuildCredentialError(
                    "Failed to enter the type into the credential".to_string(),
                ))?;

            build_unsigned_w3c_credential_data(
                type_,
                &mut credential_data,
                credential_configuration,
                credential_id,
                expires_at,
                issuer_name,
            )
        }
        CredentialFormats::DcSdJwt(Parameters::<DcSdJwt> {
            parameters: DcSdJwtParameters { vct },
        }) => {
            credential_data.insert_at_path(&["vct"], json!(vct));

            Ok(credential_data)
        }
        CredentialFormats::VcSdJwt(Parameters::<VcSdJwt> {
            parameters:
                VcSdJwtParameters {
                    credential_definition: vc_sd_jwt::CredentialDefinition { type_, .. },
                    ..
                },
        }) => {
            // Set the type to the original credential configuration type. // TODO: More enforcement that the credential adheres to the credential_configuration which has been offered to the receiving party.
            credential_data
                .insert_at_path(&["type"], json!(type_))
                .ok_or(BuildCredentialError(
                    "Failed to enter the type into the credential".to_string(),
                ))?;

            build_unsigned_w3c_credential_data(
                type_,
                &mut credential_data,
                credential_configuration,
                credential_id,
                expires_at,
                issuer_name,
            )
        }
        _ => Err(UnsupportedCredentialFormat(json!(
            credential_configuration.credential_format
        ))),
    }
}

/// Keeps a credential the API client signed, with a random notification ID.
#[must_use]
pub fn create_signed_credential(size: EventSize, services: Services) -> CredentialDecider<CreateSignedCredential> {
    Decider::new(move |command: CreateSignedCredential, _credential: Credential| {
        let size = size.clone();
        let services = services.clone();
        async move {
            services.decision_point().await;
            let events = vec![CredentialEvent::SignedCredentialCreated(SignedCredentialCreated {
                credential_id: command.credential_id.to_string(),
                template_id: command.template_id,
                signed_credential: command.signed_credential,
                notification_id: Some(services.random_hex(32)),
            })];
            fitting(&size, &command.credential_id, events)
        }
    })
}

/// Signs a credential with the key of `issuer` for the DID method of the command and the credential's algorithm, or the
/// preferred one of the command without, at the time of the clock, on the entry of the command: writes nothing for a
/// signed credential without `overwrite`; refuses, in this order, an issuer without key for the algorithm, a credential
/// without data or `id`, and data that cannot be built or signed. Signed again on the entry it has, the credential
/// keeps its status there.
#[must_use]
pub fn sign_credential(size: EventSize, services: Services, issuer: Arc<Issuer>) -> CredentialDecider<SignCredential> {
    Decider::new(move |command: SignCredential, credential: Credential| {
        let size = size.clone();
        let services = services.clone();
        let issuer = Arc::clone(&issuer);
        async move {
            services.decision_point().await;
            if credential.signed.is_some() && !command.overwrite {
                return Ok(vec![]);
            }
            let signed_credential = signed_credential(&command, &credential, &issuer, services.now()).await?;
            let status_list_url = command.status_list_url.to_string();

            // Signed again on the same status-list entry, the credential keeps the status it has there. The entry is
            // matched by list id, since the URL follows the configured base URL.
            let status = if credential.signed.is_some()
                && credential.credential_status.index == command.index
                && status_list_id_of(&credential.credential_status.status_list_url).as_deref()
                    == Some(command.status_list_id.as_str())
            {
                credential.credential_status.status
            } else {
                StatusType::VALID
            };
            let events = vec![CredentialEvent::Signed(CredentialSigned {
                credential_id: command.credential_id.to_string(),
                signed_credential,
                credential_status: CredentialStatus {
                    index: command.index,
                    status,
                    status_list_url,
                },
                status: Status::Issued,
            })];
            fitting(&size, &command.credential_id, events)
        }
    })
}

/// The signed credential of `credential` for `command`, issued at `now`.
#[allow(clippy::too_many_lines, reason = "ported as it was")]
async fn signed_credential(
    command: &SignCredential,
    credential: &Credential,
    issuer: &Arc<Issuer>,
    now: DateTime<Utc>,
) -> Result<Value, CredentialError> {
    // Create/collect claims needed for the signed (SD-)JWT
    // These claims will be used to populate the last part of the credential data as well, as specs dictate there should be no conflict between the jwt claims and credential data.
    let created_at = now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let iat = now.timestamp();

    let algorithm = match credential.signing_algorithm {
        Some(algorithm) => algorithm,
        None => JwsAlgorithm::try_from(command.preferred_algorithm)
            .map_err(|_| UnsupportedPreferredSigningAlgorithm(command.preferred_algorithm))?,
    };
    let signer = signer_for(issuer, command.did_method, algorithm).await?;

    // iss is set to the issuer DID
    let iss: Url = signer
        .method()
        .did()
        .as_str()
        .parse()
        .map_err(|error| BuildCredentialError(format!("The issuer DID is no URL: {error}")))?;

    // Status claim as per the IETF OAuth Token Status List specification.
    let status_list_url = &command.status_list_url;
    let index = command.index;
    let status_claim =
        identity_kit::status_list::Status::status_list(StatusListRef::new(status_list_url.to_string(), index as u64));

    // Use the credential root `id` as `jti`. DC SD-JWTs have no root `id`, so derive the same
    // `urn:uuid:` identifier that W3C credentials receive during unsigned credential creation.
    let jti: Url = match credential.data.as_ref().and_then(|data| data.raw.get("id")) {
        Some(id) => id.as_str().and_then(|id| Url::parse(id).ok()),
        None => match &credential.credential_configuration.credential_format {
            CredentialFormats::DcSdJwt(_) => uuid::Uuid::parse_str(command.credential_id.as_str())
                .ok()
                .and_then(|id| Url::parse(&format!("urn:uuid:{id}")).ok()),
            _ => None,
        },
    }
    .ok_or(InvalidCredentialDataError)?;

    let credential_data = credential.data.as_ref().ok_or(InvalidCredentialDataError)?.raw.clone();

    // TODO: can this holder binding also be used in JwtVcJson?
    // If proof is provided then set the holder_kid needs to be extracted to set the `cnf` claim.
    let holder_kid = command.proofs.as_ref().and_then(|proofs| {
        // TODO: Support batch credential issuance. See https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#name-batch-credential-issuance
        jsonwebtoken::decode_header(proofs.jwt.first()?)
            .ok()
            .and_then(|header| header.kid)
    });
    let subject_id = command.subject_id.clone();

    // Set the jwt claims through the specific builder and build the JWT which will be signed at the bottom of each match arm
    match &credential.credential_configuration.credential_format {
        CredentialFormats::JwtVcJson(_) => {
            let credential_data = build_signed_w3c_credential_data(
                credential_data,
                &created_at,
                iss.as_str(),
                subject_id.as_deref(),
                index,
                status_list_url.as_str(),
            )?;

            // TODO: Would it be more straightforward to add the JWT claims similarly to all our jwt formats?

            let mut vc_jwt_builder = VerifiableCredentialJwt::builder()
                .iss(iss.to_string())
                .iat(iat)
                .nbf(iat); // setting the `nbf` to `iat` makes the JWT immediately usable

            if let Some(subject_id) = subject_id {
                vc_jwt_builder = vc_jwt_builder.sub(subject_id);
            }

            let vc_jwt_builder = if let Some(exp) = credential.expires_at {
                vc_jwt_builder.exp(exp.timestamp())
            } else {
                vc_jwt_builder
            };

            let vc_jwt_builder = vc_jwt_builder.jti(jti.to_string());

            let vc_jwt_built = vc_jwt_builder
                .verifiable_credential(credential_data)
                .build()
                .map_err(|error| BuildCredentialError(error.to_string()))?;

            let vc_jwt_value =
                serde_json::to_value(&vc_jwt_built).map_err(|error| BuildCredentialError(error.to_string()))?;

            // Convert the value to a mutable object to insert the status claim which we cannot use from the VerifiableCredentialJwt builder.
            let mut vc_jwt_object = vc_jwt_value
                .as_object()
                .ok_or(BuildCredentialError(
                    "Failed to convert VC JWT to mutable JSON object".to_string(),
                ))?
                .clone();

            vc_jwt_object.insert("status".to_string(), json!(status_claim));

            // jwt::encode sets the header by itself.
            Ok(json!(jwt::encode(
                Arc::clone(issuer),
                Header::new(jwt_vc_json_algorithm(algorithm)?),
                vc_jwt_object,
                &command.did_method.to_string()
            )
            .await
            .map_err(|error| SigningError(error.to_string()))?))
        }
        CredentialFormats::DcSdJwt(_) => {
            sign_dc_sd_jwt(
                &signer,
                credential_data,
                jti,
                &iss,
                DateTime::from_timestamp(iat, 0).ok_or(InvalidCredentialDataError)?,
                status_claim,
                credential.expires_at,
                holder_kid,
            )
            .await
        }
        CredentialFormats::VcSdJwt(_) => {
            let credential_data = build_signed_w3c_credential_data(
                credential_data,
                &created_at,
                iss.as_str(),
                subject_id.as_deref(),
                index,
                status_list_url.as_str(),
            )?;

            let mut claims = credential_data.as_object().cloned().ok_or(BuildCredentialError(
                "Failed to convert credential data to JSON object".to_string(),
            ))?;
            claims.insert("status".to_string(), json!(status_claim));
            claims.insert("jti".to_string(), json!(jti));
            claims.insert("iss".to_string(), json!(iss));

            // This sets the `cnf` claim
            if let Some(holder_kid) = holder_kid {
                claims.insert("cnf".to_string(), json!(Confirmation::kid(holder_kid)));
            }

            let mut builder = SdJwtBuilder::new(claims);

            // By default set all custom claims to concealable.
            // TODO: This only makes the credentialSubject properties concealable. Further research needed to see which properties should be conceleable, also depending on what Credential Data Model.
            let paths = credential_data
                .get("credentialSubject")
                .and_then(|subject| subject.as_object())
                .ok_or(BuildCredentialError(
                    "Failed to convert credential data to JSON object".to_string(),
                ))?
                .keys()
                .cloned()
                .collect::<Vec<String>>();

            for path in paths {
                builder = builder.conceal(["credentialSubject", path.as_str()]);
            }

            let mut header = JwsHeader::new(signer.alg()).with_typ(SdJwtCredentialV2::TYP);
            header.kid = signer.kid().map(str::to_owned);

            let vc_sd_jwt_credential = builder.sign(&header, &signer).await.map_err(sd_jwt_error)?;

            Ok(json!(vc_sd_jwt_credential.to_string()))
        }
        _ => Err(UnsupportedCredentialFormat(json!(
            credential.credential_configuration.credential_format
        ))),
    }
}

/// Records a notification of a credential that was created, any number of times.
#[must_use]
pub fn add_notification(size: EventSize, services: Services) -> CredentialDecider<AddNotification> {
    Decider::new(move |command: AddNotification, credential: Credential| {
        let size = size.clone();
        let services = services.clone();
        async move {
            services.decision_point().await;
            if !credential.created {
                return Err(NotFound);
            }
            let events = vec![CredentialEvent::NotificationReceived(NotificationReceived {
                credential_id: command.credential_id.to_string(),
                notification: command.notification,
            })];
            fitting(&size, &command.credential_id, events)
        }
    })
}

/// Changes the status of a credential on the entry it has, which the command must name.
#[must_use]
pub fn update_credential_status(size: EventSize, services: Services) -> CredentialDecider<UpdateCredentialStatus> {
    Decider::new(move |command: UpdateCredentialStatus, credential: Credential| {
        let size = size.clone();
        let services = services.clone();
        async move {
            services.decision_point().await;
            // The status list entry is assigned when UniCore signs the credential: when the holder redeems its
            // offer, or at creation for templates signed at creation. Before that, and for credentials signed
            // outside UniCore, there is no entry whose status could change. A command naming another entry was
            // built from a state read before the credential was signed or signed again.
            if credential.credential_status.status_list_url.is_empty()
                || command.credential_status.status_list_url != credential.credential_status.status_list_url
                || command.credential_status.index != credential.credential_status.index
            {
                return Err(NoStatusListEntry);
            }
            let events = vec![CredentialEvent::StatusUpdated(CredentialStatusUpdated {
                credential_id: command.credential_id.to_string(),
                credential_status: command.credential_status,
            })];
            fitting(&size, &command.credential_id, events)
        }
    })
}

/// The identifier of the status list at `status_list_url`: its last path segment.
#[must_use]
pub fn status_list_id_of(status_list_url: &str) -> Option<String> {
    Url::parse(status_list_url)
        .ok()?
        .path_segments()?
        .next_back()
        .filter(|id| !id.is_empty())
        .map(str::to_string)
}

/// This function sets the following values
/// - issuer.id
/// - credentialSubject.id
/// - validFrom/issuanceDate/issued
fn build_signed_w3c_credential_data(
    mut credential_data: Value,
    created_at: &str,
    iss: &str,
    subject_id: Option<&str>,
    status_index: usize,
    status_list_url: &str,
) -> Result<Value, CredentialError> {
    let credential_types = credential_data
        .get("type")
        .and_then(|types| types.as_array())
        .ok_or(InvalidCredentialDataError)?
        .iter()
        .filter_map(|credential_type| credential_type.as_str())
        .map(ToString::to_string)
        .collect::<Vec<String>>();

    // Add both issuanceDate and validFrom for forward/backward (maximum) compatibility.
    credential_data
        .insert_if_none(&["issuanceDate"], json!(created_at))
        .ok_or(BuildCredentialError(
            "Failed to enter the issuanceDate date into the credential".to_string(),
        ))?;
    // This means we default to setting the `validFrom` to the creation date of the credential as a sensible default.
    // However it is allowed to not enter any validity period and make an OBv3 credential valid eternally in to the past and/or future.
    // TODO: create a way through which this sensible default can be turned off.
    credential_data
        .insert_if_none(&["validFrom"], json!(created_at))
        .ok_or(BuildCredentialError(
            "Failed to enter the validFrom date into the credential".to_string(),
        ))?;

    credential_data.insert_at_path(&["issuer", "id"], json!(iss));

    if let Some(subject_id) = subject_id {
        credential_data.insert_at_path(&["credentialSubject", "id"], json!(subject_id));
    }

    // Add credential status
    credential_data.insert_if_none(
        &["credentialStatus"],
        json!({
            "type": StatusListToken::TYP,
            "id": status_list_url,
            "uri": status_list_url,
            "idx": status_index,
        }),
    );

    // Loop through all the items in the `type` array in reverse until we find a match.
    // This looping assumes the most specific type to match on is the latest one in the array.
    // This is an implicit consequence of the typing rules in digital credential formats.
    // For example, for OBv3 as well as ELM the first type is `VerifiableCredential` and the second type is its own type (e.g. `OpenBadgeCredential`/`EuropeanDigitalCredential`).
    for credential_type in credential_types.iter().rev() {
        match credential_type.as_str() {
            "VerifiableCredential" => {
                // Validate credential data before signing
                CredentialType::VerifiableCredential
                    .validate(&credential_data)
                    .map_err(|error| BuildCredentialError(error.to_string()))?;
            }
            "AchievementCredential" | "OpenBadgeCredential" => {
                // Validate credential before building
                CredentialType::OpenBadgeCredential
                    .validate(&credential_data)
                    .map_err(|error| BuildCredentialError(error.to_string()))?;
            }
            "EuropeanDigitalCredential" => {
                // The following link explains the difference between `issued`, `issuanceDate` and `validFrom`:
                // https://europa.eu/europass/elm-browser/homepage/3-2-0/edc-generic-no-cv_en.html
                credential_data
                    .insert_if_none(&["issued"], json!(created_at))
                    .ok_or(BuildCredentialError(
                        "Failed to enter the issued date into the credential".to_string(),
                    ))?;

                // The ELM Data Model only allows two different types: "CredentialStatus", "TrustedCredentialStatus2021".
                // Therefore, we have no choice but to type it as the generic "CredentialStatus".
                credential_data
                    .insert_at_path(&["credentialStatus", "type"], json!("CredentialStatus"))
                    .ok_or(BuildCredentialError(
                        "Failed to enter the credentialStatus.type into the credential".to_string(),
                    ))?;

                // TODO: Due to the complexity of the different allowed issuer types (Agent, Person, Organisation) we keep it simple for now and pass the issuer as entered at the top of this fn.
                // As long as organisations don't have their eIDAS Legal Identifier there can be made no official `issuer` nor ELM anyway.

                // Validate credential before building
                CredentialType::EuropeanDigitalCredential
                    .validate(&credential_data)
                    .map_err(|error| BuildCredentialError(error.to_string()))?;
            }
            _ => {}
        }
    }

    Ok(credential_data)
}

/// The result of validating `credential_data` against the schema of `credential_type`, with the errors about what
/// signing adds left out.
fn validated(credential_type: &CredentialType, credential_data: &Value) -> Result<Value, CredentialError> {
    match credential_type.validate(credential_data) {
        Ok(()) => Ok(credential_data.clone()),
        Err(mut errors) => {
            if filter_schema_errors(&mut errors) {
                Ok(credential_data.clone())
            } else {
                Err(InvalidCredentialPayloadError(errors.to_string()))
            }
        }
    }
}

/// This builds the credential according to the last given type in the provided type array which matches with our supported credential types.
/// The first block builds fields common for all our current supported credential types.
/// The match case builds the fields specific to the credential type and validates the credential against its Json Schema before returning it.
/// Every Error is returned as a `BuildCredentialError` and handled upstream.
/// NOTE: Keep in mind that all data used during signing (`SignCredential`) for the JWT claims is also only then set for its Credential Data Model counterparts, this includes:
/// - `issuer.id` (iss)
/// - `credentialSubject.id` (sub)
/// - `issuanceDate`/`validFrom`/`issued` (iat)
///
/// This function sets the following fields if applicable for the specific Credential Data Model:
/// - `@context`, if not already set
/// - `name`, if not already set
/// - `id`, set to the aggregate `credential_id` as a URN. This means it's non-configurable by API users. Main reason for this is our reliance on the credential id to be equal to the aggregate id for the public link flow.
/// - `issuer.name`, reflecting the `UniCore` configuration
/// - `credentialStatus`, if not already set, according to the IETF OAuth Token Status List specification in combination with the DIIP profile.
/// - `expirationDate`, if `expires_at` is provided
/// - All ELM required fields:
#[allow(clippy::too_many_lines, reason = "ported as it was")]
fn build_unsigned_w3c_credential_data(
    credential_types: &[String],
    credential_data: &mut Value,
    credential_configuration: &CredentialConfigurationsSupportedObject,
    credential_id: &str,
    expires_at: Option<DateTime<Utc>>,
    issuer_name: Option<&str>,
) -> Result<Value, CredentialError> {
    // Set to the aggregate credential_id as a URN, because this needs to be a valid URL by spec. This means it's non-configurable by API users. Main reason for this is our reliance on the credential id to be equal to the aggregate id for the public link flow.
    let root_id = uuid::Uuid::parse_str(credential_id)
        .map_err(|error| BuildCredentialError(format!("Failed to parse credential_id as UUID: {error}")))?;

    credential_data
        .insert_at_path(&["id"], json!(root_id.urn()))
        .ok_or(BuildCredentialError(
            "Failed to enter the id into the credential".to_string(),
        ))?;

    // Embed display metadata (`name` and `logo_uri`) from credential configuration if not already present.
    // See `docs/adr/0005-embed-display-metadata-in-w3c-credentials.md` for context on Linked VPs and future considerations.
    let first_display = credential_configuration
        .credential_metadata
        .as_ref()
        .and_then(|meta| meta.display.as_ref())
        .and_then(|display| display.first());
    let credential_name = first_display.map(|display| display.name.clone());

    // This defaults the name to the credential configuration name if no name is provided.
    if let Some(credential_name) = &credential_name {
        credential_data.insert_if_none(&["name"], json!(credential_name));
    }

    if let Some(credential_logo) = first_display.and_then(|display| display.logo.as_ref()) {
        credential_data.insert_if_none(&["logo_uri"], json!(credential_logo.uri));
    }

    let display_context = json!({
        "logo_uri": {
            "@id": "https://www.iana.org/assignments/jwt#logo_uri",
            "@type": "@id"
        }
    });

    // Add issuer name reflecting the UniCore configuration
    let issuer_name = issuer_name.ok_or(BuildCredentialError("Could not find the issuer name".to_string()))?;

    credential_data
        .insert_at_path(&["issuer", "name"], json!(issuer_name))
        .ok_or(BuildCredentialError(
            "Failed to enter the issuer.name into the credential".to_string(),
        ))?;

    // Set both the expirationDate and validUntil for forward/backward (maximum) compatibility.
    if let Some(expiration_date) = expires_at {
        credential_data
            .insert_at_path(&["validUntil"], json!(expiration_date))
            .ok_or(BuildCredentialError(
                "Failed to enter the validUntil date into the credential".to_string(),
            ))?;
        credential_data
            .insert_at_path(&["expirationDate"], json!(expiration_date))
            .ok_or(BuildCredentialError(
                "Failed to enter the expirationDate into the credential".to_string(),
            ))?;
    }

    // Loop through all the items in the `type` array in reverse until we find a match.
    // This looping assumes the most specific type to match on is the latest one in the array.
    // This is an implicit consequence of the typing rules in digital credential formats.
    // For example, for OBv3 as well as ELM the first type is `VerifiableCredential` and the second type is its own type (e.g. `OpenBadgeCredential`/`EuropeanDigitalCredential`).
    for credential_type in credential_types.iter().rev() {
        match credential_type.as_str() {
            "VerifiableCredential" => {
                // Our default is VC DM 2.0, but JwtVcJson is still based on VC DM 1.1.
                let base = if matches!(
                    credential_configuration.credential_format,
                    CredentialFormats::JwtVcJson(_)
                ) {
                    "https://www.w3.org/2018/credentials/v1"
                } else {
                    "https://www.w3.org/ns/credentials/v2"
                };
                credential_data
                    .insert_if_none(&["@context"], json!([base, display_context]))
                    .ok_or(BuildCredentialError(
                        "Failed to enter the @context into the credential".to_string(),
                    ))?;

                // Validate credential data before returning
                return validated(&CredentialType::VerifiableCredential, credential_data);
            }
            "AchievementCredential" | "OpenBadgeCredential" => {
                credential_data
                    .insert_if_none(
                        &["@context"],
                        json!([
                            "https://www.w3.org/ns/credentials/v2",
                            "https://purl.imsglobal.org/spec/ob/v3p0/context-3.0.3.json",
                            "https://purl.imsglobal.org/spec/ob/v3p0/extensions.json",
                            display_context
                        ]),
                    )
                    .ok_or(BuildCredentialError(
                        "Failed to enter the @context into the credential".to_string(),
                    ))?;

                credential_data
                    .insert_at_path(&["issuer", "type"], json!("Profile"))
                    .ok_or(BuildCredentialError(
                        "Failed to enter the issuer.type into the credential".to_string(),
                    ))?;

                // Set the name to "OpenBadge Credential" if no name is provided, as it is required by the OBv3 schema.
                credential_data
                    .insert_if_none(&["name"], json!("OpenBadge Credential"))
                    .ok_or(BuildCredentialError(
                        "Failed to enter the name into the credential".to_string(),
                    ))?;

                // Validate credential data before returning
                return validated(&CredentialType::OpenBadgeCredential, credential_data);
            }
            "EuropeanDigitalCredential" => {
                // Currently the ELM schema still references VC DM 1.1, although it seems likely they will be moving to VC DM 2.0.
                // For now we need to add both contexts (which is a conflict) to be able to issue the ELM as a valid SD-JWT.
                // TODO: remove once the ELM schema has been updated to VC DM 2.0.
                credential_data
                    .insert_if_none(
                        &["@context"],
                        json!([
                            "https://www.w3.org/2018/credentials/v1",
                            "https://www.w3.org/ns/credentials/v2",
                            display_context
                        ]),
                    )
                    .ok_or(BuildCredentialError(
                        "Failed to enter the @context into the credential".to_string(),
                    ))?;

                // No fields in credentialProfiles are actually required by the ELM schema.
                // Since we do not fully understand the use of this property yet, we enter an empty object.
                credential_data
                    .insert_if_none(&["credentialProfiles"], json!({}))
                    .ok_or(BuildCredentialError(
                        "Failed to enter the credentialProfiles into the credential".to_string(),
                    ))?;

                // TODO: this is currently hard coded, it can remain so until the use of this property (and all of ELM) becomes more clear and it has purpose to the user.
                // Also the `language` and `primaryLanguage` properties have no required fields but following the examples in the link above we use the current as sensible defaults.
                credential_data
                    .insert_if_none(
                        &["displayParameter"],
                        json!({
                            "title": {
                                "en": credential_name
                            },
                            "language": {},
                            "primaryLanguage": {},
                            "individualDisplay": {
                                "language": {},
                                "displayDetail": {
                                    "page": 1,
                                    "image": {
                                        // TODO: this field needs an actual baked in image, binary data, with live data the encoding and type need to be changed accordingly
                                        "content": "[PLACEHOLDER]",
                                        "contentEncoding": {},
                                        "contentType": {}
                                    },
                                },
                            },
                        }),
                    )
                    .ok_or(BuildCredentialError(
                        "Failed to enter the displayParameter into the credential".to_string(),
                    ))?;

                credential_data
                    .insert_if_none(
                        &["credentialSchema"],
                        json!({
                            "id": "https://eudiw.org/credentials/schemas/EuropeanDigitalCredentialV3_3.json",
                            "type": "JsonSchema"
                        }),
                    )
                    .ok_or(BuildCredentialError(
                        "Failed to enter the credentialSchema into the credential".to_string(),
                    ))?;

                // Validate credential data before returning
                return validated(&CredentialType::EuropeanDigitalCredential, credential_data);
            }
            _ => {}
        }
    }

    Err(BuildCredentialError(
        "None of the provided credential types are supported".to_string(),
    ))
}

/// The signer of the issuer's key of `did_method` for `algorithm`. Nothing else signs when the document has no key for
/// the algorithm.
async fn signer_for(
    issuer: &Arc<Issuer>,
    did_method: SupportedDidMethod,
    algorithm: JwsAlgorithm,
) -> Result<SubjectSigner, CredentialError> {
    SubjectSigner::new(Arc::clone(issuer), did_method, algorithm)
        .await
        .ok_or(NoSigningKeyForAlgorithm { algorithm, did_method })
}

/// The `jsonwebtoken` algorithm of a `jwt_vc_json` credential signed with `algorithm`. `jsonwebtoken` signs these
/// credentials and has no ML-DSA, so an ML-DSA algorithm is refused rather than signed with another.
fn jwt_vc_json_algorithm(algorithm: JwsAlgorithm) -> Result<Algorithm, CredentialError> {
    Algorithm::try_from(algorithm).map_err(|_| UnsupportedSigningAlgorithmForFormat {
        algorithm,
        format: "jwt_vc_json",
    })
}

/// A failure of the signer is the key's ([`SigningError`]); any other failure to build the SD-JWT is
/// [`BuildCredentialError`].
fn sd_jwt_error(error: SdJwtError) -> CredentialError {
    match error {
        SdJwtError::Jws(JwsError::Signer(error)) => SigningError(error.to_string()),
        error => BuildCredentialError(format!("Failed to build SD-JWT credential: {error}")),
    }
}

/// Signs an IETF Digital Credentials SD-JWT (DC SD-JWT) credential.
#[allow(clippy::too_many_arguments, reason = "ported as it was")]
async fn sign_dc_sd_jwt(
    signer: &SubjectSigner,
    credential_data: Value,
    jti: Url,
    iss: &Url,
    iat: DateTime<Utc>,
    status_claim: identity_kit::status_list::Status,
    expires_at: Option<DateTime<Utc>>,
    holder_kid: Option<String>,
) -> Result<Value, CredentialError> {
    let timestamp = |time: DateTime<Utc>| {
        Timestamp::from_unix_seconds(time.timestamp())
            .ok_or_else(|| BuildCredentialError(format!("Timestamp out of range: {time}")))
    };
    let iat = timestamp(iat)?;

    let claims: SdJwtVcClaims = serde_json::from_value(credential_data)
        .map_err(|error| BuildCredentialError(format!("Failed to extract SD-JWT VC claims: {error}")))?;

    // By default set all custom claims to concealable.
    let paths = claims.claims.keys().cloned().collect::<Vec<String>>();

    let mut builder = SdJwtVcBuilder::from_claims(claims)
        .with_jti(jti)
        .with_issuer(iss.to_string())
        .with_issued_at(iat)
        .with_not_before(iat)
        .with_status(status_claim);

    if let Some(expires_at) = expires_at {
        builder = builder.with_expires_at(timestamp(expires_at)?);
    }

    // This sets the `cnf` claim
    if let Some(holder_kid) = holder_kid {
        builder = builder.with_confirmation(Confirmation::kid(holder_kid));
    }

    for path in paths {
        builder = builder.conceal([path.as_str()]);
    }

    let sd_jwt_credential = builder.sign(signer).await.map_err(|error| match error {
        SdJwtVcError::SdJwt(error) => sd_jwt_error(error),
        error => BuildCredentialError(format!("Failed to build SD-JWT credential: {error}")),
    })?;

    Ok(json!(sd_jwt_credential.to_string()))
}

/// Helper to filter schema errors for fields which are set during signing (`SignCredential`),
/// and therefore not present during the validation in the `CreateUnsignedCredential` step.
fn filter_schema_errors(errors: &mut JsonSchemaError) -> bool {
    if let JsonSchemaError::CredentialValidationError(_, ref mut errs) = errors {
        errs.retain(|error| {
            !(error.contains("issuer/id")
                || error.contains("credentialSubject/id")
                || error.contains("issuanceDate")
                || error.contains("validFrom")
                || error.contains("issued")
                || (error.contains("issuer") && error.contains("id")))
        });
        errs.is_empty()
    } else {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jwt_vc_json_is_signed_with_the_algorithms_templates_accept_for_it() {
        use agent_shared::signing_algorithms::{CREDENTIAL_SIGNING_ALGORITHMS, JWT_VC_JSON_SIGNING_ALGORITHMS};

        for algorithm in CREDENTIAL_SIGNING_ALGORITHMS {
            assert_eq!(
                jwt_vc_json_algorithm(algorithm).is_ok(),
                JWT_VC_JSON_SIGNING_ALGORITHMS.contains(&algorithm),
                "{algorithm}"
            );
        }
    }

    /// Ported from `agent_issuance` (`credential/aggregate.rs`, `status_list_id_of_reads_the_id_get_status_list_url_puts_in`).
    #[test]
    fn the_status_list_id_is_the_last_segment_of_the_status_list_url() {
        let id = crate::subjects::StatusListId::new("list-1").unwrap();
        let url = crate::facade::status_list_url(&id).unwrap();
        assert_eq!(status_list_id_of(url.as_str()), Some("list-1".to_string()));
        assert_eq!(status_list_id_of(""), None);
    }

    /// Ported from `agent_issuance` (`custom_serializer_for_credential_expiry`).
    #[test]
    fn a_credential_that_never_expires_is_never() {
        let deserialized: CredentialExpiry = serde_json::from_value(serde_json::json!("never")).unwrap();
        assert_eq!(deserialized, CredentialExpiry::Never);
        assert_eq!(
            serde_json::to_value(&CredentialExpiry::Never).unwrap(),
            serde_json::json!("never")
        );
    }
}
