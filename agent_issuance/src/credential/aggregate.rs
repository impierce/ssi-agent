use super::entity::Data;
use crate::credential::command::CredentialCommand;
use crate::credential::error::CredentialError::{self, *};
use crate::credential::event::CredentialEvent;
use crate::credential::openapi::{credential_configurations_supported, holder_notifications, status_type};
use crate::services::IssuanceServices;
use agent_library::json_schema_validation::{CredentialType, JsonSchemaError};
use agent_secret_manager::signer::SubjectSigner;
use agent_secret_manager::subject::Subject;
use agent_shared::algorithm_policies::{
    credential_signing_keys, CredentialSigningAlgorithmsError, CredentialSigningKey, SigningKeyMethod,
};
use agent_shared::config::{config, get_preferred_did_method};
use agent_shared::sd_jwt_json::SdJwtJson;
use agent_shared::serde_json_value_ext::SerdeJsonValueExt;
use chrono::{DateTime, Utc};
use cqrs_es::{event_sink::EventSink, Aggregate};
use identity_kit::jose::{encode_compact, CompactJws, JwsAlgorithm, JwsError, JwsHeader, Signer as _};
use identity_kit::sd_jwt_vc::{
    Confirmation, SdJwtBuilder, SdJwtCredentialV2, SdJwtError, SdJwtVcBuilder, SdJwtVcClaims, SdJwtVcError,
};
use identity_kit::status_list::{StatusListRef, StatusListToken, StatusType};
use identity_kit::vc::Timestamp;
use oid4vci::credential_format_profiles::ietf_sd_jwt_vc::dc_sd_jwt::{DcSdJwt, DcSdJwtParameters};
use oid4vci::credential_format_profiles::vc_jose_cose::vc_sd_jwt::{self, VcSdJwt, VcSdJwtParameters};
use oid4vci::credential_format_profiles::w3c_verifiable_credentials::jwt_vc_json::{
    CredentialDefinition, JwtVcJson, JwtVcJsonParameters,
};
use oid4vci::credential_format_profiles::{CredentialFormats, Parameters};
use oid4vci::credential_issuer::credential_configurations_supported::CredentialConfigurationsSupportedObject;
use oid4vci::notification_request::NotificationRequest;
use oid4vci::VerifiableCredentialJwt;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::Arc;
use url::Url;

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq, utoipa::ToSchema)]
pub enum Status {
    #[default]
    Pending,
    Issued,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, utoipa::ToSchema)]
#[serde(untagged)]
pub enum CredentialExpiry {
    Fixed(chrono::DateTime<chrono::Utc>),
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
        let s = String::deserialize(deserializer)?;
        if s == "never" {
            Ok(())
        } else {
            Err(serde::de::Error::custom("expected 'never'"))
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, utoipa::ToSchema)]
pub struct CredentialStatus {
    pub index: usize,
    #[schema(schema_with = status_type)]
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

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, utoipa::ToSchema)]
pub struct Credential {
    #[serde(rename = "id")]
    pub credential_id: String,
    pub template_id: Option<String>,
    pub notification_id: Option<String>,
    pub data: Option<Data>,
    #[schema(schema_with = credential_configurations_supported)]
    pub credential_configuration: CredentialConfigurationsSupportedObject,
    pub signed: Option<serde_json::Value>,
    #[schema(inline)]
    pub status: Status,
    #[schema(schema_with = holder_notifications)]
    pub holder_notifications: Vec<NotificationRequest>,
    pub credential_status: CredentialStatus,
    #[schema(value_type = Option<String>)]
    pub created_at: Option<DateTime<Utc>>,
    #[schema(value_type = Option<String>)]
    pub expires_at: Option<DateTime<Utc>>,
}

impl Aggregate for Credential {
    type Command = CredentialCommand;
    type Event = CredentialEvent;
    type Error = CredentialError;
    type Services = Arc<IssuanceServices>;

    const TYPE: &'static str = "credential";

    async fn handle(
        &mut self,
        command: Self::Command,
        services: &Self::Services,
        sink: &EventSink<Self>,
    ) -> Result<(), Self::Error> {
        use CredentialCommand::*;
        use CredentialError::*;
        use CredentialEvent::*;

        let events: Vec<Self::Event> = match command {
            CreateUnsignedCredential {
                credential_id,
                template_id,
                data,
                credential_configuration,
                expires_at,
            } => {
                #[cfg(feature = "test_utils")]
                let notification_id = test_utils::notification_id();
                #[cfg(not(feature = "test_utils"))]
                let notification_id = agent_shared::generate_random_string();

                // created_at is only used for the `CreatedUnsignedCredential` event and is not equal to the issuanceDate(VC1.1), issued (ELM) nor validFrom (VC2 & OBv3) fields.
                // These are only added during signing (SignCredential). (issuanceDate and issued will be overwritten even if provided in the payload, validFrom will not).
                #[cfg(feature = "test_utils")]
                let created_at: DateTime<Utc> = "2010-01-01T00:00:00Z"
                    .parse()
                    .map_err(|e| BuildCredentialError(format!("Failed to parse created_at: {}", e)))?;
                #[cfg(not(feature = "test_utils"))]
                let created_at: DateTime<Utc> = chrono::Utc::now();

                let expires_at = match expires_at {
                    CredentialExpiry::Fixed(fixed) => Some(fixed),
                    CredentialExpiry::Never => None,
                };

                let mut credential_data = data.raw.clone();

                let credential_data = match &credential_configuration.credential_format {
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
                            &credential_configuration,
                            &credential_id,
                            expires_at,
                        )?
                    }
                    CredentialFormats::DcSdJwt(Parameters::<DcSdJwt> {
                        parameters: DcSdJwtParameters { vct },
                    }) => {
                        credential_data.insert_at_path(&["vct"], json!(vct));

                        credential_data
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
                            &credential_configuration,
                            &credential_id,
                            expires_at,
                        )?
                    }
                    _ => {
                        return Err(UnsupportedCredentialFormat(serde_json::json!(
                            credential_configuration.credential_format
                        )))
                    }
                };

                Ok(vec![UnsignedCredentialCreated {
                    credential_id,
                    template_id,
                    notification_id: Some(notification_id),
                    data: Data { raw: credential_data },
                    credential_configuration,
                    created_at: Some(created_at),
                    expires_at,
                }])
            }

            CreateSignedCredential {
                credential_id,
                template_id,
                signed_credential,
            } => {
                #[cfg(feature = "test_utils")]
                let notification_id = test_utils::notification_id();
                #[cfg(not(feature = "test_utils"))]
                let notification_id = agent_shared::generate_random_string();

                Ok(vec![SignedCredentialCreated {
                    credential_id,
                    template_id,
                    signed_credential,
                    notification_id: Some(notification_id),
                }])
            }
            SignCredential {
                credential_id,
                subject_id,
                overwrite,
                proofs,
                status_list_id,
                index,
            } => {
                if self.signed.is_some() && !overwrite {
                    return Ok(());
                }

                // Create/collect claims needed for the signed (SD-)JWT
                // These claims will be used to populate the last part of the credential data as well, as specs dictate there should be no conflict between the jwt claims and credential data.
                #[cfg(feature = "test_utils")]
                let iat = "2010-01-01T00:00:00Z".to_string();
                #[cfg(not(feature = "test_utils"))]
                let iat = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);

                let created_at = iat.clone();
                let iat = DateTime::parse_from_rfc3339(&iat)
                    .expect("Could not parse issuance_date")
                    .timestamp();

                // The algorithms in force now sign, whatever was in force when the credential was created or offered.
                let signers = self.signers(&services.issuer).await?;
                let (signer, further_signers) = signers
                    .split_first()
                    .ok_or(SigningPoliciesUnavailable("no algorithm is in force".to_string()))?;

                // iss is set to the issuer DID
                let iss: Url = signer
                    .method()
                    .did()
                    .as_str()
                    .parse()
                    .map_err(|_| InvalidIssuerDidError)?;

                // Status claim as per the IETF OAuth Token Status List specification.
                let status_list_url = get_status_list_url(status_list_id.clone())?;

                let status_claim = identity_kit::status_list::Status::status_list(StatusListRef::new(
                    status_list_url.to_string(),
                    index as u64,
                ));

                // Use the credential root `id` as `jti`. DC SD-JWTs have no root `id`, so derive the same
                // `urn:uuid:` identifier that W3C credentials receive during unsigned credential creation.
                let jti: Url = match self.data.as_ref().and_then(|data| data.raw.get("id")) {
                    Some(id) => id.as_str().and_then(|id| Url::parse(id).ok()),
                    None => match &self.credential_configuration.credential_format {
                        CredentialFormats::DcSdJwt(_) => uuid::Uuid::parse_str(&credential_id)
                            .ok()
                            .and_then(|id| Url::parse(&format!("urn:uuid:{id}")).ok()),
                        _ => None,
                    },
                }
                .ok_or(InvalidCredentialDataError)?;

                let credential_data = self.data.as_ref().ok_or(InvalidCredentialDataError)?.raw.clone();

                // TODO: can this holder binding also be used in JwtVcJson?
                // If proof is provided then set the holder_kid needs to be extracted to set the `cnf` claim.
                let holder_kid = proofs.and_then(|proofs| {
                    // TODO: Support batch credential issuance. See https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#name-batch-credential-issuance
                    jsonwebtoken::decode_header(proofs.jwt.first()?)
                        .ok()
                        .and_then(|header| header.kid)
                });

                // Set the jwt claims through the specific builder and build the JWT which will be signed at the bottom of each match arm
                let signed_credential = match &self.credential_configuration.credential_format {
                    CredentialFormats::JwtVcJson(_) => {
                        let credential_data = build_signed_w3c_credential_data(
                            credential_data,
                            created_at,
                            iss.to_string(),
                            subject_id.clone(),
                            index,
                            status_list_url.to_string(),
                        )?;

                        // TODO: Would it be more straightforward to add the JWT claims similarly to all our jwt formats?

                        let mut vc_jwt_builder = VerifiableCredentialJwt::builder()
                            .iss(iss.to_string())
                            .iat(iat)
                            .nbf(iat); // setting the `nbf` to `iat` makes the JWT immediately usable

                        if let Some(subject_id) = subject_id {
                            vc_jwt_builder = vc_jwt_builder.sub(subject_id);
                        }

                        let vc_jwt_builder = if let Some(exp) = self.expires_at {
                            vc_jwt_builder.exp(exp.timestamp())
                        } else {
                            vc_jwt_builder
                        };

                        let vc_jwt_builder = vc_jwt_builder.jti(jti.to_string());

                        let vc_jwt_built = vc_jwt_builder
                            .verifiable_credential(credential_data)
                            .build()
                            .map_err(|e| CredentialError::BuildCredentialError(e.to_string()))?;

                        let mut vc_jwt_value = serde_json::to_value(&vc_jwt_built)
                            .map_err(|e| CredentialError::BuildCredentialError(e.to_string()))?;

                        // Convert the value to a mutable object to insert the status claim which we cannot use from the VerifiableCredentialJwt builder.
                        let mut vc_jwt_object = vc_jwt_value
                            .as_object_mut()
                            .ok_or(CredentialError::BuildCredentialError(
                                "Failed to convert VC JWT to mutable JSON object".to_string(),
                            ))?
                            .clone();

                        vc_jwt_object.insert("status".to_string(), json!(status_claim));

                        let algorithm = jwt_vc_json_algorithm(signer.alg())?;
                        if !further_signers.is_empty() {
                            return Err(DualSigningUnsupportedForFormat { format: "jwt_vc_json" });
                        }
                        json!(sign_jwt_vc_json(signer, algorithm, &vc_jwt_object).await?)
                    }
                    CredentialFormats::DcSdJwt(_) => {
                        let sd_jwt = sign_dc_sd_jwt(
                            signer,
                            credential_data,
                            jti,
                            iss,
                            DateTime::from_timestamp(iat, 0).ok_or(InvalidCredentialDataError)?,
                            status_claim,
                            self.expires_at,
                            holder_kid,
                        )
                        .await?;

                        json!(with_further_signatures(sd_jwt, further_signers).await?)
                    }
                    CredentialFormats::VcSdJwt(_) => {
                        let credential_data = build_signed_w3c_credential_data(
                            credential_data,
                            created_at,
                            iss.to_string(),
                            subject_id.clone(),
                            index,
                            status_list_url.to_string(),
                        )?;

                        let mut claims = credential_data.as_object().cloned().ok_or(BuildCredentialError(
                            "Failed to convert credential data to JSON object".to_string(),
                        ))?;
                        claims.insert("status".to_string(), json!(status_claim));
                        claims.insert("jti".to_string(), json!(jti));
                        claims.insert("iss".to_string(), json!(iss));

                        // This sets the `cnf` claim
                        if let Some(holder_kid) = holder_kid.clone() {
                            claims.insert("cnf".to_string(), json!(Confirmation::kid(holder_kid)));
                        }

                        let mut builder = SdJwtBuilder::new(claims);

                        // By default set all custom claims to concealable.
                        // TODO: This only makes the credentialSubject properties concealable. Further research needed to see which properties should be conceleable, also depending on what Credential Data Model.
                        let paths = credential_data
                            .get("credentialSubject")
                            .and_then(|c| c.as_object())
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

                        let vc_sd_jwt_credential = builder.sign(&header, signer).await.map_err(sd_jwt_error)?;

                        json!(with_further_signatures(vc_sd_jwt_credential.to_string(), further_signers).await?)
                    }
                    _ => {
                        return Err(UnsupportedCredentialFormat(serde_json::json!(
                            self.credential_configuration.credential_format
                        )));
                    }
                };

                // Signed again on the same status-list entry, the credential keeps the status it has there. The entry is
                // matched by list id, since the URL follows the configured base URL.
                let status = if self.signed.is_some()
                    && self.credential_status.index == index
                    && status_list_id_of(&self.credential_status.status_list_url).as_ref() == Some(&status_list_id)
                {
                    self.credential_status.status
                } else {
                    StatusType::VALID
                };

                Ok(vec![CredentialSigned {
                    credential_id,
                    signed_credential,
                    credential_status: CredentialStatus {
                        index,
                        status,
                        status_list_url: status_list_url.to_string(),
                    },
                    status: Status::Issued,
                }])
            }
            AddNotification {
                credential_id,
                notification,
            } => Ok(vec![CredentialEvent::NotificationReceived {
                credential_id,
                notification,
            }]),
            // The status list entry is assigned when UniCore signs the credential: when the holder redeems its
            // offer, or at creation for templates signed at creation. Before that, and for credentials signed
            // outside UniCore, there is no entry whose status could change. A command naming another entry was
            // built from a view read before the credential was signed or signed again.
            UpdateCredentialStatus { credential_status, .. }
                if self.credential_status.status_list_url.is_empty()
                    || credential_status.status_list_url != self.credential_status.status_list_url
                    || credential_status.index != self.credential_status.index =>
            {
                Err(NoStatusListEntry)
            }
            UpdateCredentialStatus {
                credential_id,
                credential_status,
            } => Ok(vec![CredentialEvent::CredentialStatusUpdated {
                credential_id,
                credential_status,
            }]),
        }?;

        for event in events {
            sink.write(event, self).await;
        }

        Ok(())
    }

    fn apply(&mut self, event: Self::Event) {
        use CredentialEvent::*;

        match event {
            UnsignedCredentialCreated {
                credential_id,
                template_id,
                data,
                credential_configuration,
                notification_id,
                created_at,
                expires_at,
            } => {
                self.credential_id = credential_id;
                self.template_id = template_id;
                self.data.replace(data);
                self.credential_configuration = *credential_configuration;
                self.notification_id = notification_id;
                self.created_at = created_at;
                self.expires_at = expires_at;
            }
            SignedCredentialCreated {
                credential_id,
                template_id,
                signed_credential,
                notification_id,
            } => {
                self.credential_id = credential_id;
                self.template_id = template_id;
                self.signed.replace(signed_credential);
                self.notification_id = notification_id;
            }
            CredentialSigned {
                credential_id,
                signed_credential,
                credential_status,
                status,
            } => {
                self.credential_id = credential_id;
                self.signed.replace(signed_credential);
                self.credential_status = credential_status;
                self.status = status;
            }
            NotificationReceived {
                credential_id,
                notification,
            } => {
                self.credential_id = credential_id;
                self.holder_notifications.push(notification);
            }
            CredentialStatusUpdated {
                credential_id,
                credential_status,
            } => {
                self.credential_id = credential_id;
                self.credential_status = credential_status;
            }
        }
    }
}

// Helpers

/// This function sets the following values
/// - issuer.id
/// - credentialSubject.id
/// - validFrom/issuanceDate/issued
fn build_signed_w3c_credential_data(
    mut credential_data: serde_json::Value,
    created_at: String,
    iss: String,
    subject_id: Option<String>,
    status_index: usize,
    status_list_url: String,
) -> Result<serde_json::Value, CredentialError> {
    let credential_types = credential_data
        .get("type")
        .and_then(|t| t.as_array())
        .ok_or(InvalidCredentialDataError)?
        .iter()
        .filter_map(|t| t.as_str())
        .map(|s| s.to_string())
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

    if let Some(subject_id) = &subject_id {
        credential_data.insert_at_path(&["credentialSubject", "id"], json!(subject_id));
    }

    // Add credential status
    credential_data.insert_if_none(
        &["credentialStatus"],
        json!({
            "type": StatusListToken::TYP,
            "id": status_list_url.to_string(),
            "uri": status_list_url.to_string(),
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
                    .map_err(|e| BuildCredentialError(e.to_string()))?;
            }
            "AchievementCredential" | "OpenBadgeCredential" => {
                // Validate credential before building
                CredentialType::OpenBadgeCredential
                    .validate(&credential_data)
                    .map_err(|e| BuildCredentialError(e.to_string()))?;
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
                    .map_err(|e| BuildCredentialError(e.to_string()))?;
            }
            _ => continue,
        }
    }

    Ok(credential_data.clone())
}

/// This builds the credential according to the last given type in the provided type array which matches with our supported credential types.
/// The first block builds fields common for all our current supported credential types.
/// The match case builds the fields specific to the credential type and validates the credential against its Json Schema before returning it.
/// Every Error is returned as a BuildCredentialError and handled upstream.
/// NOTE: Keep in mind that all data used during signing (SignCredential) for the JWT claims is also only then set for its Credential Data Model counterparts, this includes:
/// - `issuer.id` (iss)
/// - `credentialSubject.id` (sub)
/// - `issuanceDate`/`validFrom`/`issued` (iat)
///
/// This function sets the following fields if applicable for the specific Credential Data Model:
/// - `@context`, if not already set
/// - `name`, if not already set
/// - `id`, set to the aggregate credential_id as a URN. This means it's non-configurable by API users. Main reason for this is our reliance on the credential id to be equal to the aggregate id for the public link flow.
/// - `issuer.name`, reflecting the UniCore configuration
/// - `credentialStatus`, if not already set, according to the IETF OAuth Token Status List specification in combination with the DIIP profile.
/// - `expirationDate`, if expires_at is provided
/// - All ELM required fields:
fn build_unsigned_w3c_credential_data(
    credential_types: &[String],
    credential_data: &mut serde_json::Value,
    credential_configuration: &CredentialConfigurationsSupportedObject,
    credential_id: &str,
    expires_at: Option<chrono::DateTime<chrono::Utc>>,
) -> Result<serde_json::Value, CredentialError> {
    // Set to the aggregate credential_id as a URN, because this needs to be a valid URL by spec. This means it's non-configurable by API users. Main reason for this is our reliance on the credential id to be equal to the aggregate id for the public link flow.

    #[allow(unused_variables)]
    // Allow because this simply is a bug on how the test_utils is interpreted by the compiler.
    let root_id = uuid::Uuid::parse_str(credential_id)
        .map_err(|e| BuildCredentialError(format!("Failed to parse credential_id as UUID: {}", e)))?;
    #[cfg(feature = "test_utils")]
    let root_id = uuid::Uuid::parse_str(test_utils::CREDENTIAL_ID).expect("Static test UUID should always parse");

    credential_data
        .insert_at_path(&["id"], json!(root_id.urn()))
        .ok_or(BuildCredentialError(
            "Failed to enter the id into the credential".to_string(),
        ))?;

    // Embed display metadata (`name` and `logo_uri`) from credential configuration if not already present.
    // See `docs/adr/0005-embed-display-metadata-in-w3c-credentials.md` for context on Linked VPs and future considerations.
    let credential_name = credential_configuration
        .credential_metadata
        .as_ref()
        .and_then(|meta| meta.display.as_ref())
        .and_then(|display| display.first())
        .map(|d| d.name.clone());

    // This defaults the name to the credential configuration name if no name is provided.
    if let Some(credential_name) = &credential_name {
        credential_data.insert_if_none(&["name"], json!(credential_name));
    }

    let credential_logo = credential_configuration
        .credential_metadata
        .as_ref()
        .and_then(|meta| meta.display.as_ref())
        .and_then(|display| display.first())
        .and_then(|display| display.logo.as_ref());

    if let Some(credential_logo) = credential_logo {
        credential_data.insert_if_none(&["logo_uri"], json!(credential_logo.uri));
    }

    let display_context = json!({
        "logo_uri": {
            "@id": "https://www.iana.org/assignments/jwt#logo_uri",
            "@type": "@id"
        }
    });

    // Add issuer name reflecting the UniCore configuration
    let issuer_name = config()
        .display
        .first()
        .ok_or(BuildCredentialError("Could not find the issuer name".to_string()))?
        .name
        .clone();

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
                if matches!(
                    credential_configuration.credential_format,
                    CredentialFormats::JwtVcJson(_)
                ) {
                    credential_data
                        .insert_if_none(
                            &["@context"],
                            json!(["https://www.w3.org/2018/credentials/v1", display_context]),
                        )
                        .ok_or(BuildCredentialError(
                            "Failed to enter the @context into the credential".to_string(),
                        ))?;
                } else {
                    credential_data
                        .insert_if_none(
                            &["@context"],
                            json!(["https://www.w3.org/ns/credentials/v2", display_context]),
                        )
                        .ok_or(BuildCredentialError(
                            "Failed to enter the @context into the credential".to_string(),
                        ))?;
                }

                // Validate credential data before returning
                let validation_result = CredentialType::VerifiableCredential.validate(credential_data);

                match validation_result {
                    Ok(_) => return Ok(credential_data.clone()),
                    Err(mut errors) => {
                        if filter_schema_errors(&mut errors) {
                            return Ok(credential_data.clone());
                        }
                        return Err(InvalidCredentialPayloadError(errors));
                    }
                }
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
                let validation_result = CredentialType::OpenBadgeCredential.validate(credential_data);

                match validation_result {
                    Ok(_) => return Ok(credential_data.clone()),
                    Err(mut errors) => {
                        if filter_schema_errors(&mut errors) {
                            return Ok(credential_data.clone());
                        }
                        return Err(InvalidCredentialPayloadError(errors));
                    }
                }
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
                let validation_result = CredentialType::EuropeanDigitalCredential.validate(credential_data);

                match validation_result {
                    Ok(_) => return Ok(credential_data.clone()),
                    Err(mut errors) => {
                        if filter_schema_errors(&mut errors) {
                            return Ok(credential_data.clone());
                        }
                        return Err(InvalidCredentialPayloadError(errors));
                    }
                }
            }
            _ => continue,
        }
    }

    Err(BuildCredentialError(
        "None of the provided credential types are supported".to_string(),
    ))
}

impl Credential {
    /// The signers of this credential, one per key its credentials are signed with now: those of the Signature Policy
    /// entry in force for its template, or the issuer key configured for the preferred signing algorithm when no
    /// policy decides. A configured issuer key signs as the verification method of the preferred DID method for its
    /// algorithm, a key of the Key Management System as the verification method it is published as, and all of them
    /// sign for the same issuer DID. Nothing else signs when a key can't.
    async fn signers(&self, issuer: &Arc<Subject>) -> Result<Vec<SubjectSigner>, CredentialError> {
        let keys = credential_signing_keys(self.template_id.as_deref())
            .await
            .map_err(|error| match error {
                CredentialSigningAlgorithmsError::UnsupportedPreferred(preferred) => {
                    UnsupportedPreferredSigningAlgorithm(preferred)
                }
                CredentialSigningAlgorithmsError::Unavailable(error) => SigningPoliciesUnavailable(error.to_string()),
            })?;
        let did_method = get_preferred_did_method();

        let mut signers: Vec<SubjectSigner> = Vec::with_capacity(keys.len());
        for CredentialSigningKey { algorithm, method, .. } in keys {
            let signer = match method {
                SigningKeyMethod::Configured => SubjectSigner::new(issuer.clone(), did_method, algorithm).await,
                SigningKeyMethod::Published(method) => {
                    let method = method.parse().map_err(|_| {
                        SigningKeyUnusable(format!(
                            "The verification method `{method}` of a signing key isn't a DID URL"
                        ))
                    })?;
                    Some(SubjectSigner::for_own_key(issuer.clone(), method, algorithm))
                }
                SigningKeyMethod::Unusable(reason) => return Err(SigningKeyUnusable(reason)),
            };
            let signer = signer
                // A DID method with one DID per key has no key of a second algorithm for the DID of the first.
                .filter(|signer| {
                    signers
                        .first()
                        .is_none_or(|first| first.method().did() == signer.method().did())
                })
                .ok_or(NoSigningKeyForAlgorithm { algorithm, did_method })?;
            signers.push(signer);
        }
        Ok(signers)
    }
}

/// The `jsonwebtoken` algorithm of a `jwt_vc_json` credential signed with `algorithm`. `jsonwebtoken` signs these
/// credentials and has no ML-DSA, so an ML-DSA algorithm is refused rather than signed with another.
fn jwt_vc_json_algorithm(algorithm: JwsAlgorithm) -> Result<jsonwebtoken::Algorithm, CredentialError> {
    jsonwebtoken::Algorithm::try_from(algorithm).map_err(|_| UnsupportedSigningAlgorithmForFormat {
        algorithm,
        format: "jwt_vc_json",
    })
}

/// The compact JWT of `claims`, signed by `signer` like every other format: with the key the policy names, as the
/// verification method it signs as.
async fn sign_jwt_vc_json(
    signer: &SubjectSigner,
    algorithm: jsonwebtoken::Algorithm,
    claims: &serde_json::Map<String, serde_json::Value>,
) -> Result<String, CredentialError> {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

    let header = jsonwebtoken::Header {
        kid: signer.kid().map(str::to_owned),
        ..jsonwebtoken::Header::new(algorithm)
    };
    let encoded = |part: Result<Vec<u8>, serde_json::Error>| {
        part.map(|part| URL_SAFE_NO_PAD.encode(part))
            .map_err(|error| BuildCredentialError(error.to_string()))
    };
    let signing_input = format!(
        "{}.{}",
        encoded(serde_json::to_vec(&header))?,
        encoded(serde_json::to_vec(claims))?
    );
    let signature = signer
        .sign(signing_input.as_bytes())
        .await
        .map_err(|error| SigningError(error.to_string()))?;

    Ok(format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature)))
}

/// A failure of the signer is the key's ([`SigningError`]); any other failure to build the SD-JWT is
/// [`BuildCredentialError`].
fn sd_jwt_error(error: SdJwtError) -> CredentialError {
    match error {
        SdJwtError::Jws(JwsError::Signer(error)) => SigningError(error.to_string()),
        error => BuildCredentialError(format!("Failed to build SD-JWT credential: {error}")),
    }
}

/// Adds the signature of each of `signers` to the compact SD-JWT `sd_jwt`: over the same payload, with the same
/// header but for the algorithm and the key. Without further signers the SD-JWT stays compact; with them, the result
/// is one SD-JWT in JWS General JSON Serialization, as a string.
async fn with_further_signatures(sd_jwt: String, signers: &[SubjectSigner]) -> Result<String, CredentialError> {
    if signers.is_empty() {
        return Ok(sd_jwt);
    }

    let build_error = |error: &dyn std::fmt::Display| {
        BuildCredentialError(format!("Failed to add a signature to the SD-JWT credential: {error}"))
    };
    let (jwt, disclosures) = sd_jwt
        .split_once('~')
        .ok_or_else(|| build_error(&"not a compact SD-JWT"))?;
    let first = CompactJws::decode(jwt).map_err(|error| build_error(&error))?;

    let mut signed = vec![sd_jwt.clone()];
    for signer in signers {
        let mut header = first.header().clone();
        header.alg = signer.alg();
        header.kid = signer.kid().map(str::to_owned);

        let jwt = encode_compact(&header, first.payload(), signer)
            .await
            .map_err(|error| match error {
                JwsError::Signer(error) => SigningError(error.to_string()),
                error => build_error(&error),
            })?;
        signed.push(format!("{jwt}~{disclosures}"));
    }

    let signed: Vec<&str> = signed.iter().map(String::as_str).collect();
    SdJwtJson::from_compact(&signed)
        .map(|sd_jwt| sd_jwt.to_string())
        .map_err(|error| build_error(&error))
}

/// Signs an IETF Digital Credentials SD-JWT (DC SD-JWT) credential.
#[allow(clippy::too_many_arguments)]
async fn sign_dc_sd_jwt(
    signer: &SubjectSigner,
    credential_data: serde_json::Value,
    jti: Url,
    iss: Url,
    iat: DateTime<Utc>,
    status_claim: identity_kit::status_list::Status,
    expires_at: Option<DateTime<Utc>>,
    holder_kid: Option<String>,
) -> Result<String, CredentialError> {
    let timestamp = |time: DateTime<Utc>| {
        Timestamp::from_unix_seconds(time.timestamp())
            .ok_or_else(|| BuildCredentialError(format!("Timestamp out of range: {time}")))
    };
    let iat = timestamp(iat)?;

    let claims: SdJwtVcClaims = serde_json::from_value(credential_data)
        .map_err(|e| BuildCredentialError(format!("Failed to extract SD-JWT VC claims: {}", e)))?;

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

    Ok(sd_jwt_credential.to_string())
}

/// Helper to filter schema errors for fields which are set during signing (SignCredential),
/// and therefore not present during the validation in the CreateUnsignedCredential step.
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

pub fn get_status_list_url(id: String) -> Result<Url, CredentialError> {
    let mut status_list_url = config().ietf_oauth_token_status_list_uri.clone();
    status_list_url
        .path_segments_mut()
        .map_err(|_| CredentialError::InvalidCredentialStatus)?
        .push(&id);

    Ok(status_list_url)
}

/// The identifier of the status list at `status_list_url`, as `get_status_list_url` builds it.
pub fn status_list_id_of(status_list_url: &str) -> Option<String> {
    Url::parse(status_list_url)
        .ok()?
        .path_segments()?
        .next_back()
        .filter(|id| !id.is_empty())
        .map(str::to_string)
}

#[cfg(test)]
pub mod credential_tests {
    use super::test_utils::*;
    use super::*;

    use agent_shared::algorithm_policies::test_utils::{with_policies, FixedPolicies};
    use agent_shared::config::TESTINDEX;
    use jsonwebtoken::Algorithm;

    use identity_kit::sd_jwt_vc::SdJwtVc;
    use rstest::rstest;
    use serde_json::json;

    use cqrs_es::test::TestFramework;

    use crate::credential::aggregate::Credential;
    use crate::credential::event::CredentialEvent;
    use crate::offer::aggregate::test_utils::holder;
    use agent_secret_manager::service::Service;
    use agent_secret_manager::subject::Subject as IssuerSubject;
    use oid4vc_core::Subject;

    type CredentialTestFramework = TestFramework<Credential>;

    #[rstest]
    #[case::jwt_vc_json_vc1_1(
        BASIC_CREDENTIAL_SUBJECT.clone(),
        JWT_VC_JSON_VC1_1_CREDENTIAL_CONFIGURATION.clone(),
        UNSIGNED_VC1_1_CREDENTIAL.clone()
    )]
    #[case::jwt_vc_json_obv3(
        OPENBADGE_CREDENTIAL_SUBJECT.clone(),
        JWT_VC_JSON_OBv3_CREDENTIAL_CONFIGURATION.clone(),
        UNSIGNED_OPENBADGE_CREDENTIAL.clone()
    )]
    #[case::jwt_vc_json_elm(
        BASIC_CREDENTIAL_SUBJECT.clone(),
        JWT_VC_JSON_ELM_CREDENTIAL_CONFIGURATION.clone(),
        UNSIGNED_ELM_CREDENTIAL.clone()
    )]
    #[case::dc_sd_jwt(
        // DC SD-JWT is a flat structure, so no nested properties. Therefore we flatten the credentialSubject here by retrieving its nested keys only.
        BASIC_CREDENTIAL_SUBJECT["credentialSubject"].clone(),
        DC_SD_JWT_CREDENTIAL_CONFIGURATION.clone(),
        UNSIGNED_DC_SD_JWT_CREDENTIAL.clone()
    )]
    #[case::vc2_sd_jwt(
        BASIC_CREDENTIAL_SUBJECT.clone(),
        VC2_SD_JWT_CREDENTIAL_CONFIGURATION.clone(),
        UNSIGNED_VC2_SD_JWT_CREDENTIAL.clone()
    )]
    #[case::obv3_sd_jwt(
        OPENBADGE_CREDENTIAL_SUBJECT.clone(),
        OBv3_SD_JWT_CREDENTIAL_CONFIGURATION.clone(),
        UNSIGNED_OPENBADGE_CREDENTIAL.clone()
    )]
    #[case::elm_sd_jwt(
        BASIC_CREDENTIAL_SUBJECT.clone(),
        ELM_SD_JWT_CREDENTIAL_CONFIGURATION.clone(),
        UNSIGNED_ELM_CREDENTIAL.clone()
    )]
    #[serial_test::serial]
    #[tokio::test]
    async fn test_create_unsigned_credential(
        #[case] credential_subject: serde_json::Value,
        #[case] credential_configuration: CredentialConfigurationsSupportedObject,
        #[case] unsigned_credential: serde_json::Value,
        credential_id: String,
        notification_id: String,
        created_at: DateTime<Utc>,
    ) {
        CredentialTestFramework::with(IssuanceServices::default().await)
            .given_no_previous_events()
            .when_async(CredentialCommand::CreateUnsignedCredential {
                credential_id: credential_id.clone(),
                template_id: Some("template".to_string()),
                data: Data {
                    raw: credential_subject,
                },
                credential_configuration: Box::new(credential_configuration.clone()),
                expires_at: CredentialExpiry::Never,
            })
            .await
            .then_expect_events(vec![CredentialEvent::UnsignedCredentialCreated {
                credential_id,
                template_id: Some("template".to_string()),
                data: Data {
                    raw: unsigned_credential,
                },
                notification_id: Some(notification_id.clone()),
                credential_configuration: Box::new(credential_configuration),
                created_at: Some(created_at),
                expires_at: None,
            }])
    }

    #[rstest]
    #[case::jwt_vc_json_vc1_1(
        UNSIGNED_VC1_1_CREDENTIAL.clone(),
        JWT_VC_JSON_VC1_1_CREDENTIAL_CONFIGURATION.clone(),
        JWT_VC_JSON_VC1_1_JWT.to_string(),
    )]
    #[case::jwt_vc_json_obv3(
        UNSIGNED_OPENBADGE_CREDENTIAL.clone(),
        JWT_VC_JSON_OBv3_CREDENTIAL_CONFIGURATION.clone(),
        JWT_VC_JSON_OBV3_JWT.to_string(),
    )]
    #[case::jwt_vc_json_elm(
        UNSIGNED_ELM_CREDENTIAL.clone(),
        JWT_VC_JSON_ELM_CREDENTIAL_CONFIGURATION.clone(),
        JWT_VC_JSON_ELM_JWT.to_string()
    )]
    #[serial_test::serial]
    #[tokio::test]
    async fn test_sign_credential(
        #[future(awt)] holder: Arc<dyn Subject>,
        #[case] unsigned_credential: serde_json::Value,
        #[case] credential_configuration: CredentialConfigurationsSupportedObject,
        #[case] verifiable_credential_jwt: String,
        credential_id: String,
        created_at: DateTime<Utc>,
    ) {
        use agent_shared::config::TEST_STATUS_LIST_ID;

        let credential_status = CredentialStatus {
            index: TESTINDEX,
            status_list_url: get_status_list_url(TEST_STATUS_LIST_ID.to_string())
                .unwrap()
                .to_string(),
            status: StatusType::VALID,
        };

        CredentialTestFramework::with(IssuanceServices::default().await)
            .given(vec![CredentialEvent::UnsignedCredentialCreated {
                credential_id: credential_id.clone(),
                template_id: Some("template".to_string()),
                data: Data {
                    raw: unsigned_credential,
                },
                credential_configuration: Box::new(credential_configuration),
                notification_id: None,
                created_at: Some(created_at),
                expires_at: None,
            }])
            .when_async(CredentialCommand::SignCredential {
                credential_id: credential_id.clone(),
                subject_id: Some(holder.identifier("did:key", Algorithm::EdDSA).await.unwrap()),
                overwrite: false,
                proofs: None,
                status_list_id: TEST_STATUS_LIST_ID.to_string(),
                index: TESTINDEX,
            })
            .await
            .then_expect_events(vec![CredentialEvent::CredentialSigned {
                credential_id,
                signed_credential: json!(verifiable_credential_jwt),
                credential_status,
                status: Status::Issued,
            }])
    }

    #[tokio::test]
    async fn status_updates_must_name_the_current_status_list_entry() {
        let credential_id = credential_id();
        let signed_status = CredentialStatus {
            index: TESTINDEX,
            status_list_url: "https://example.com/status-lists/list".to_string(),
            status: StatusType::VALID,
        };
        let signed = CredentialEvent::CredentialSigned {
            credential_id: credential_id.clone(),
            signed_credential: json!("signed"),
            credential_status: signed_status.clone(),
            status: Status::Issued,
        };
        let update = |credential_status: CredentialStatus| CredentialCommand::UpdateCredentialStatus {
            credential_id: credential_id.clone(),
            credential_status,
        };

        // Built from a view read before the credential was signed.
        let stale = CredentialStatus {
            index: 0,
            status_list_url: String::new(),
            status: StatusType::INVALID,
        };
        CredentialTestFramework::with(IssuanceServices::default().await)
            .given(vec![signed.clone()])
            .when_async(update(stale))
            .await
            .then_expect_error_message(&NoStatusListEntry.to_string());

        let revoked = CredentialStatus {
            status: StatusType::INVALID,
            ..signed_status
        };
        CredentialTestFramework::with(IssuanceServices::default().await)
            .given(vec![signed])
            .when_async(update(revoked.clone()))
            .await
            .then_expect_events(vec![CredentialEvent::CredentialStatusUpdated {
                credential_id: credential_id.clone(),
                credential_status: revoked,
            }]);
    }

    /// A credential signed elsewhere, such as an imported one, need not come from a template.
    #[rstest]
    #[case::from_a_template(Some("template".to_string()))]
    #[case::without_a_template(None)]
    #[tokio::test]
    async fn test_create_signed_credential_records_its_template_if_any(#[case] template_id: Option<String>) {
        CredentialTestFramework::with(IssuanceServices::default().await)
            .given_no_previous_events()
            .when_async(CredentialCommand::CreateSignedCredential {
                credential_id: credential_id(),
                template_id: template_id.clone(),
                signed_credential: json!("signed elsewhere"),
            })
            .await
            .then_expect_events(vec![CredentialEvent::SignedCredentialCreated {
                credential_id: credential_id(),
                template_id,
                signed_credential: json!("signed elsewhere"),
                notification_id: Some(notification_id()),
            }])
    }

    #[rstest]
    #[serial_test::serial]
    #[tokio::test]
    async fn test_sign_credential_again_keeps_the_status_of_its_entry(
        #[future(awt)] holder: Arc<dyn Subject>,
        credential_id: String,
        created_at: DateTime<Utc>,
    ) {
        use agent_shared::config::TEST_STATUS_LIST_ID;

        // Signed at creation under an earlier base URL of the status lists, then revoked.
        let revoked_at_old_url = CredentialStatus {
            index: TESTINDEX,
            status_list_url: format!("https://old.example.org/status-lists/{TEST_STATUS_LIST_ID}"),
            status: StatusType::INVALID,
        };
        let revoked = CredentialStatus {
            status_list_url: get_status_list_url(TEST_STATUS_LIST_ID.to_string())
                .unwrap()
                .to_string(),
            ..revoked_at_old_url.clone()
        };

        CredentialTestFramework::with(IssuanceServices::default().await)
            .given(vec![
                CredentialEvent::UnsignedCredentialCreated {
                    credential_id: credential_id.clone(),
                    template_id: Some("template".to_string()),
                    data: Data {
                        raw: UNSIGNED_VC1_1_CREDENTIAL.clone(),
                    },
                    credential_configuration: Box::new(JWT_VC_JSON_VC1_1_CREDENTIAL_CONFIGURATION.clone()),
                    notification_id: None,
                    created_at: Some(created_at),
                    expires_at: None,
                },
                CredentialEvent::CredentialSigned {
                    credential_id: credential_id.clone(),
                    signed_credential: json!("signed at creation"),
                    credential_status: CredentialStatus {
                        status: StatusType::VALID,
                        ..revoked_at_old_url.clone()
                    },
                    status: Status::Issued,
                },
                CredentialEvent::CredentialStatusUpdated {
                    credential_id: credential_id.clone(),
                    credential_status: revoked_at_old_url,
                },
            ])
            .when_async(CredentialCommand::SignCredential {
                credential_id: credential_id.clone(),
                subject_id: Some(holder.identifier("did:key", Algorithm::EdDSA).await.unwrap()),
                overwrite: true,
                proofs: None,
                status_list_id: TEST_STATUS_LIST_ID.to_string(),
                index: TESTINDEX,
            })
            .await
            .then_expect_events(vec![CredentialEvent::CredentialSigned {
                credential_id,
                signed_credential: json!(JWT_VC_JSON_VC1_1_JWT.to_string()),
                credential_status: revoked,
                status: Status::Issued,
            }])
    }

    #[test]
    fn status_list_id_of_reads_the_id_get_status_list_url_puts_in() {
        let url = get_status_list_url("list-1".to_string()).unwrap();
        assert_eq!(status_list_id_of(url.as_str()), Some("list-1".to_string()));
        assert_eq!(status_list_id_of(""), None);
    }

    /// `credential` with the claims of the structured template (nested objects, lists and tables) in place of its own.
    fn with_structured_claims(mut credential: serde_json::Value) -> serde_json::Value {
        let claims = agent_library::template::aggregate::test_utils::structured_claims();
        if credential.get("credentialSubject").is_some() {
            credential["credentialSubject"] = claims;
        } else {
            let vct = credential["vct"].clone();
            credential = claims;
            credential["vct"] = vct;
        }
        credential
    }

    #[rstest]
    #[serial_test::serial]
    #[tokio::test]
    async fn test_sign_jwt_vc_json_credential_keeps_nested_claims(
        #[future(awt)] holder: Arc<dyn Subject>,
        credential_id: String,
        created_at: DateTime<Utc>,
    ) {
        use agent_shared::config::TEST_STATUS_LIST_ID;

        let unsigned_credential = with_structured_claims(UNSIGNED_VC1_1_CREDENTIAL.clone());

        let events = CredentialTestFramework::with(IssuanceServices::default().await)
            .given(vec![CredentialEvent::UnsignedCredentialCreated {
                credential_id: credential_id.clone(),
                template_id: Some("template".to_string()),
                data: Data {
                    raw: unsigned_credential.clone(),
                },
                credential_configuration: Box::new(JWT_VC_JSON_VC1_1_CREDENTIAL_CONFIGURATION.clone()),
                notification_id: None,
                created_at: Some(created_at),
                expires_at: None,
            }])
            .when_async(CredentialCommand::SignCredential {
                credential_id,
                subject_id: Some(holder.identifier("did:key", Algorithm::EdDSA).await.unwrap()),
                overwrite: false,
                proofs: None,
                status_list_id: TEST_STATUS_LIST_ID.to_string(),
                index: TESTINDEX,
            })
            .await
            .inspect_result()
            .unwrap();

        let [CredentialEvent::CredentialSigned { signed_credential, .. }] = &events[..] else {
            panic!("unexpected events: {events:?}");
        };
        let payload = decode_segment(signed_credential.as_str().unwrap().split('.').nth(1).unwrap());
        let mut credential_subject = payload["vc"]["credentialSubject"].as_object().unwrap().clone();
        // The holder's identifier is added on signing.
        credential_subject.remove("id");

        assert_eq!(json!(credential_subject), unsigned_credential["credentialSubject"]);
    }

    #[rstest]
    #[serial_test::serial]
    #[tokio::test]
    async fn a_credential_the_issuer_key_cannot_sign_is_not_issued(credential_id: String, created_at: DateTime<Utc>) {
        use agent_secret_manager::subject::Subject as IssuerSubject;
        use agent_shared::config::TEST_STATUS_LIST_ID;
        use identity_kit::keys::InMemoryKeyStore;

        // A store without the issuer keys, so that every signature fails.
        let mut issuer = IssuerSubject::test_subject().await;
        issuer.key_store = Arc::new(InMemoryKeyStore::new());

        let result = CredentialTestFramework::with(Arc::new(IssuanceServices::new(Arc::new(issuer))))
            .given(vec![CredentialEvent::UnsignedCredentialCreated {
                credential_id: credential_id.clone(),
                template_id: None,
                data: Data {
                    raw: UNSIGNED_VC1_1_CREDENTIAL.clone(),
                },
                credential_configuration: Box::new(JWT_VC_JSON_VC1_1_CREDENTIAL_CONFIGURATION.clone()),
                notification_id: None,
                created_at: Some(created_at),
                expires_at: None,
            }])
            .when_async(CredentialCommand::SignCredential {
                credential_id,
                subject_id: None,
                overwrite: false,
                proofs: None,
                status_list_id: TEST_STATUS_LIST_ID.to_string(),
                index: TESTINDEX,
            })
            .await
            .inspect_result();

        assert!(matches!(result, Err(CredentialError::SigningError(_))));
    }

    /// Signs an unsigned credential of `credential_configuration`, as redeeming its offer does.
    async fn sign_credential(
        issuer: Arc<IssuerSubject>,
        credential_configuration: CredentialConfigurationsSupportedObject,
        unsigned_credential: serde_json::Value,
    ) -> Result<Vec<CredentialEvent>, CredentialError> {
        use agent_shared::config::TEST_STATUS_LIST_ID;

        CredentialTestFramework::with(Arc::new(IssuanceServices::new(issuer)))
            .given(vec![CredentialEvent::UnsignedCredentialCreated {
                credential_id: credential_id(),
                template_id: Some("template".to_string()),
                data: Data {
                    raw: unsigned_credential,
                },
                credential_configuration: Box::new(credential_configuration),
                notification_id: None,
                created_at: Some(created_at()),
                expires_at: None,
            }])
            .when_async(CredentialCommand::SignCredential {
                credential_id: credential_id(),
                subject_id: None,
                overwrite: false,
                proofs: None,
                status_list_id: TEST_STATUS_LIST_ID.to_string(),
                index: TESTINDEX,
            })
            .await
            .inspect_result()
    }

    #[rstest]
    #[case::vc_sd_jwt(VC2_SD_JWT_CREDENTIAL_CONFIGURATION.clone(), UNSIGNED_VC2_SD_JWT_CREDENTIAL.clone())]
    #[case::dc_sd_jwt(DC_SD_JWT_CREDENTIAL_CONFIGURATION.clone(), UNSIGNED_DC_SD_JWT_CREDENTIAL.clone())]
    #[serial_test::serial]
    #[tokio::test]
    async fn an_sd_jwt_vc_the_issuer_key_cannot_sign_is_not_issued(
        #[case] credential_configuration: CredentialConfigurationsSupportedObject,
        #[case] unsigned_credential: serde_json::Value,
    ) {
        use identity_kit::keys::InMemoryKeyStore;

        // A store without the issuer keys, so that every signature fails.
        let mut issuer = IssuerSubject::test_subject().await;
        issuer.key_store = Arc::new(InMemoryKeyStore::new());

        let result = sign_credential(Arc::new(issuer), credential_configuration, unsigned_credential).await;

        assert!(matches!(result, Err(CredentialError::SigningError(_))));
    }

    #[test]
    fn jwt_vc_json_algorithm_refuses_ml_dsa() {
        let error = jwt_vc_json_algorithm(JwsAlgorithm::MlDsa65).unwrap_err();

        assert_eq!(
            error.to_string(),
            "A `jwt_vc_json` credential can't be signed with ML-DSA-65"
        );
    }

    /// Policies refuse for a `jwt_vc_json` template what can't sign its credentials.
    #[test]
    fn jwt_vc_json_is_signed_with_the_algorithms_policies_take_for_it() {
        use agent_shared::signing_algorithms::{CREDENTIAL_SIGNING_ALGORITHMS, JWT_VC_JSON_SIGNING_ALGORITHMS};

        for algorithm in CREDENTIAL_SIGNING_ALGORITHMS {
            assert_eq!(
                jwt_vc_json_algorithm(algorithm).is_ok(),
                JWT_VC_JSON_SIGNING_ALGORITHMS.contains(&algorithm),
                "{algorithm}"
            );
        }
    }

    /// The test issuer, with a key of each of `algorithms` signing for the preferred DID method as a verification
    /// method of `did:web:example.org`, and those keys.
    async fn issuer_with_keys(
        algorithms: &[JwsAlgorithm],
    ) -> (
        Arc<IssuerSubject>,
        Vec<identity_kit::keys::KeySigner<Arc<dyn identity_kit::keys::KeyStore>>>,
    ) {
        use agent_secret_manager::subject::{MethodKey, StorageKey};
        use identity_kit::jose::KeyType;
        use identity_kit::keys::{InMemoryKeyStore, KeySigner, KeySpec, KeyStore};

        let issuer = IssuerSubject::test_subject().await;
        let store: Arc<dyn KeyStore> = Arc::new(InMemoryKeyStore::new());
        let mut keys = vec![];
        for algorithm in algorithms {
            let key_type = KeyType::for_algorithm(*algorithm).unwrap();
            let key = store.generate(KeySpec::new(key_type, *algorithm)).await.unwrap();
            let key = KeySigner::new(store.clone(), key, *algorithm).await.unwrap();
            let method: identity_kit::did::DidUrl = format!("did:web:example.org#{algorithm}").parse().unwrap();
            issuer
                .insert_verification_method_id(StorageKey::new(get_preferred_did_method(), *algorithm), method.clone())
                .await
                .unwrap();
            issuer
                .set_method_key(method, MethodKey::Available(Box::new(key.clone())))
                .await;
            keys.push(key);
        }
        (Arc::new(issuer), keys)
    }

    /// The signed credential of the `CredentialSigned` event in `events`.
    fn signed_credential(events: &[CredentialEvent]) -> &str {
        let [CredentialEvent::CredentialSigned { signed_credential, .. }] = events else {
            panic!("expected one `CredentialSigned` event, got {events:?}");
        };
        signed_credential.as_str().unwrap()
    }

    /// Policies that sign the credentials of `template` with `algorithms`, and every other credential with ES256.
    fn policies_for_template(algorithms: &[JwsAlgorithm]) -> FixedPolicies {
        FixedPolicies::new(&[JwsAlgorithm::ES256], &[JwsAlgorithm::ES256]).with_template("template", algorithms)
    }

    #[rstest]
    #[case::vc_sd_jwt(
        VC2_SD_JWT_CREDENTIAL_CONFIGURATION.clone(),
        UNSIGNED_VC2_SD_JWT_CREDENTIAL.clone(),
        "vc+sd-jwt"
    )]
    #[case::dc_sd_jwt(
        DC_SD_JWT_CREDENTIAL_CONFIGURATION.clone(),
        UNSIGNED_DC_SD_JWT_CREDENTIAL.clone(),
        "dc+sd-jwt"
    )]
    #[serial_test::serial]
    #[tokio::test]
    async fn a_policy_entry_with_two_algorithms_signs_one_credential_twice(
        #[case] credential_configuration: CredentialConfigurationsSupportedObject,
        #[case] unsigned_credential: serde_json::Value,
        #[case] typ: &str,
    ) {
        use identity_kit::jose::{CompactJws, DefaultVerifier};

        let algorithms = [JwsAlgorithm::ES256, JwsAlgorithm::MlDsa65];
        let (issuer, keys) = issuer_with_keys(&algorithms).await;

        let events = with_policies(
            policies_for_template(&algorithms),
            sign_credential(issuer, credential_configuration, unsigned_credential),
        )
        .await
        .unwrap();

        // One credential in JWS General JSON Serialization, with a signature per algorithm over the same payload.
        let sd_jwt = SdJwtJson::parse(signed_credential(&events)).unwrap();
        assert_eq!(sd_jwt.algorithms(), algorithms.map(Some));
        assert!(!sd_jwt.disclosures().is_empty());
        for (index, key) in keys.iter().enumerate() {
            let jws = CompactJws::decode(&sd_jwt.compact_jwt(index).unwrap()).unwrap();
            assert_eq!(jws.header().typ.as_deref(), Some(typ));
            assert_eq!(
                jws.kid(),
                Some(format!("did:web:example.org#{}", algorithms[index]).as_str())
            );
            assert!(jws.verify(&DefaultVerifier, key.public_jwk()).is_ok());
        }
        // Both signatures are the issuer's: the payload names the DID of both keys.
        let payload = decode_segment(&sd_jwt.payload);
        assert_eq!(payload["iss"], "did:web:example.org");
    }

    /// The test configuration prefers `EdDSA`, which the policies ignore.
    #[serial_test::serial]
    #[tokio::test]
    async fn a_policy_entry_with_one_algorithm_signs_a_compact_credential() {
        let (issuer, _keys) = issuer_with_keys(&[JwsAlgorithm::MlDsa65]).await;

        let (of_template, of_default) = with_policies(policies_for_template(&[JwsAlgorithm::MlDsa65]), async {
            let of_template = sign_credential(
                issuer.clone(),
                VC2_SD_JWT_CREDENTIAL_CONFIGURATION.clone(),
                UNSIGNED_VC2_SD_JWT_CREDENTIAL.clone(),
            )
            .await
            .unwrap();
            let of_default = CredentialTestFramework::with(Arc::new(IssuanceServices::new(issuer)))
                .given(vec![CredentialEvent::UnsignedCredentialCreated {
                    credential_id: credential_id(),
                    template_id: Some("another-template".to_string()),
                    data: Data {
                        raw: UNSIGNED_VC2_SD_JWT_CREDENTIAL.clone(),
                    },
                    credential_configuration: Box::new(VC2_SD_JWT_CREDENTIAL_CONFIGURATION.clone()),
                    notification_id: None,
                    created_at: Some(created_at()),
                    expires_at: None,
                }])
                .when_async(CredentialCommand::SignCredential {
                    credential_id: credential_id(),
                    subject_id: None,
                    overwrite: false,
                    proofs: None,
                    status_list_id: agent_shared::config::TEST_STATUS_LIST_ID.to_string(),
                    index: TESTINDEX,
                })
                .await
                .inspect_result()
                .unwrap();
            (of_template, of_default)
        })
        .await;

        let algorithm = |events: &[CredentialEvent]| {
            let jwt = signed_credential(events).split('~').next().unwrap().to_string();
            identity_kit::jose::CompactJws::decode(&jwt).unwrap().alg()
        };
        assert_eq!(algorithm(&of_template), JwsAlgorithm::MlDsa65);
        assert_eq!(algorithm(&of_default), JwsAlgorithm::ES256);
    }

    #[serial_test::serial]
    #[tokio::test]
    async fn a_credential_signed_before_is_signed_again_under_the_entry_in_force_at_redemption() {
        use agent_shared::config::TEST_STATUS_LIST_ID;

        let (issuer, _keys) = issuer_with_keys(&[JwsAlgorithm::ES256, JwsAlgorithm::MlDsa65]).await;
        let created = CredentialEvent::UnsignedCredentialCreated {
            credential_id: credential_id(),
            template_id: Some("template".to_string()),
            data: Data {
                raw: UNSIGNED_VC2_SD_JWT_CREDENTIAL.clone(),
            },
            credential_configuration: Box::new(VC2_SD_JWT_CREDENTIAL_CONFIGURATION.clone()),
            notification_id: None,
            created_at: Some(created_at()),
            expires_at: None,
        };
        let algorithm = |events: &[CredentialEvent]| {
            let jwt = signed_credential(events).split('~').next().unwrap().to_string();
            identity_kit::jose::CompactJws::decode(&jwt).unwrap().alg()
        };

        let signed_at_creation = with_policies(
            policies_for_template(&[JwsAlgorithm::ES256]),
            sign_credential(
                issuer.clone(),
                VC2_SD_JWT_CREDENTIAL_CONFIGURATION.clone(),
                UNSIGNED_VC2_SD_JWT_CREDENTIAL.clone(),
            ),
        )
        .await
        .unwrap();
        assert_eq!(algorithm(&signed_at_creation), JwsAlgorithm::ES256);

        let signed_at_redemption = with_policies(policies_for_template(&[JwsAlgorithm::MlDsa65]), async {
            CredentialTestFramework::with(Arc::new(IssuanceServices::new(issuer)))
                .given(vec![created, signed_at_creation[0].clone()])
                .when_async(CredentialCommand::SignCredential {
                    credential_id: credential_id(),
                    subject_id: None,
                    overwrite: true,
                    proofs: None,
                    status_list_id: TEST_STATUS_LIST_ID.to_string(),
                    index: TESTINDEX,
                })
                .await
                .inspect_result()
                .unwrap()
        })
        .await;
        assert_eq!(algorithm(&signed_at_redemption), JwsAlgorithm::MlDsa65);
    }

    #[serial_test::serial]
    #[tokio::test]
    async fn a_credential_whose_algorithm_has_no_key_is_not_issued() {
        let result = with_policies(
            policies_for_template(&[JwsAlgorithm::ES256, JwsAlgorithm::MlDsa65]),
            sign_credential(
                Arc::new(IssuerSubject::test_subject().await),
                VC2_SD_JWT_CREDENTIAL_CONFIGURATION.clone(),
                UNSIGNED_VC2_SD_JWT_CREDENTIAL.clone(),
            ),
        )
        .await;

        assert_eq!(
            result.unwrap_err().to_string(),
            format!(
                "The `{}` document has no signing key for ML-DSA-65",
                get_preferred_did_method()
            )
        );
    }

    /// The keys of the test issuer are of DID methods with one DID per key, so its `EdDSA` key signs for another DID
    /// than its ES256 key.
    #[serial_test::serial]
    #[tokio::test]
    async fn two_algorithms_do_not_sign_for_different_issuer_dids() {
        let result = with_policies(
            policies_for_template(&[JwsAlgorithm::ES256, JwsAlgorithm::EdDSA]),
            sign_credential(
                Arc::new(IssuerSubject::test_subject().await),
                VC2_SD_JWT_CREDENTIAL_CONFIGURATION.clone(),
                UNSIGNED_VC2_SD_JWT_CREDENTIAL.clone(),
            ),
        )
        .await;

        assert!(matches!(
            result,
            Err(CredentialError::NoSigningKeyForAlgorithm {
                algorithm: JwsAlgorithm::EdDSA,
                ..
            })
        ));
    }

    #[rstest]
    #[case::two_algorithms(
        &[JwsAlgorithm::ES256, JwsAlgorithm::MlDsa65],
        "A `jwt_vc_json` credential can't be signed with two algorithms"
    )]
    #[case::ml_dsa(&[JwsAlgorithm::MlDsa65], "A `jwt_vc_json` credential can't be signed with ML-DSA-65")]
    #[serial_test::serial]
    #[tokio::test]
    async fn jwt_vc_json_is_signed_with_one_algorithm_other_than_ml_dsa(
        #[case] algorithms: &[JwsAlgorithm],
        #[case] refusal: &str,
    ) {
        let (issuer, _keys) = issuer_with_keys(algorithms).await;

        let result = with_policies(
            policies_for_template(algorithms),
            sign_credential(
                issuer,
                JWT_VC_JSON_VC1_1_CREDENTIAL_CONFIGURATION.clone(),
                UNSIGNED_VC1_1_CREDENTIAL.clone(),
            ),
        )
        .await;

        assert_eq!(result.unwrap_err().to_string(), refusal);
    }

    #[rstest]
    #[case::sd_jwt(VC2_SD_JWT_CREDENTIAL_CONFIGURATION.clone(), UNSIGNED_VC2_SD_JWT_CREDENTIAL.clone())]
    #[case::jwt_vc_json(JWT_VC_JSON_VC1_1_CREDENTIAL_CONFIGURATION.clone(), UNSIGNED_VC1_1_CREDENTIAL.clone())]
    #[serial_test::serial]
    #[tokio::test]
    async fn a_key_a_policy_names_signs_as_the_verification_method_it_is_published_as(
        #[case] credential_configuration: CredentialConfigurationsSupportedObject,
        #[case] unsigned_credential: serde_json::Value,
    ) {
        use agent_secret_manager::subject::MethodKey;
        use agent_shared::algorithm_policies::{CredentialSigningKey, SigningKeyMethod};
        use identity_kit::jose::{CompactJws, DefaultVerifier};

        // The issuer has a configured key of ES256 and a key of its own for the method the named key is published as.
        let (issuer, mut keys) = issuer_with_keys(&[JwsAlgorithm::ES256, JwsAlgorithm::ES256]).await;
        // The first of the two keys: the second took its place as the key of the method that signs for ES256.
        let named = keys.remove(0);
        let method: identity_kit::did::DidUrl = "did:web:example.org#named".parse().unwrap();
        issuer
            .set_method_key(method.clone(), MethodKey::Available(Box::new(named.clone())))
            .await;
        let key = |method| CredentialSigningKey {
            key_id: Some("named".to_string()),
            algorithm: JwsAlgorithm::ES256,
            method,
        };
        let sign = |issuer: Arc<IssuerSubject>, method| {
            with_policies(
                FixedPolicies::default().with_template_keys("template", &[key(method)]),
                sign_credential(issuer, credential_configuration.clone(), unsigned_credential.clone()),
            )
        };

        let signed = sign(issuer.clone(), SigningKeyMethod::Published(method.to_string()))
            .await
            .unwrap();
        // Nothing signs in the place of a key that can't: not the configured key of its algorithm either.
        let unusable = sign(
            issuer.clone(),
            SigningKeyMethod::Unusable("The key `named` can't sign".into()),
        )
        .await;
        let not_loaded = sign(issuer, SigningKeyMethod::Published("did:web:example.org#other".into())).await;

        let jwt = signed_credential(&signed).split('~').next().unwrap();
        let jws = CompactJws::decode(jwt).unwrap();
        assert_eq!(jws.header().kid.as_deref(), Some(method.as_str()));
        assert!(jws.verify(&DefaultVerifier, named.public_jwk()).is_ok());
        assert_eq!(
            unusable.unwrap_err().to_string(),
            CredentialError::SigningKeyUnusable("The key `named` can't sign".into()).to_string()
        );
        assert!(
            not_loaded
                .as_ref()
                .is_err_and(|error| error.to_string().contains("it isn't loaded")),
            "{not_loaded:?}"
        );
    }

    #[serial_test::serial]
    #[tokio::test]
    async fn nothing_is_signed_when_the_policies_cannot_be_read() {
        let policies = FixedPolicies {
            unavailable: true,
            ..FixedPolicies::default()
        };

        let result = with_policies(
            policies,
            sign_credential(
                Arc::new(IssuerSubject::test_subject().await),
                VC2_SD_JWT_CREDENTIAL_CONFIGURATION.clone(),
                UNSIGNED_VC2_SD_JWT_CREDENTIAL.clone(),
            ),
        )
        .await;

        assert!(matches!(result, Err(CredentialError::SigningPoliciesUnavailable(_))));
    }

    /// Decodes a base64url-encoded JSON segment of an SD-JWT.
    fn decode_segment(segment: &str) -> serde_json::Value {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(segment).unwrap()).unwrap()
    }

    // SD-JWTs contain random salts, so instead of comparing them with a fixed SD-JWT, this checks their structure and
    // that every concealed claim can be disclosed with its original value.
    #[rstest]
    #[case::dc_sd_jwt(UNSIGNED_DC_SD_JWT_CREDENTIAL.clone(), DC_SD_JWT_CREDENTIAL_CONFIGURATION.clone(), "dc+sd-jwt")]
    #[case::vc2_sd_jwt(
        UNSIGNED_VC2_SD_JWT_CREDENTIAL.clone(),
        VC2_SD_JWT_CREDENTIAL_CONFIGURATION.clone(),
        "vc+sd-jwt"
    )]
    #[case::obv3_sd_jwt(
        UNSIGNED_OPENBADGE_CREDENTIAL.clone(),
        OBv3_SD_JWT_CREDENTIAL_CONFIGURATION.clone(),
        "vc+sd-jwt"
    )]
    #[case::elm_sd_jwt(UNSIGNED_ELM_CREDENTIAL.clone(), ELM_SD_JWT_CREDENTIAL_CONFIGURATION.clone(), "vc+sd-jwt")]
    // Nested objects, lists and tables are each disclosed as a whole, with the top-level claim that holds them.
    #[case::dc_sd_jwt_structured(
        with_structured_claims(UNSIGNED_DC_SD_JWT_CREDENTIAL.clone()),
        DC_SD_JWT_CREDENTIAL_CONFIGURATION.clone(),
        "dc+sd-jwt"
    )]
    #[case::vc2_sd_jwt_structured(
        with_structured_claims(UNSIGNED_VC2_SD_JWT_CREDENTIAL.clone()),
        VC2_SD_JWT_CREDENTIAL_CONFIGURATION.clone(),
        "vc+sd-jwt"
    )]
    #[serial_test::serial]
    #[tokio::test]
    async fn test_sign_sd_jwt_credential(
        #[future(awt)] holder: Arc<dyn Subject>,
        #[case] unsigned_credential: serde_json::Value,
        #[case] credential_configuration: CredentialConfigurationsSupportedObject,
        #[case] typ: &str,
        credential_id: String,
        created_at: DateTime<Utc>,
    ) {
        use agent_shared::config::TEST_STATUS_LIST_ID;

        let events = CredentialTestFramework::with(IssuanceServices::default().await)
            .given(vec![CredentialEvent::UnsignedCredentialCreated {
                credential_id: credential_id.clone(),
                template_id: Some("template".to_string()),
                data: Data {
                    raw: unsigned_credential.clone(),
                },
                credential_configuration: Box::new(credential_configuration),
                notification_id: None,
                created_at: Some(created_at),
                expires_at: None,
            }])
            .when_async(CredentialCommand::SignCredential {
                credential_id: credential_id.clone(),
                subject_id: Some(holder.identifier("did:key", Algorithm::EdDSA).await.unwrap()),
                overwrite: false,
                proofs: None,
                status_list_id: TEST_STATUS_LIST_ID.to_string(),
                index: TESTINDEX,
            })
            .await
            .inspect_result()
            .unwrap();

        let [CredentialEvent::CredentialSigned {
            signed_credential,
            credential_status,
            status: Status::Issued,
            ..
        }] = &events[..]
        else {
            panic!("unexpected events: {events:?}");
        };
        assert_eq!(credential_status.index, TESTINDEX);

        let mut parts = signed_credential.as_str().unwrap().split('~');
        let issuer_signed_jwt = parts.next().unwrap();
        let mut jwt = issuer_signed_jwt.split('.');
        let header = decode_segment(jwt.next().unwrap());
        let payload = decode_segment(jwt.next().unwrap());
        assert_eq!(header["typ"], typ);

        // The issuer-signed JWT verifies with the key its `kid` names.
        let public_key = agent_secret_manager::subject::Subject::test_subject()
            .await
            .resolve_public_key(header["kid"].as_str().unwrap())
            .await
            .unwrap();
        let decoding_key =
            jsonwebtoken::DecodingKey::from_jwk(&serde_json::from_value(json!(public_key)).unwrap()).unwrap();
        let mut validation = jsonwebtoken::Validation::new(serde_json::from_value(header["alg"].clone()).unwrap());
        validation.required_spec_claims = Default::default();
        validation.validate_exp = false;
        jsonwebtoken::decode::<serde_json::Value>(issuer_signed_jwt, &decoding_key, &validation).unwrap();

        assert!(payload["iss"].is_string());
        assert_eq!(payload["jti"], format!("urn:uuid:{credential_id}"));
        assert_eq!(payload["status"]["status_list"]["idx"], TESTINDEX);

        // A DC SD-JWT conceals its claims at the top level, except registered claims such as `vct`. A W3C SD-JWT
        // conceals the properties of its `credentialSubject`.
        let (original_claims, concealing_object) = if typ == "dc+sd-jwt" {
            assert_eq!(payload["vct"], unsigned_credential["vct"]);
            let mut claims = unsigned_credential.as_object().unwrap().clone();
            claims.remove("vct");
            (claims, payload.clone())
        } else {
            (
                unsigned_credential["credentialSubject"].as_object().unwrap().clone(),
                payload["credentialSubject"].clone(),
            )
        };

        let disclosures: std::collections::HashMap<String, serde_json::Value> = parts
            .filter(|disclosure| !disclosure.is_empty())
            .map(|disclosure| {
                let disclosure = decode_segment(disclosure);
                (disclosure[1].as_str().unwrap().to_string(), disclosure[2].clone())
            })
            .collect();
        for (name, value) in &original_claims {
            assert_eq!(disclosures.get(name), Some(value), "claim `{name}` is not disclosable");
            assert!(concealing_object.get(name).is_none(), "claim `{name}` is not concealed");
        }
        assert_eq!(
            concealing_object["_sd"].as_array().unwrap().len(),
            disclosures.len(),
            "every disclosure has a digest"
        );
    }

    #[rstest]
    #[serial_test::serial]
    #[tokio::test]
    async fn test_sign_credential_rejects_invalid_or_missing_jti_sources() {
        let services = IssuanceServices::default().await;
        let command = |credential_id: String| CredentialCommand::SignCredential {
            credential_id,
            subject_id: None,
            overwrite: false,
            proofs: None,
            status_list_id: agent_shared::config::TEST_STATUS_LIST_ID.to_string(),
            index: TESTINDEX,
        };
        let unsigned = |credential_id: String,
                        raw: serde_json::Value,
                        credential_configuration: CredentialConfigurationsSupportedObject| {
            CredentialEvent::UnsignedCredentialCreated {
                credential_id,
                template_id: Some("template".to_string()),
                data: Data { raw },
                credential_configuration: Box::new(credential_configuration),
                notification_id: None,
                created_at: Some(created_at()),
                expires_at: None,
            }
        };

        let invalid_id = "not-a-uuid".to_string();
        CredentialTestFramework::with(services.clone())
            .given(vec![unsigned(
                invalid_id.clone(),
                UNSIGNED_DC_SD_JWT_CREDENTIAL.clone(),
                DC_SD_JWT_CREDENTIAL_CONFIGURATION.clone(),
            )])
            .when_async(command(invalid_id))
            .await
            .then_expect_error_message(&InvalidCredentialDataError.to_string());

        let mut w3c_without_id = UNSIGNED_VC2_SD_JWT_CREDENTIAL.clone();
        w3c_without_id.as_object_mut().unwrap().remove("id");
        let credential_id = credential_id();
        CredentialTestFramework::with(services)
            .given(vec![unsigned(
                credential_id.clone(),
                w3c_without_id,
                VC2_SD_JWT_CREDENTIAL_CONFIGURATION.clone(),
            )])
            .when_async(command(credential_id))
            .await
            .then_expect_error_message(&InvalidCredentialDataError.to_string());
    }

    pub mod expiry_tests {
        use super::*;

        #[test]
        fn custom_serializer_for_credential_expiry() {
            let deserialized: CredentialExpiry = serde_json::from_value(serde_json::json!("never")).unwrap();
            assert_eq!(deserialized, CredentialExpiry::Never);

            let serialized = serde_json::to_value(&CredentialExpiry::Never).unwrap();
            assert_eq!(serialized, serde_json::json!("never"));
        }
    }

    // Ensures the registered claims are set and not concealed in the signed DC SD-JWT: `SdJwtVc::parse` rejects a
    // registered claim that comes from a disclosure.
    #[tokio::test]
    async fn test_sign_dc_sd_jwt_registered_claims_not_concealed() {
        let issuer = Arc::new(agent_secret_manager::subject::Subject::test_subject().await);
        let signers = Credential::default().signers(&issuer).await.unwrap();
        let signer = &signers[0];
        let credential_data = serde_json::json!({
            "vct": "http://localhost:3033/vct/U0QtSldU/0",
            "first_name": "Ferris",
            "last_name": "Rustacean"
        });
        let jti = url::Url::parse("urn:uuid:123e4567-e89b-12d3-a456-426614174000").unwrap();
        let iss = Url::parse("https://example.com/issuer").unwrap();
        let iat = DateTime::from_timestamp(1_700_000_000, 0).unwrap();
        let expires_at = DateTime::from_timestamp(1_800_000_000, 0).unwrap();
        let status_claim = identity_kit::status_list::Status::status_list(StatusListRef::new(
            "https://example.com/status-lists/0",
            TESTINDEX as u64,
        ));
        let holder_kid = "did:example:holder#key-1".to_string();

        let result = sign_dc_sd_jwt(
            signer,
            credential_data,
            jti.clone(),
            iss,
            iat,
            status_claim.clone(),
            Some(expires_at),
            Some(holder_kid.clone()),
        )
        .await
        .unwrap();

        let credential = SdJwtVc::parse(&result).expect("Failed to parse string into SdJwtVc");
        let claims = credential.claims();

        assert_eq!(credential.header().typ.as_deref(), Some("dc+sd-jwt"));
        assert!(credential.header().kid.is_some());
        assert_eq!(claims.jti.as_deref(), Some(jti.as_str()));
        assert_eq!(claims.iss.as_deref(), Some("https://example.com/issuer"));
        assert_eq!(claims.iat, Some(1_700_000_000));
        assert_eq!(claims.nbf, Some(1_700_000_000));
        assert_eq!(claims.exp, Some(1_800_000_000));
        assert_eq!(claims.cnf, Some(Confirmation::kid(holder_kid)));
        assert_eq!(claims.status, Some(status_claim));
        assert_eq!(claims.claims["first_name"], "Ferris");
        assert_eq!(claims.claims["last_name"], "Rustacean");
    }
}

#[cfg(feature = "test_utils")]
pub mod test_utils {
    use super::*;
    use lazy_static::lazy_static;
    use oid4vci::credential_issuer::credential_configurations_supported::CredentialMetadata;
    use oid4vci::{
        credential_format_profiles::{
            w3c_verifiable_credentials::jwt_vc_json::CredentialDefinition, CredentialFormats, Parameters,
        },
        credential_issuer::credential_configurations_supported::{
            AlgIdentifier, CredentialConfigurationsSupportedDisplay, Logo,
        },
        proof::{KeyProofMetadata, ProofType},
    };
    use rstest::fixture;
    use serde_json::json;
    use std::collections::HashMap;

    pub const CREDENTIAL_ID: &str = "123e4567-e89b-12d3-a456-426614174000";

    #[fixture]
    pub fn notification_id() -> String {
        "notification_id".to_string()
    }

    #[fixture]
    pub fn created_at() -> chrono::DateTime<chrono::Utc> {
        "2010-01-01T00:00:00Z".parse().unwrap()
    }

    // Test ID must still be parsable to a valid urn UUID.
    #[fixture]
    pub fn credential_id() -> String {
        CREDENTIAL_ID.to_string()
    }

    pub const JWT_VC_JSON_VC1_1_JWT: &str = "eyJ0eXAiOiJKV1QiLCJhbGciOiJFZERTQSIsImtpZCI6ImRpZDprZXk6ejZNa2dFODROQ01wTWVBeDlqSzljZjVXNEc4Z2NaOXh1d0p2RzFlN3dOazhLQ2d0I3o2TWtnRTg0TkNNcE1lQXg5aks5Y2Y1VzRHOGdjWjl4dXdKdkcxZTd3Tms4S0NndCJ9.eyJpc3MiOiJkaWQ6a2V5Ono2TWtnRTg0TkNNcE1lQXg5aks5Y2Y1VzRHOGdjWjl4dXdKdkcxZTd3Tms4S0NndCIsInN1YiI6ImRpZDprZXk6ejZNa2dFODROQ01wTWVBeDlqSzljZjVXNEc4Z2NaOXh1d0p2RzFlN3dOazhLQ2d0IiwibmJmIjoxMjYyMzA0MDAwLCJpYXQiOjEyNjIzMDQwMDAsImp0aSI6InVybjp1dWlkOjEyM2U0NTY3LWU4OWItMTJkMy1hNDU2LTQyNjYxNDE3NDAwMCIsInZjIjp7IkBjb250ZXh0IjpbImh0dHBzOi8vd3d3LnczLm9yZy8yMDE4L2NyZWRlbnRpYWxzL3YxIix7ImxvZ29fdXJpIjp7IkBpZCI6Imh0dHBzOi8vd3d3LmlhbmEub3JnL2Fzc2lnbm1lbnRzL2p3dCNsb2dvX3VyaSIsIkB0eXBlIjoiQGlkIn19XSwiaWQiOiJ1cm46dXVpZDoxMjNlNDU2Ny1lODliLTEyZDMtYTQ1Ni00MjY2MTQxNzQwMDAiLCJ0eXBlIjpbIlZlcmlmaWFibGVDcmVkZW50aWFsIl0sImNyZWRlbnRpYWxTdWJqZWN0Ijp7ImZpcnN0X25hbWUiOiJGZXJyaXMiLCJsYXN0X25hbWUiOiJSdXN0YWNlYW4iLCJpZCI6ImRpZDprZXk6ejZNa2dFODROQ01wTWVBeDlqSzljZjVXNEc4Z2NaOXh1d0p2RzFlN3dOazhLQ2d0In0sImlzc3VlciI6eyJuYW1lIjoiVW5pQ29yZSIsImlkIjoiZGlkOmtleTp6Nk1rZ0U4NE5DTXBNZUF4OWpLOWNmNVc0RzhnY1o5eHV3SnZHMWU3d05rOEtDZ3QifSwibmFtZSI6IlZlcmlmaWFibGUgQ3JlZGVudGlhbCIsImxvZ29fdXJpIjoiaHR0cHM6Ly93d3cuaW1waWVyY2UuY29tL2V4dGVybmFsL2ltcGllcmNlLWxvZ28ucG5nIiwiaXNzdWFuY2VEYXRlIjoiMjAxMC0wMS0wMVQwMDowMDowMFoiLCJ2YWxpZEZyb20iOiIyMDEwLTAxLTAxVDAwOjAwOjAwWiIsImNyZWRlbnRpYWxTdGF0dXMiOnsidHlwZSI6InN0YXR1c2xpc3Qrand0IiwiaWQiOiJodHRwczovL215LWRvbWFpbi5leGFtcGxlLm9yZy9pZXRmLW9hdXRoLXRva2VuLXN0YXR1cy1saXN0LzAiLCJ1cmkiOiJodHRwczovL215LWRvbWFpbi5leGFtcGxlLm9yZy9pZXRmLW9hdXRoLXRva2VuLXN0YXR1cy1saXN0LzAiLCJpZHgiOjEyM319LCJzdGF0dXMiOnsic3RhdHVzX2xpc3QiOnsiaWR4IjoxMjMsInVyaSI6Imh0dHBzOi8vbXktZG9tYWluLmV4YW1wbGUub3JnL2lldGYtb2F1dGgtdG9rZW4tc3RhdHVzLWxpc3QvMCJ9fX0.smOr1FnJ-W-oxcWP_v4It4MCpDvdOo6b8inXO4jEWhkmAjew9tfmW40T-rhyPB228c0djHylT3UQ4Q0YBcSIAQ";
    pub const JWT_VC_JSON_OBV3_JWT: &str = "eyJ0eXAiOiJKV1QiLCJhbGciOiJFZERTQSIsImtpZCI6ImRpZDprZXk6ejZNa2dFODROQ01wTWVBeDlqSzljZjVXNEc4Z2NaOXh1d0p2RzFlN3dOazhLQ2d0I3o2TWtnRTg0TkNNcE1lQXg5aks5Y2Y1VzRHOGdjWjl4dXdKdkcxZTd3Tms4S0NndCJ9.eyJpc3MiOiJkaWQ6a2V5Ono2TWtnRTg0TkNNcE1lQXg5aks5Y2Y1VzRHOGdjWjl4dXdKdkcxZTd3Tms4S0NndCIsInN1YiI6ImRpZDprZXk6ejZNa2dFODROQ01wTWVBeDlqSzljZjVXNEc4Z2NaOXh1d0p2RzFlN3dOazhLQ2d0IiwibmJmIjoxMjYyMzA0MDAwLCJpYXQiOjEyNjIzMDQwMDAsImp0aSI6InVybjp1dWlkOjEyM2U0NTY3LWU4OWItMTJkMy1hNDU2LTQyNjYxNDE3NDAwMCIsInZjIjp7IkBjb250ZXh0IjpbImh0dHBzOi8vd3d3LnczLm9yZy9ucy9jcmVkZW50aWFscy92MiIsImh0dHBzOi8vcHVybC5pbXNnbG9iYWwub3JnL3NwZWMvb2IvdjNwMC9jb250ZXh0LTMuMC4zLmpzb24iLCJodHRwczovL3B1cmwuaW1zZ2xvYmFsLm9yZy9zcGVjL29iL3YzcDAvZXh0ZW5zaW9ucy5qc29uIix7ImxvZ29fdXJpIjp7IkBpZCI6Imh0dHBzOi8vd3d3LmlhbmEub3JnL2Fzc2lnbm1lbnRzL2p3dCNsb2dvX3VyaSIsIkB0eXBlIjoiQGlkIn19XSwiaWQiOiJ1cm46dXVpZDoxMjNlNDU2Ny1lODliLTEyZDMtYTQ1Ni00MjY2MTQxNzQwMDAiLCJ0eXBlIjpbIlZlcmlmaWFibGVDcmVkZW50aWFsIiwiT3BlbkJhZGdlQ3JlZGVudGlhbCJdLCJpc3N1ZXIiOnsidHlwZSI6IlByb2ZpbGUiLCJuYW1lIjoiVW5pQ29yZSIsImlkIjoiZGlkOmtleTp6Nk1rZ0U4NE5DTXBNZUF4OWpLOWNmNVc0RzhnY1o5eHV3SnZHMWU3d05rOEtDZ3QifSwibmFtZSI6IlRlYW13b3JrIEJhZGdlIiwibG9nb191cmkiOiJodHRwczovL3d3dy5pbXBpZXJjZS5jb20vZXh0ZXJuYWwvaW1waWVyY2UtbG9nby5wbmciLCJjcmVkZW50aWFsU3ViamVjdCI6eyJ0eXBlIjpbIkFjaGlldmVtZW50U3ViamVjdCJdLCJhY2hpZXZlbWVudCI6eyJpZCI6Imh0dHBzOi8vZXhhbXBsZS5jb20vYWNoaWV2ZW1lbnRzLzIxc3QtY2VudHVyeS1za2lsbHMvdGVhbXdvcmsiLCJ0eXBlIjoiQWNoaWV2ZW1lbnQiLCJjcml0ZXJpYSI6eyJuYXJyYXRpdmUiOiJUZWFtIG1lbWJlcnMgYXJlIG5vbWluYXRlZCBmb3IgdGhpcyBiYWRnZSBieSB0aGVpciBwZWVycyBhbmQgcmVjb2duaXplZCB1cG9uIHJldmlldyBieSBFeGFtcGxlIENvcnAgbWFuYWdlbWVudC4ifSwiZGVzY3JpcHRpb24iOiJUaGlzIGJhZGdlIHJlY29nbml6ZXMgdGhlIGRldmVsb3BtZW50IG9mIHRoZSBjYXBhY2l0eSB0byBjb2xsYWJvcmF0ZSB3aXRoaW4gYSBncm91cCBlbnZpcm9ubWVudC4iLCJuYW1lIjoiVGVhbXdvcmsifSwiaWQiOiJkaWQ6a2V5Ono2TWtnRTg0TkNNcE1lQXg5aks5Y2Y1VzRHOGdjWjl4dXdKdkcxZTd3Tms4S0NndCJ9LCJpc3N1YW5jZURhdGUiOiIyMDEwLTAxLTAxVDAwOjAwOjAwWiIsInZhbGlkRnJvbSI6IjIwMTAtMDEtMDFUMDA6MDA6MDBaIiwiY3JlZGVudGlhbFN0YXR1cyI6eyJ0eXBlIjoic3RhdHVzbGlzdCtqd3QiLCJpZCI6Imh0dHBzOi8vbXktZG9tYWluLmV4YW1wbGUub3JnL2lldGYtb2F1dGgtdG9rZW4tc3RhdHVzLWxpc3QvMCIsInVyaSI6Imh0dHBzOi8vbXktZG9tYWluLmV4YW1wbGUub3JnL2lldGYtb2F1dGgtdG9rZW4tc3RhdHVzLWxpc3QvMCIsImlkeCI6MTIzfX0sInN0YXR1cyI6eyJzdGF0dXNfbGlzdCI6eyJpZHgiOjEyMywidXJpIjoiaHR0cHM6Ly9teS1kb21haW4uZXhhbXBsZS5vcmcvaWV0Zi1vYXV0aC10b2tlbi1zdGF0dXMtbGlzdC8wIn19fQ.Ok_SnmCAoY3AoKZjF1odM4_HnbTlYWD-Z5EMRqRwI-GjJKMrohDaZqJgXOsOvxtXfPHoJGUm1nUKhRX5seKnDw";
    pub const JWT_VC_JSON_ELM_JWT: &str = "eyJ0eXAiOiJKV1QiLCJhbGciOiJFZERTQSIsImtpZCI6ImRpZDprZXk6ejZNa2dFODROQ01wTWVBeDlqSzljZjVXNEc4Z2NaOXh1d0p2RzFlN3dOazhLQ2d0I3o2TWtnRTg0TkNNcE1lQXg5aks5Y2Y1VzRHOGdjWjl4dXdKdkcxZTd3Tms4S0NndCJ9.eyJpc3MiOiJkaWQ6a2V5Ono2TWtnRTg0TkNNcE1lQXg5aks5Y2Y1VzRHOGdjWjl4dXdKdkcxZTd3Tms4S0NndCIsInN1YiI6ImRpZDprZXk6ejZNa2dFODROQ01wTWVBeDlqSzljZjVXNEc4Z2NaOXh1d0p2RzFlN3dOazhLQ2d0IiwibmJmIjoxMjYyMzA0MDAwLCJpYXQiOjEyNjIzMDQwMDAsImp0aSI6InVybjp1dWlkOjEyM2U0NTY3LWU4OWItMTJkMy1hNDU2LTQyNjYxNDE3NDAwMCIsInZjIjp7IkBjb250ZXh0IjpbImh0dHBzOi8vd3d3LnczLm9yZy8yMDE4L2NyZWRlbnRpYWxzL3YxIiwiaHR0cHM6Ly93d3cudzMub3JnL25zL2NyZWRlbnRpYWxzL3YyIix7ImxvZ29fdXJpIjp7IkBpZCI6Imh0dHBzOi8vd3d3LmlhbmEub3JnL2Fzc2lnbm1lbnRzL2p3dCNsb2dvX3VyaSIsIkB0eXBlIjoiQGlkIn19XSwidHlwZSI6WyJWZXJpZmlhYmxlQ3JlZGVudGlhbCIsIkV1cm9wZWFuRGlnaXRhbENyZWRlbnRpYWwiXSwiaWQiOiJ1cm46dXVpZDoxMjNlNDU2Ny1lODliLTEyZDMtYTQ1Ni00MjY2MTQxNzQwMDAiLCJjcmVkZW50aWFsU3ViamVjdCI6eyJmaXJzdF9uYW1lIjoiRmVycmlzIiwibGFzdF9uYW1lIjoiUnVzdGFjZWFuIiwiaWQiOiJkaWQ6a2V5Ono2TWtnRTg0TkNNcE1lQXg5aks5Y2Y1VzRHOGdjWjl4dXdKdkcxZTd3Tms4S0NndCJ9LCJpc3N1ZXIiOnsibmFtZSI6IlVuaUNvcmUiLCJpZCI6ImRpZDprZXk6ejZNa2dFODROQ01wTWVBeDlqSzljZjVXNEc4Z2NaOXh1d0p2RzFlN3dOazhLQ2d0In0sIm5hbWUiOiJFdXJvcGVhbiBEaWdpdGFsIENyZWRlbnRpYWwiLCJsb2dvX3VyaSI6Imh0dHBzOi8vd3d3LmltcGllcmNlLmNvbS9leHRlcm5hbC9pbXBpZXJjZS1sb2dvLnBuZyIsImNyZWRlbnRpYWxQcm9maWxlcyI6e30sImRpc3BsYXlQYXJhbWV0ZXIiOnsidGl0bGUiOnsiZW4iOiJFdXJvcGVhbiBEaWdpdGFsIENyZWRlbnRpYWwifSwicHJpbWFyeUxhbmd1YWdlIjp7fSwibGFuZ3VhZ2UiOnt9LCJpbmRpdmlkdWFsRGlzcGxheSI6eyJsYW5ndWFnZSI6e30sImRpc3BsYXlEZXRhaWwiOnsicGFnZSI6MSwiaW1hZ2UiOnsiY29udGVudCI6IltQTEFDRUhPTERFUl0iLCJjb250ZW50RW5jb2RpbmciOnt9LCJjb250ZW50VHlwZSI6e319fX19LCJjcmVkZW50aWFsU2NoZW1hIjp7ImlkIjoiaHR0cHM6Ly9ldWRpdy5vcmcvY3JlZGVudGlhbHMvc2NoZW1hcy9FdXJvcGVhbkRpZ2l0YWxDcmVkZW50aWFsVjNfMy5qc29uIiwidHlwZSI6Ikpzb25TY2hlbWEifSwiaXNzdWFuY2VEYXRlIjoiMjAxMC0wMS0wMVQwMDowMDowMFoiLCJ2YWxpZEZyb20iOiIyMDEwLTAxLTAxVDAwOjAwOjAwWiIsImNyZWRlbnRpYWxTdGF0dXMiOnsidHlwZSI6IkNyZWRlbnRpYWxTdGF0dXMiLCJpZCI6Imh0dHBzOi8vbXktZG9tYWluLmV4YW1wbGUub3JnL2lldGYtb2F1dGgtdG9rZW4tc3RhdHVzLWxpc3QvMCIsInVyaSI6Imh0dHBzOi8vbXktZG9tYWluLmV4YW1wbGUub3JnL2lldGYtb2F1dGgtdG9rZW4tc3RhdHVzLWxpc3QvMCIsImlkeCI6MTIzfSwiaXNzdWVkIjoiMjAxMC0wMS0wMVQwMDowMDowMFoifSwic3RhdHVzIjp7InN0YXR1c19saXN0Ijp7ImlkeCI6MTIzLCJ1cmkiOiJodHRwczovL215LWRvbWFpbi5leGFtcGxlLm9yZy9pZXRmLW9hdXRoLXRva2VuLXN0YXR1cy1saXN0LzAifX19.9fTT-VqaKelZTmAt9EFBO86OMhdD2VSxtXdcR59kTvP9GpQFhSXZABgEhqxZh9dQPbd-5kKxTaGZHDBc11oLAw";

    lazy_static! {
        pub static ref JWT_VC_JSON_OBv3_CREDENTIAL_CONFIGURATION: CredentialConfigurationsSupportedObject =
            CredentialConfigurationsSupportedObject {
                credential_format: CredentialFormats::JwtVcJson(Parameters {
                    parameters: (CredentialDefinition {
                        type_: vec!["VerifiableCredential".to_string(), "OpenBadgeCredential".to_string()],
                    })
                    .into(),
                }),
                cryptographic_binding_methods_supported: vec!["did:key".to_string(), "did:jwk".to_string(),],
                credential_signing_alg_values_supported: vec![AlgIdentifier::String("EdDSA".to_string())],
                proof_types_supported: HashMap::from_iter(vec![(
                    ProofType::Jwt,
                    KeyProofMetadata {
                        proof_signing_alg_values_supported: vec![AlgIdentifier::String("EdDSA".to_string())],
                    },
                )]),
                credential_metadata: Some(CredentialMetadata {
                    display: Some(vec![CredentialConfigurationsSupportedDisplay {
                        name: "Teamwork Badge".to_string(),
                        locale: None,
                        logo: Some(Logo {
                            uri: "https://www.impierce.com/external/impierce-logo.png".parse().unwrap(),
                            alt_text: Some("Impierce Logo".to_string()),
                        }),
                        description: None,
                        background_image: None,
                        background_color: None,
                        text_color: None,
                    }]),
                    claims: None,
                }),
                ..Default::default()
            };
        pub static ref JWT_VC_JSON_ELM_CREDENTIAL_CONFIGURATION: CredentialConfigurationsSupportedObject =
            CredentialConfigurationsSupportedObject {
                credential_format: CredentialFormats::JwtVcJson(Parameters {
                    parameters: (CredentialDefinition {
                        type_: vec!["VerifiableCredential".to_string(), "EuropeanDigitalCredential".to_string()],
                    })
                    .into()
                }),
                cryptographic_binding_methods_supported: vec!["did:jwk".to_string(), "did:key".to_string(),],
                credential_signing_alg_values_supported: vec![
                    AlgIdentifier::String("ES256".to_string()),
                    AlgIdentifier::String("EdDSA".to_string())
                ],
                proof_types_supported: HashMap::from_iter(vec![(
                    ProofType::Jwt,
                    KeyProofMetadata {
                        proof_signing_alg_values_supported: vec![
                            AlgIdentifier::String("ES256".to_string()),
                            AlgIdentifier::String("EdDSA".to_string())
                        ],
                    },
                )]),
                credential_metadata: Some(CredentialMetadata {
                    display: Some(vec![CredentialConfigurationsSupportedDisplay {
                        name: "European Digital Credential".to_string(),
                        locale: Some("en".to_string()),
                        logo: Some(Logo {
                            uri: "https://www.impierce.com/external/impierce-logo.png".parse().unwrap(),
                            alt_text: Some("Impierce Logo".to_string()),
                        }),
                        description: None,
                        background_image: None,
                        background_color: None,
                        text_color: None,
                    }]),
                    claims: None,
                }),
                ..Default::default()
            };
        pub static ref JWT_VC_JSON_VC1_1_CREDENTIAL_CONFIGURATION: CredentialConfigurationsSupportedObject =
            CredentialConfigurationsSupportedObject {
                credential_format: CredentialFormats::JwtVcJson(Parameters {
                    parameters: (CredentialDefinition {
                        type_: vec!["VerifiableCredential".to_string()],
                    })
                    .into()
                }),
                cryptographic_binding_methods_supported: vec!["did:jwk".to_string(), "did:key".to_string(),],
                credential_signing_alg_values_supported: vec![AlgIdentifier::String("EdDSA".to_string())],
                proof_types_supported: HashMap::from_iter(vec![(
                    ProofType::Jwt,
                    KeyProofMetadata {
                        proof_signing_alg_values_supported: vec![
                            AlgIdentifier::String("ES256".to_string()),
                            AlgIdentifier::String("EdDSA".to_string())
                        ],
                    },
                )]),
                credential_metadata: Some(CredentialMetadata {
                    display: Some(vec![CredentialConfigurationsSupportedDisplay {
                        name: "Verifiable Credential".to_string(),
                        locale: Some("en".to_string()),
                        logo: Some(Logo {
                            uri: "https://www.impierce.com/external/impierce-logo.png".parse().unwrap(),
                            alt_text: Some("Impierce Logo".to_string()),
                        }),
                        description: None,
                        background_image: None,
                        background_color: None,
                        text_color: None,
                    }]),
                    claims: None,
                }),
                ..Default::default()
            };
        pub static ref DC_SD_JWT_CREDENTIAL_CONFIGURATION: CredentialConfigurationsSupportedObject =
            CredentialConfigurationsSupportedObject {
                credential_format: CredentialFormats::DcSdJwt(Parameters {
                    parameters: ("http://localhost:3033/vct/U0QtSldU/0".to_string()).into()
                }),
                cryptographic_binding_methods_supported: vec!["did:jwk".to_string(), "did:key".to_string(),],
                credential_signing_alg_values_supported: vec![
                    AlgIdentifier::String("ES256".to_string()),
                    AlgIdentifier::String("EdDSA".to_string())
                ],
                proof_types_supported: HashMap::from_iter(vec![(
                    ProofType::Jwt,
                    KeyProofMetadata {
                        proof_signing_alg_values_supported: vec![
                            AlgIdentifier::String("ES256".to_string()),
                            AlgIdentifier::String("EdDSA".to_string())
                        ],
                    },
                )]),
                credential_metadata: Some(CredentialMetadata {
                    display: Some(vec![CredentialConfigurationsSupportedDisplay {
                        name: "SD-JWT Credential".to_string(),
                        locale: Some("en".to_string()),
                        logo: Some(Logo {
                            uri: "https://www.impierce.com/external/impierce-logo.png".parse().unwrap(),
                            alt_text: Some("Impierce Logo".to_string()),
                        }),
                        description: None,
                        background_image: None,
                        background_color: None,
                        text_color: None,
                    }]),
                    claims: None
                }),
                ..Default::default()
            };
        pub static ref VC2_SD_JWT_CREDENTIAL_CONFIGURATION: CredentialConfigurationsSupportedObject =
            CredentialConfigurationsSupportedObject {
                credential_format: CredentialFormats::VcSdJwt(Parameters {
                    parameters: (vc_sd_jwt::CredentialDefinition {
                        type_: vec!["VerifiableCredential".to_string()],
                    })
                    .into()
                }),
                cryptographic_binding_methods_supported: vec!["did:jwk".to_string(), "did:key".to_string(),],
                credential_signing_alg_values_supported: vec![
                    AlgIdentifier::String("ES256".to_string()),
                    AlgIdentifier::String("EdDSA".to_string())
                ],
                proof_types_supported: HashMap::from_iter(vec![(
                    ProofType::Jwt,
                    KeyProofMetadata {
                        proof_signing_alg_values_supported: vec![
                            AlgIdentifier::String("ES256".to_string()),
                            AlgIdentifier::String("EdDSA".to_string())
                        ],
                    },
                )]),
                credential_metadata: Some(CredentialMetadata {
                    display: Some(vec![CredentialConfigurationsSupportedDisplay {
                        name: "VCDM2.0 SD-JWT Credential".to_string(),
                        locale: Some("en".to_string()),
                        logo: Some(Logo {
                            uri: "https://www.impierce.com/external/impierce-logo.png".parse().unwrap(),
                            alt_text: Some("Impierce Logo".to_string()),
                        }),
                        description: None,
                        background_image: None,
                        background_color: None,
                        text_color: None,
                    }]),
                    claims: None
                }),
                ..Default::default()
            };
        pub static ref ELM_SD_JWT_CREDENTIAL_CONFIGURATION: CredentialConfigurationsSupportedObject =
            CredentialConfigurationsSupportedObject {
                credential_format: CredentialFormats::VcSdJwt(Parameters {
                    parameters: (vc_sd_jwt::CredentialDefinition {
                        type_: vec!["VerifiableCredential".to_string(), "EuropeanDigitalCredential".to_string()],
                    })
                    .into()
                }),
                cryptographic_binding_methods_supported: vec!["did:jwk".to_string(), "did:key".to_string(),],
                credential_signing_alg_values_supported: vec![
                    AlgIdentifier::String("ES256".to_string()),
                    AlgIdentifier::String("EdDSA".to_string())
                ],
                proof_types_supported: HashMap::from_iter(vec![(
                    ProofType::Jwt,
                    KeyProofMetadata {
                        proof_signing_alg_values_supported: vec![
                            AlgIdentifier::String("ES256".to_string()),
                            AlgIdentifier::String("EdDSA".to_string())
                        ],
                    },
                )]),
                credential_metadata: Some(CredentialMetadata {
                    display: Some(vec![CredentialConfigurationsSupportedDisplay {
                        name: "European Digital Credential".to_string(),
                        locale: Some("en".to_string()),
                        logo: Some(Logo {
                            uri: "https://www.impierce.com/external/impierce-logo.png".parse().unwrap(),
                            alt_text: Some("Impierce Logo".to_string()),
                        }),
                        description: None,
                        background_image: None,
                        background_color: None,
                        text_color: None,
                    }]),
                    claims: None
                }),
                ..Default::default()
            };
        pub static ref OBv3_SD_JWT_CREDENTIAL_CONFIGURATION: CredentialConfigurationsSupportedObject =
            CredentialConfigurationsSupportedObject {
                credential_format: CredentialFormats::VcSdJwt(Parameters {
                    parameters: (vc_sd_jwt::CredentialDefinition {
                        type_: vec!["VerifiableCredential".to_string(), "OpenBadgeCredential".to_string()],
                    })
                    .into()
                }),
                cryptographic_binding_methods_supported: vec!["did:jwk".to_string(), "did:key".to_string(),],
                credential_signing_alg_values_supported: vec![
                    AlgIdentifier::String("ES256".to_string()),
                    AlgIdentifier::String("EdDSA".to_string())
                ],
                proof_types_supported: HashMap::from_iter(vec![(
                    ProofType::Jwt,
                    KeyProofMetadata {
                        proof_signing_alg_values_supported: vec![
                            AlgIdentifier::String("ES256".to_string()),
                            AlgIdentifier::String("EdDSA".to_string())
                        ],
                    },
                )]),
                credential_metadata: Some(CredentialMetadata {
                    display: Some(vec![CredentialConfigurationsSupportedDisplay {
                        name: "Teamwork Badge".to_string(),
                        locale: Some("en".to_string()),
                        logo: Some(Logo {
                            uri: "https://www.impierce.com/external/impierce-logo.png".parse().unwrap(),
                            alt_text: Some("Impierce Logo".to_string()),
                        }),
                        description: None,
                        background_image: None,
                        background_color: None,
                        text_color: None,
                    }]),
                    claims: None
                }),
                ..Default::default()
            };

        // This is used for the DC SD-JWT, VC 1.1 and 2.0 test cases.
        pub static ref BASIC_CREDENTIAL_SUBJECT: serde_json::Value = json!(
            {
                "credentialSubject": {
                    "first_name": "Ferris",
                    "last_name": "Rustacean"
                }
            }
        );
        pub static ref OPENBADGE_CREDENTIAL_SUBJECT: serde_json::Value = json!(
            {
                "id": "https://example.com/credentials/3527",
                "credentialSubject": {
                    "type": [ "AchievementSubject" ],
                    "achievement": {
                              "id": "https://example.com/achievements/21st-century-skills/teamwork",
                              "type": "Achievement",
                              "criteria": {
                                  "narrative": "Team members are nominated for this badge by their peers and recognized upon review by Example Corp management."
                              },
                              "description": "This badge recognizes the development of the capacity to collaborate within a group environment.",
                              "name": "Teamwork"
                          }
                  }
            }
        );
        pub static ref UNSIGNED_OPENBADGE_CREDENTIAL: serde_json::Value = json!({
          "@context": [
            "https://www.w3.org/ns/credentials/v2",
            "https://purl.imsglobal.org/spec/ob/v3p0/context-3.0.3.json",
            "https://purl.imsglobal.org/spec/ob/v3p0/extensions.json",
            {
              "logo_uri": {
                "@id": "https://www.iana.org/assignments/jwt#logo_uri",
                "@type": "@id"
              }
            }
          ],
          "id": format!("urn:uuid:{CREDENTIAL_ID}"),
          "type": ["VerifiableCredential", "OpenBadgeCredential"],
          "issuer": {
            "type": "Profile",
            "name": "UniCore"
          },
          "name": "Teamwork Badge",
          "logo_uri": "https://www.impierce.com/external/impierce-logo.png",
          "credentialSubject": OPENBADGE_CREDENTIAL_SUBJECT["credentialSubject"].clone(),
        });
        pub static ref UNSIGNED_VC1_1_CREDENTIAL: serde_json::Value = json!({
          "@context": [
            "https://www.w3.org/2018/credentials/v1",
            {
              "logo_uri": {
                "@id": "https://www.iana.org/assignments/jwt#logo_uri",
                "@type": "@id"
              }
            }
          ],
          "id": format!("urn:uuid:{CREDENTIAL_ID}"),
          "type": [ "VerifiableCredential" ],
          "credentialSubject": BASIC_CREDENTIAL_SUBJECT["credentialSubject"].clone(),
          "issuer": {
            "name": "UniCore"
          },
          "name": "Verifiable Credential",
          "logo_uri": "https://www.impierce.com/external/impierce-logo.png"
        });
        pub static ref UNSIGNED_DC_SD_JWT_CREDENTIAL: serde_json::Value = json!({
            "vct": "http://localhost:3033/vct/U0QtSldU/0",
            "first_name": "Ferris",
            "last_name": "Rustacean"
        });
        pub static ref UNSIGNED_VC2_SD_JWT_CREDENTIAL: serde_json::Value = json!({
          "@context": [
            "https://www.w3.org/ns/credentials/v2",
            {
              "logo_uri": {
                "@id": "https://www.iana.org/assignments/jwt#logo_uri",
                "@type": "@id"
              }
            }
          ],
          "id": format!("urn:uuid:{CREDENTIAL_ID}"),
          "type": [ "VerifiableCredential" ],
          "credentialSubject": BASIC_CREDENTIAL_SUBJECT["credentialSubject"].clone(),
          "issuer": {
            "name": "UniCore"
          },
          "name": "VCDM2.0 SD-JWT Credential",
          "logo_uri": "https://www.impierce.com/external/impierce-logo.png"
        });
        pub static ref UNSIGNED_ELM_CREDENTIAL: serde_json::Value = json!({
            "@context": [
                "https://www.w3.org/2018/credentials/v1",
                "https://www.w3.org/ns/credentials/v2",
                {
                    "logo_uri": {
                        "@id": "https://www.iana.org/assignments/jwt#logo_uri",
                        "@type": "@id"
                    }
                }
            ],
            "type": [
                "VerifiableCredential",
                "EuropeanDigitalCredential"
            ],
            "id": format!("urn:uuid:{CREDENTIAL_ID}"),
            "credentialSubject": {
                "first_name": "Ferris",
                "last_name": "Rustacean"
            },
            "issuer": {
                "name": "UniCore"
            },
            "name": "European Digital Credential",
            "logo_uri": "https://www.impierce.com/external/impierce-logo.png",
            "credentialProfiles": {},
            "displayParameter": {
                "title": {
                    "en": "European Digital Credential"
                },
                "primaryLanguage": {},
                "language": {},
                "individualDisplay": {
                    "language": {},
                    "displayDetail": {
                        "page": 1,
                        "image": {
                            "content": "[PLACEHOLDER]",
                            "contentEncoding": {},
                            "contentType": {}
                        }
                    }
                }
            },
            "credentialSchema": {
                "id": "https://eudiw.org/credentials/schemas/EuropeanDigitalCredentialV3_3.json",
                "type": "JsonSchema"
            }
        });
    }
}
