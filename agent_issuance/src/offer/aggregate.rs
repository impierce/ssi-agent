use agent_shared::config::{config, get_all_enabled_signing_algorithms_supported};
use agent_shared::sensitive_logging::sensitive;
use cqrs_es::{event_sink::EventSink, Aggregate};
use oid4vc_core::Validator;
use oid4vci::credential_issuer::{CredentialIssuer, ProofKey};
use oid4vci::credential_offer::{
    AuthorizationCode, CredentialOffer, CredentialOfferParameters, GrantType, Grants, PreAuthorizedCode,
};
use oid4vci::credential_response::{CredentialResponse, CredentialResponseObject, CredentialResponseType};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::Arc;
use tracing::debug;
use url::Url;

use crate::offer::command::OfferCommand;
use crate::offer::error::OfferError::{self, *};
use crate::offer::event::OfferEvent;
use crate::services::IssuanceServices;
use crate::utils::generate_tx_code::generate_tx_code;
use oid4vci::credential_offer::CredentialConfigurationIds;
use oid4vci::credential_request::CredentialIdentifierOrCredentialConfigurationId;

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq, utoipa::ToSchema)]
pub enum Status {
    #[default]
    Created,
    Pending,
    Issued,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, utoipa::ToSchema)]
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
    pub status: Status,
    pub tx_code: Option<String>,
    pub delivery_options: Option<DeliveryOptions>,
    pub offer_link: Option<Url>,
    #[serde(default)]
    pub successful_issuances: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, utoipa::ToSchema)]
pub struct DeliveryOptions {
    pub recipient_email: Option<String>,
}

// Delivery methods for sending the credential offer. Not to be confused
// with the DeliveryOptions struct, which is used when creating the offer.
#[derive(Clone, Debug, Deserialize, Serialize)]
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

impl Aggregate for Offer {
    type Command = OfferCommand;
    type Event = OfferEvent;
    type Error = OfferError;
    type Services = Arc<IssuanceServices>;

    const TYPE: &'static str = "offer";

    async fn handle(
        &mut self,
        command: Self::Command,
        services: &Self::Services,
        sink: &EventSink<Self>,
    ) -> Result<(), Self::Error> {
        use OfferCommand::*;
        use OfferEvent::*;

        let events: Vec<Self::Event> = match command {
            CreateCredentialOffer {
                offer_id,
                grant_types,
                template_ids,
                tx_code_constraints,
                delivery_options,
            } => {
                let credential_issuer = config().public_url.clone();

                #[cfg(feature = "test_utils")]
                let pre_authorized_code = test_utils::pre_authorized_code().await;
                #[cfg(not(feature = "test_utils"))]
                let pre_authorized_code = agent_shared::generate_random_string();

                let grants = Grants {
                    authorization_code: grant_types.contains(&GrantType::AuthorizationCode).then(|| {
                        AuthorizationCode {
                            issuer_state: Some(offer_id.clone()),
                            authorization_server: None,
                        }
                    }),
                    pre_authorized_code: grant_types.contains(&GrantType::PreAuthorizedCode).then(|| {
                        PreAuthorizedCode {
                            pre_authorized_code: pre_authorized_code.clone(),
                            tx_code: tx_code_constraints.clone(),
                            ..Default::default()
                        }
                    }),
                };

                // If TxCode constraints are provided, generate a transaction code.
                let tx_code = tx_code_constraints.as_ref().map(generate_tx_code);

                let credential_offer = CredentialOffer::CredentialOffer(Box::new(CredentialOfferParameters {
                    credential_issuer: credential_issuer.clone().into(),
                    credential_configuration_ids: CredentialConfigurationIds::try_new(template_ids)
                        .map_err(|_| OfferError::MissingCredentialConfigurationIdsError)?,
                    grants: Some(grants),
                }));

                let mut credential_offer_uri = config().credential_offer_uri.clone();
                if let Ok(mut path_segments) = credential_offer_uri.path_segments_mut() {
                    path_segments.pop_if_empty();
                    path_segments.push(&offer_id);
                }

                let credential_offer_uri = CredentialOffer::CredentialOfferUri(credential_offer_uri);

                let form_url_encoded_credential_offer = if config().credential_offer_by_value_enabled {
                    credential_offer.to_string()
                } else {
                    credential_offer_uri.to_string()
                };

                let mut events = vec![
                    CredentialOfferCreated {
                        offer_id: offer_id.clone(),
                        grant_types,
                        credential_offer_uri,
                        credential_offer: credential_offer.clone(),
                        pre_authorized_code,
                        status: Status::Created,
                        tx_code: tx_code.clone(),
                        delivery_options: delivery_options.clone(),
                    },
                    FormUrlEncodedCredentialOfferCreated {
                        offer_id: offer_id.clone(),
                        form_url_encoded_credential_offer: form_url_encoded_credential_offer.clone(),
                        status: Status::Pending,
                    },
                ];

                // Emit TxCodeGenerated event if a transaction code was generated
                if let Some(tx_code_value) = tx_code {
                    events.push(TxCodeGenerated {
                        offer_id: offer_id.clone(),
                        tx_code: tx_code_value,
                        delivery_options: delivery_options.clone(),
                    });
                }

                Ok(events)
            }
            AddCredentials {
                offer_id,
                credential_ids,
                template_ids,
            } => {
                let mut credential_offer = self
                    .credential_offer
                    .clone()
                    .ok_or_else(|| MissingCredentialOfferError)?;

                if let CredentialOffer::CredentialOffer(credential_offer) = &mut credential_offer {
                    // Deduplicate template_ids to ensure uniqueness
                    let credential_configuration_id_set: HashSet<String> = credential_offer
                        .credential_configuration_ids
                        .iter()
                        .cloned()
                        .chain(template_ids)
                        .collect();

                    credential_offer.credential_configuration_ids =
                        CredentialConfigurationIds::try_new(credential_configuration_id_set.into_iter().collect())
                            .map_err(|_| MissingCredentialConfigurationIdsError)?;
                } else {
                    unreachable!();
                }

                let mut events = vec![CredentialsAdded {
                    offer_id: offer_id.clone(),
                    credential_ids: credential_ids.clone(),
                    credential_offer: credential_offer.clone(),
                }];

                // If Credential Offer by Value is enabled, the form URL encoded Credential Offer needs to be updated.
                if config().credential_offer_by_value_enabled {
                    let form_url_encoded_credential_offer = credential_offer.to_string();
                    events.push(FormUrlEncodedCredentialOfferCreated {
                        offer_id: offer_id.clone(),
                        form_url_encoded_credential_offer,
                        status: Status::Pending,
                    })
                }

                Ok(events)
            }
            SendCredentialOffer {
                offer_id,
                delivery_method,
            } => {
                let form_url_encoded_credential_offer = self
                    .form_url_encoded_credential_offer
                    .as_ref()
                    .ok_or_else(|| MissingCredentialOfferError)?
                    .clone();

                match delivery_method {
                    DeliveryMethod::TargetUrl { target_url } => {
                        let client = reqwest::Client::new();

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
                            %offer_id,
                            target_host = target_url.host_str(),
                            target = sensitive(&target),
                            "Sending credential offer"
                        );

                        let response = client.get(target).send().await.map_err(SendCredentialOfferError)?;
                        // Redirects are followed; a final `304` or other non-2xx response is not a delivery.
                        if !response.status().is_success() {
                            return Err(CredentialOfferNotAcceptedError(response.status().as_u16()));
                        }

                        Ok(vec![CredentialOfferSent {
                            offer_id,
                            target_url,
                            status: Status::Pending,
                        }])
                    }
                    DeliveryMethod::Email { recipient_email } => {
                        debug!(
                            %offer_id,
                            recipient_email = sensitive(&recipient_email),
                            "Sending credential offer via email"
                        );

                        // TODO: Remove this client-side logic.
                        let offer_link = config()
                            .public_url
                            .join(&format!("public/offers/{}", offer_id))
                            .expect("Failed to construct offer link URL");

                        Ok(vec![CredentialOfferEmailSent {
                            offer_id,
                            recipient_email,
                            form_url_encoded_credential_offer,
                            offer_link,
                            status: Status::Pending,
                        }])
                    }
                }
            }
            VerifyCredentialRequest {
                offer_id,
                credential_issuer_metadata,
                authorization_server_metadata,
                credential_request,
                is_public_offer,
            } => {
                let credential_offer = self
                    .credential_offer
                    .clone()
                    .ok_or_else(|| MissingCredentialOfferError)?;

                let request_configuration_id =
                    if let CredentialIdentifierOrCredentialConfigurationId::CredentialConfigurationId(
                        request_configuration_id,
                    ) = credential_request.credential_identifier_or_credential_configuration_id
                    {
                        request_configuration_id
                    } else {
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
                    subject: services.issuer.clone(),
                    metadata: *credential_issuer_metadata,
                    authorization_server_metadata: *authorization_server_metadata,
                };

                let validated_proofs = credential_issuer
                    .validate_proofs_for_configuration(
                        credential_request.proofs.ok_or(MissingProofError)?,
                        Validator::Subject(services.issuer.clone()),
                        &request_configuration_id,
                        &get_all_enabled_signing_algorithms_supported(),
                    )
                    .await
                    .map_err(|e| InvalidProofError(e.to_string()))?;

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
                    && self
                        .subject_id
                        .as_deref()
                        .is_some_and(|holder| did(holder) != subject_id)
                {
                    return Err(HolderMismatchError);
                }

                Ok(vec![CredentialRequestVerified {
                    offer_id,
                    subject_id: Some(subject_id),
                }])
            }
            CreateCredentialResponse {
                offer_id,
                mut signed_credentials,
            } => {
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

                Ok(vec![CredentialResponseCreated {
                    offer_id,
                    credential_response,
                    status: Status::Issued,
                }])
            }
        }?;

        for event in events {
            sink.write(event, self).await;
        }

        Ok(())
    }

    fn apply(&mut self, event: Self::Event) {
        use OfferEvent::*;

        match event {
            CredentialOfferCreated {
                offer_id,
                grant_types,
                credential_offer,
                credential_offer_uri,
                pre_authorized_code,
                status,
                tx_code,
                delivery_options: _,
            } => {
                self.offer_id = offer_id;
                self.grant_types = grant_types;
                self.credential_offer.replace(credential_offer);
                self.credential_offer_uri.replace(credential_offer_uri);
                self.pre_authorized_code = pre_authorized_code;
                self.status = status;
                self.tx_code = tx_code;
                self.delivery_options = None;
            }
            CredentialsAdded {
                offer_id,
                credential_ids,
                credential_offer,
            } => {
                self.offer_id = offer_id;
                // The event carries only the IDs added by this command, so extend rather than replace.
                for credential_id in credential_ids {
                    if !self.credential_ids.contains(&credential_id) {
                        self.credential_ids.push(credential_id);
                    }
                }
                self.credential_offer.replace(credential_offer);
            }
            FormUrlEncodedCredentialOfferCreated {
                offer_id,
                form_url_encoded_credential_offer,
                status,
            } => {
                self.offer_id = offer_id;
                self.form_url_encoded_credential_offer
                    .replace(form_url_encoded_credential_offer);
                self.status = status;
            }
            CredentialOfferSent { .. } => {}
            CredentialOfferEmailSent { .. } => {}
            CredentialRequestVerified { subject_id, .. } => {
                self.subject_id = subject_id;
            }
            CredentialResponseCreated {
                credential_response,
                status,
                ..
            } => {
                self.credential_response.replace(credential_response);
                self.status = status;
                self.successful_issuances = self.successful_issuances.saturating_add(1);
            }
            TxCodeGenerated { tx_code, .. } => {
                self.tx_code.replace(tx_code);
            }
        }
    }
}

/// The DID of a DID URL: what precedes its path, query and fragment.
fn did(did_url: &str) -> &str {
    did_url.split(['/', '?', '#']).next().unwrap_or(did_url)
}

#[cfg(test)]
#[allow(unused_imports)]
pub mod tests {
    use super::test_utils::*;
    use crate::credential::aggregate::test_utils::notification_id;
    use crate::{
        credential::aggregate::test_utils::JWT_VC_JSON_OBV3_JWT, offer, server_config::aggregate::test_utils::*,
    };
    use agent_secret_manager::service::Service;
    use cqrs_es::test::TestFramework;
    use identity_kit::jose::JwsAlgorithm;
    use oid4vc_core::Subject;
    use oid4vci::{
        credential_issuer::{
            authorization_server_metadata::AuthorizationServerMetadata,
            credential_issuer_metadata::CredentialIssuerMetadata,
        },
        credential_request::CredentialRequest,
    };

    use serde_json::json;

    type OfferTestFramework = TestFramework<Offer>;

    // The test `test_verify_credential_request` requires a larger stack size (32 MiB).
    // TODO: refactor test
    fn run_with_large_stack<F>(test: F)
    where
        F: FnOnce() + Send + 'static,
    {
        std::thread::Builder::new()
            .name("offer-aggregate-large-stack".to_string())
            .stack_size(32 * 1024 * 1024)
            .spawn(test)
            .expect("failed to spawn large-stack test thread")
            .join()
            .expect("large-stack test thread panicked");
    }

    #[rstest]
    #[serial_test::serial]
    #[allow(clippy::too_many_arguments)]
    #[tokio::test]
    async fn test_create_offer(
        offer_id: String,
        grant_types: Vec<GrantType>,
        #[future(awt)] pre_authorized_code: String,
        #[future(awt)] credential_offer: CredentialOffer,
        #[future(awt)] credential_offer_uri: CredentialOffer,
        #[future(awt)] form_url_encoded_credential_offer: String,
    ) {
        OfferTestFramework::with(IssuanceServices::default().await)
            .given_no_previous_events()
            .when_async(OfferCommand::CreateCredentialOffer {
                offer_id: offer_id.clone(),
                template_ids: vec!["UniversityDegree".to_string()],
                grant_types: grant_types.clone(),
                tx_code_constraints: None,
                delivery_options: None,
            })
            .await
            .then_expect_events(vec![
                OfferEvent::CredentialOfferCreated {
                    offer_id: offer_id.clone(),
                    grant_types,
                    credential_offer,
                    credential_offer_uri,
                    pre_authorized_code,
                    status: Status::Created,
                    tx_code: None,
                    delivery_options: None,
                },
                OfferEvent::FormUrlEncodedCredentialOfferCreated {
                    offer_id: offer_id.clone(),
                    form_url_encoded_credential_offer,
                    status: Status::Pending,
                },
            ]);
    }

    #[rstest]
    #[serial_test::serial]
    #[allow(clippy::too_many_arguments)]
    #[tokio::test]
    async fn test_create_offer_with_delivery_options(
        offer_id: String,
        grant_types: Vec<GrantType>,
        #[future(awt)] pre_authorized_code: String,
        #[future(awt)] credential_offer: CredentialOffer,
        #[future(awt)] credential_offer_uri: CredentialOffer,
        #[future(awt)] form_url_encoded_credential_offer: String,
        delivery_options: DeliveryOptions,
    ) {
        OfferTestFramework::with(IssuanceServices::default().await)
            .given_no_previous_events()
            .when_async(OfferCommand::CreateCredentialOffer {
                offer_id: offer_id.clone(),
                template_ids: vec!["UniversityDegree".to_string()],
                grant_types: grant_types.clone(),
                tx_code_constraints: None,
                delivery_options: Some(delivery_options.clone()),
            })
            .await
            .then_expect_events(vec![
                OfferEvent::CredentialOfferCreated {
                    offer_id: offer_id.clone(),
                    grant_types,
                    credential_offer,
                    credential_offer_uri,
                    pre_authorized_code,
                    status: Status::Created,
                    tx_code: None,
                    delivery_options: Some(delivery_options.clone()),
                },
                OfferEvent::FormUrlEncodedCredentialOfferCreated {
                    offer_id: offer_id.clone(),
                    form_url_encoded_credential_offer,
                    status: Status::Pending,
                },
            ]);
    }

    #[rstest]
    #[serial_test::serial]
    #[allow(clippy::too_many_arguments)]
    #[tokio::test]
    async fn test_add_credential(
        offer_id: String,
        grant_types: Vec<GrantType>,
        #[future(awt)] pre_authorized_code: String,
        #[future(awt)] credential_offer: CredentialOffer,
        #[future(awt)] credential_offer_uri: CredentialOffer,
        #[future(awt)] form_url_encoded_credential_offer: String,
    ) {
        OfferTestFramework::with(IssuanceServices::default().await)
            .given(vec![OfferEvent::CredentialOfferCreated {
                offer_id: offer_id.clone(),
                grant_types,
                credential_offer_uri,
                credential_offer: credential_offer.clone(),
                pre_authorized_code,
                status: Status::Created,
                tx_code: None,
                delivery_options: None,
            }])
            .when_async(OfferCommand::AddCredentials {
                offer_id: offer_id.clone(),
                credential_ids: vec!["credential-id".to_string()],
                template_ids: vec!["UniversityDegree".to_string()],
            })
            .await
            .then_expect_events(vec![
                OfferEvent::CredentialsAdded {
                    offer_id: offer_id.clone(),
                    credential_ids: vec!["credential-id".to_string()],
                    credential_offer: credential_offer.clone(),
                },
                OfferEvent::FormUrlEncodedCredentialOfferCreated {
                    offer_id,
                    form_url_encoded_credential_offer,
                    status: Status::Pending,
                },
            ]);
    }

    #[rstest]
    #[serial_test::serial]
    #[tokio::test]
    async fn test_adding_credentials_keeps_the_ones_already_in_the_offer(
        offer_id: String,
        #[future(awt)] credential_offer: CredentialOffer,
    ) {
        let mut offer = Offer::default();

        for credential_ids in [
            vec!["credential-1".to_string()],
            vec!["credential-2".to_string(), "credential-1".to_string()],
            vec!["credential-2".to_string()],
        ] {
            offer.apply(OfferEvent::CredentialsAdded {
                offer_id: offer_id.clone(),
                credential_ids,
                credential_offer: credential_offer.clone(),
            });
        }

        assert_eq!(offer.credential_ids, vec!["credential-1", "credential-2"]);
    }

    /// A DID other than the test holder's.
    const OTHER_DID: &str = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";

    #[derive(Clone, Copy, Debug)]
    enum Did {
        Holder,
        Other,
    }

    // Note: This test cannot use #[future(awt)] fixtures because rstest evaluates those fixtures
    // outside the test function body, before entering run_with_large_stack. This would cause a stack
    // overflow before the large stack is available. Instead, all fixture setup is done manually inside
    // the large-stack wrapper using the test helper functions directly.
    /// A Credential Request for an offer of `UniversityDegree`, its proof always signed with the test holder's key
    /// and claiming `iss` as its `iss`, while the offer may already belong to `offer_holder`. The holder the request
    /// is verified for is `verified_holder`; `None` if it is refused.
    #[rstest]
    #[case::iss_of_own_did(Some(Did::Holder), None, false, Some(Did::Holder))]
    #[case::iss_of_another_did_is_not_the_holder(Some(Did::Other), None, false, Some(Did::Holder))]
    #[case::no_iss(None, None, false, Some(Did::Holder))]
    #[case::same_holder_again(Some(Did::Holder), Some(Did::Holder), false, Some(Did::Holder))]
    #[case::same_holder_again_without_iss(None, Some(Did::Holder), false, Some(Did::Holder))]
    #[case::other_holder_is_refused(Some(Did::Holder), Some(Did::Other), false, None)]
    #[case::other_holder_claiming_iss_of_offer_holder_is_refused(Some(Did::Other), Some(Did::Other), false, None)]
    #[case::public_offer_takes_any_holder(Some(Did::Holder), Some(Did::Other), true, Some(Did::Holder))]
    #[serial_test::serial]
    fn test_verify_credential_request(
        #[case] iss: Option<Did>,
        #[case] offer_holder: Option<Did>,
        #[case] is_public_offer: bool,
        #[case] verified_holder: Option<Did>,
    ) {
        run_with_large_stack(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("failed to build the test runtime")
                .block_on(async move {
                let offer_id = offer_id();
                let grant_types = grant_types();
                let static_issuer_url = static_issuer_url();
                let pre_authorized_code = pre_authorized_code().await;
                let credential_offer = CredentialOffer::CredentialOffer(Box::new(CredentialOfferParameters {
                    credential_issuer: static_issuer_url.clone().into(),
                    credential_configuration_ids: CredentialConfigurationIds::try_new(vec![
                        "UniversityDegree".to_string()
                    ])
                    .expect("Credential configuration ids should not be empty in the test"),
                    grants: Some(Grants {
                        authorization_code: None,
                        pre_authorized_code: Some(PreAuthorizedCode {
                            pre_authorized_code: pre_authorized_code.clone(),
                            ..Default::default()
                        }),
                    }),
                }));
                let credential_offer_uri =
                    credential_offer_uri(credential_issuer_metadata(static_issuer_url.clone()), offer_id.clone()).await;
                let form_url_encoded_credential_offer = format!(
                        "openid-credential-offer://?credential_offer=%7B%22credential_issuer%22%3A%22https%3A%2F%2Fmy-domain.example.org%2F%22%2C%22credential_configuration_ids%22%3A%5B%22UniversityDegree%22%5D%2C%22grants%22%3A%7B%22urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Apre-authorized_code%22%3A%7B%22pre-authorized_code%22%3A%22{pre_authorized_code}%22%7D%7D%7D"
                    );
                let holder = holder().await;
                let holder_did = holder.identifier("did:key", JwsAlgorithm::EdDSA).await.unwrap();
                let did = |did: Did| match did {
                    Did::Holder => holder_did.clone(),
                    Did::Other => OTHER_DID.to_string(),
                };

                let mut proof_builder = oid4vci::Proof::builder()
                    .proof_type(oid4vci::proof::ProofType::Jwt)
                    .algorithm(JwsAlgorithm::EdDSA)
                    .signer(holder.clone())
                    .aud(static_issuer_url.to_string())
                    .iat(1571324800)
                    .subject_syntax_type("did:key");
                if let Some(iss) = iss {
                    proof_builder = proof_builder.iss(did(iss));
                }
                let oid4vci::Proof::Jwt { jwt: proof } = proof_builder.build().await.expect("Failed to build proof");
                let university_degree_credential_request = CredentialRequest {
                        credential_identifier_or_credential_configuration_id:
                            oid4vci::credential_request::CredentialIdentifierOrCredentialConfigurationId::CredentialConfigurationId(
                                "UniversityDegree".to_string(),
                            ),
                        proofs: Some(oid4vci::proofs::Proofs { jwt: vec![proof] }),
                    };
                let mut credential_issuer_metadata = credential_issuer_metadata(static_issuer_url.clone());
                credential_issuer_metadata.credential_configurations_supported.insert(
                    "UniversityDegree".to_string(),
                    crate::credential::aggregate::test_utils::JWT_VC_JSON_VC1_1_CREDENTIAL_CONFIGURATION.clone(),
                );
                let authorization_server_metadata = authorization_server_metadata(static_issuer_url);

                let mut events = vec![
                    OfferEvent::CredentialOfferCreated {
                        offer_id: offer_id.clone(),
                        grant_types,
                        credential_offer: credential_offer.clone(),
                        credential_offer_uri,
                        pre_authorized_code,
                        status: Status::Created,
                        tx_code: None,
                        delivery_options: None,
                    },
                    OfferEvent::CredentialsAdded {
                        offer_id: offer_id.clone(),
                        credential_ids: vec!["credential-id".to_string()],
                        credential_offer: credential_offer.clone(),
                    },
                    OfferEvent::FormUrlEncodedCredentialOfferCreated {
                        offer_id: offer_id.clone(),
                        form_url_encoded_credential_offer,
                        status: Status::Pending,
                    },
                ];
                if let Some(offer_holder) = offer_holder {
                    events.push(OfferEvent::CredentialRequestVerified {
                        offer_id: offer_id.clone(),
                        subject_id: Some(did(offer_holder)),
                    });
                }

                let result = OfferTestFramework::with(IssuanceServices::default().await)
                    .given(events)
                    .when_async(OfferCommand::VerifyCredentialRequest {
                        offer_id: offer_id.clone(),
                        credential_issuer_metadata,
                        authorization_server_metadata,
                        credential_request: university_degree_credential_request,
                        is_public_offer,
                    })
                    .await;

                match verified_holder {
                    Some(verified_holder) => result.then_expect_events(vec![OfferEvent::CredentialRequestVerified {
                        offer_id,
                        subject_id: Some(did(verified_holder)),
                    }]),
                    None => result.then_expect_error_message(&HolderMismatchError.to_string()),
                }
            });
        });
    }

    #[test]
    fn did_of_did_url() {
        assert_eq!(did("did:key:z6Mk#z6Mk"), "did:key:z6Mk");
        assert_eq!(
            did("did:web:example.com:user/path?query#key-1"),
            "did:web:example.com:user"
        );
        assert_eq!(did("did:key:z6Mk"), "did:key:z6Mk");
    }

    #[rstest]
    #[allow(clippy::too_many_arguments)]
    #[serial_test::serial]
    #[tokio::test]
    async fn test_create_credential_response(
        offer_id: String,
        grant_types: Vec<GrantType>,
        #[future(awt)] holder: Arc<dyn Subject>,
        #[future(awt)] pre_authorized_code: String,
        #[future(awt)] credential_offer: CredentialOffer,
        #[future(awt)] credential_offer_uri: CredentialOffer,
        #[future(awt)] form_url_encoded_credential_offer: String,
        credential_response: CredentialResponse,
        notification_id: String,
    ) {
        OfferTestFramework::with(IssuanceServices::default().await)
            .given(vec![
                OfferEvent::CredentialOfferCreated {
                    offer_id: offer_id.clone(),
                    grant_types,
                    credential_offer: credential_offer.clone(),
                    credential_offer_uri,
                    pre_authorized_code,
                    status: Status::Created,
                    tx_code: None,
                    delivery_options: None,
                },
                OfferEvent::CredentialsAdded {
                    offer_id: offer_id.clone(),
                    credential_ids: vec!["credential-id".to_string()],
                    credential_offer: credential_offer.clone(),
                },
                OfferEvent::FormUrlEncodedCredentialOfferCreated {
                    offer_id: offer_id.clone(),
                    form_url_encoded_credential_offer,
                    status: Status::Pending,
                },
                OfferEvent::CredentialRequestVerified {
                    offer_id: offer_id.clone(),
                    subject_id: Some(holder.identifier("did:key", JwsAlgorithm::EdDSA).await.unwrap()),
                },
            ])
            .when_async(OfferCommand::CreateCredentialResponse {
                offer_id: offer_id.clone(),
                signed_credentials: vec![(json!(JWT_VC_JSON_OBV3_JWT), Some(notification_id.clone()))],
            })
            .await
            .then_expect_events(vec![OfferEvent::CredentialResponseCreated {
                offer_id: offer_id.clone(),
                credential_response,
                status: Status::Issued,
            }]);
    }

    #[rstest]
    #[allow(clippy::too_many_arguments)]
    #[serial_test::serial]
    #[tokio::test]
    async fn test_just_in_time_credential_flow(
        offer_id: String,
        grant_types: Vec<GrantType>,
        #[future(awt)] holder: Arc<dyn Subject>,
        #[future(awt)] pre_authorized_code: String,
        #[future(awt)] credential_offer: CredentialOffer,
        #[future(awt)] credential_offer_uri: CredentialOffer,
        #[future(awt)] form_url_encoded_credential_offer: String,
        credential_response: CredentialResponse,
        notification_id: String,
    ) {
        OfferTestFramework::with(IssuanceServices::default().await)
            .given(vec![
                OfferEvent::CredentialOfferCreated {
                    offer_id: offer_id.clone(),
                    grant_types,
                    credential_offer: credential_offer.clone(),
                    credential_offer_uri,
                    pre_authorized_code,
                    status: Status::Created,
                    tx_code: None,
                    delivery_options: None,
                },
                OfferEvent::FormUrlEncodedCredentialOfferCreated {
                    offer_id: offer_id.clone(),
                    form_url_encoded_credential_offer,
                    status: Status::Pending,
                },
                OfferEvent::CredentialRequestVerified {
                    offer_id: offer_id.clone(),
                    subject_id: Some(holder.identifier("did:key", JwsAlgorithm::EdDSA).await.unwrap()),
                },
                // Credentials are only added after the credential request is verified (JIT)
                OfferEvent::CredentialsAdded {
                    offer_id: offer_id.clone(),
                    credential_ids: vec!["credential-id".to_string()],
                    credential_offer: credential_offer.clone(),
                },
            ])
            .when_async(OfferCommand::CreateCredentialResponse {
                offer_id: offer_id.clone(),
                signed_credentials: vec![(json!(JWT_VC_JSON_OBV3_JWT), Some(notification_id.clone()))],
            })
            .await
            .then_expect_events(vec![OfferEvent::CredentialResponseCreated {
                offer_id: offer_id.clone(),
                credential_response,
                status: Status::Issued,
            }]);
    }
}

#[cfg(feature = "test_utils")]
pub mod test_utils {
    pub use super::*;
    use crate::credential::aggregate::test_utils::notification_id;
    use crate::{credential::aggregate::test_utils::JWT_VC_JSON_OBV3_JWT, server_config::aggregate::test_utils::*};
    use agent_shared::generate_random_string;
    use identity_kit::jose::JwsAlgorithm;
    use oid4vc_core::Subject;
    use oid4vci::credential_request::CredentialIdentifierOrCredentialConfigurationId::CredentialConfigurationId;
    use oid4vci::proof::ProofType;
    use oid4vci::proofs::Proofs;
    use oid4vci::Proof;
    use oid4vci::{
        credential_issuer::credential_issuer_metadata::CredentialIssuerMetadata, credential_request::CredentialRequest,
    };
    use once_cell::sync::OnceCell;
    pub use rstest::*;
    use url::Url;

    static PRE_AUTHORIZED_CODE: OnceCell<String> = OnceCell::new();

    #[fixture]
    pub async fn pre_authorized_code() -> String {
        PRE_AUTHORIZED_CODE.get_or_init(generate_random_string).clone()
    }

    #[fixture]
    pub fn delivery_options() -> DeliveryOptions {
        DeliveryOptions {
            recipient_email: Some("testemail@test.com".to_string()),
        }
    }

    #[fixture]
    pub async fn holder() -> Arc<dyn oid4vc_core::Subject> {
        Arc::new(agent_secret_manager::subject::Subject::test_subject().await)
    }

    #[fixture]
    pub async fn credential_offer(
        #[future(awt)] pre_authorized_code: String,
        static_issuer_url: Url,
    ) -> CredentialOffer {
        CredentialOffer::CredentialOffer(Box::new(CredentialOfferParameters {
            credential_issuer: static_issuer_url.into(),
            credential_configuration_ids: CredentialConfigurationIds::try_new(vec!["UniversityDegree".to_string()])
                .expect("Credential_configuration_ids should not be empty when creating a credential offer"),
            grants: Some(Grants {
                authorization_code: None,
                pre_authorized_code: Some(PreAuthorizedCode {
                    pre_authorized_code,
                    ..Default::default()
                }),
            }),
        }))
    }

    #[fixture]
    pub async fn credential_offer_uri(
        credential_issuer_metadata: Box<CredentialIssuerMetadata>,
        offer_id: String,
    ) -> CredentialOffer {
        CredentialOffer::CredentialOfferUri(
            credential_issuer_metadata
                .credential_issuer
                .url()
                .join("openid4vci/")
                .and_then(|url| url.join("credential-offer/").and_then(|url| url.join(&offer_id)))
                .expect("Failed to parse URL in test"),
        )
    }

    #[fixture]
    pub async fn form_url_encoded_credential_offer(#[future(awt)] pre_authorized_code: String) -> String {
        format!("openid-credential-offer://?credential_offer=%7B%22credential_issuer%22%3A%22https%3A%2F%2Fmy-domain.example.org%2F%22%2C%22credential_configuration_ids%22%3A%5B%22UniversityDegree%22%5D%2C%22grants%22%3A%7B%22urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Apre-authorized_code%22%3A%7B%22pre-authorized_code%22%3A%22{pre_authorized_code}%22%7D%7D%7D")
    }

    #[fixture]
    pub fn grant_types() -> Vec<GrantType> {
        vec![GrantType::PreAuthorizedCode]
    }

    #[fixture]
    pub fn offer_id() -> String {
        "offer_id".to_string()
    }

    #[fixture]
    pub async fn proof(#[future(awt)] holder: Arc<dyn Subject>, static_issuer_url: Url) -> String {
        let generated_proof = Proof::builder()
            .proof_type(ProofType::Jwt)
            .algorithm(JwsAlgorithm::EdDSA)
            .signer(holder.clone())
            .iss(
                holder
                    .identifier("did:key", JwsAlgorithm::EdDSA)
                    .await
                    .expect("Failed to get holder identifier"),
            )
            .aud(static_issuer_url.to_string())
            .iat(1571324800)
            .subject_syntax_type("did:key")
            .build()
            .await
            .expect("Failed to build proof");

        let jwt_string = match generated_proof {
            Proof::Jwt { jwt } => {
                assert!(!jwt.is_empty(), "Generated JWT should not be empty");
                jwt
            }
        };

        jwt_string
    }

    #[fixture]
    pub async fn credential_request(
        credential_configuration_id: String,
        #[future(awt)] proof: String,
    ) -> CredentialRequest {
        CredentialRequest {
            credential_identifier_or_credential_configuration_id: CredentialConfigurationId(
                credential_configuration_id,
            ),
            proofs: Some(Proofs { jwt: vec![proof] }),
        }
    }

    #[fixture]
    pub async fn university_degree_credential_request(#[future(awt)] proof: String) -> CredentialRequest {
        CredentialRequest {
            credential_identifier_or_credential_configuration_id: CredentialConfigurationId(
                "UniversityDegree".to_string(),
            ),
            proofs: Some(Proofs { jwt: vec![proof] }),
        }
    }

    #[fixture]
    pub fn credential_response(notification_id: String) -> CredentialResponse {
        CredentialResponse {
            credential: CredentialResponseType::Immediate {
                credentials: vec![CredentialResponseObject {
                    credential: JWT_VC_JSON_OBV3_JWT.to_string(),
                }],
                notification_id: Some(notification_id.clone()),
            },
        }
    }
}
