use crate::credential::signed::{verify_sd_jwt_credential, verify_serialized_sd_jwt_credential, SignedCredential};
use crate::offer::command::OfferCommand;
use crate::offer::error::OfferError;
use crate::offer::event::OfferEvent;
use crate::services::HolderServices;
use agent_shared::sd_jwt_json::SdJwtJson;
use agent_shared::sensitive_logging::sensitive_debug;
use cqrs_es::{event_sink::EventSink, Aggregate};
use oid4vci::credential_issuer::credential_configurations_supported::CredentialConfigurationsSupportedObject;
use oid4vci::credential_offer::{CredentialOffer, CredentialOfferParameters, Grants};
use oid4vci::credential_response::CredentialResponseType;
use oid4vci::token_request::TokenRequest;
use oid4vci::token_response::TokenResponse;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use tracing::{debug, warn};

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq, utoipa::ToSchema)]
pub enum Status {
    #[default]
    Pending,
    Accepted,
    CredentialsReceived,
    Rejected,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, utoipa::ToSchema)]
pub struct OfferCredential {
    pub holder_credential_id: String,
    pub credential: SignedCredential,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, utoipa::ToSchema)]
#[schema(as = OfferView)]
pub struct Offer {
    #[serde(rename = "id")]
    pub received_offer_id: String,
    // TODO: provide full type
    #[schema(value_type = Option<Object>)]
    pub credential_offer: Option<CredentialOfferParameters>,
    #[schema(inline)]
    pub status: Status,
    // TODO: provide full type
    #[schema(value_type = Option<Object>)]
    pub credential_configurations: Option<HashMap<String, CredentialConfigurationsSupportedObject>>,
    // TODO: provide full type
    #[schema(value_type = Option<Object>)]
    pub token_response: Option<TokenResponse>,
    // TODO: These should not be part of this Aggregate. Instead, an Event Subscriber should be listening to the
    // `CredentialResponseReceived` event and then trigger the `CredentialCommand::AddCredential` command. We can do
    // this once we have a mechanism implemented that can both listen to events as well as trigger commands.
    pub credentials: Vec<OfferCredential>,
}

impl Aggregate for Offer {
    type Command = OfferCommand;
    type Event = OfferEvent;
    type Error = OfferError;
    type Services = Arc<HolderServices>;

    const TYPE: &'static str = "received_offer";

    async fn handle(
        &mut self,
        command: Self::Command,
        services: &Self::Services,
        sink: &EventSink<Self>,
    ) -> Result<(), Self::Error> {
        use OfferCommand::*;
        use OfferError::*;
        use OfferEvent::*;

        let events: Vec<Self::Event> = match command {
            ReceiveCredentialOffer {
                received_offer_id,
                credential_offer,
            } => {
                let wallet = &services.wallet;

                let credential_offer = match credential_offer {
                    CredentialOffer::CredentialOfferUri(credential_offer_uri) => services
                        .wallet
                        .get_credential_offer(credential_offer_uri)
                        .await
                        .map_err(|_| CredentialOfferByReferenceRetrievalError)?,
                    CredentialOffer::CredentialOffer(credential_offer) => *credential_offer,
                };

                // The credential offer contains a credential issuer url.
                let credential_issuer_url = credential_offer.credential_issuer.url();

                // Get the credential issuer metadata.
                let credential_issuer_metadata = wallet
                    .get_credential_issuer_metadata(credential_issuer_url.clone())
                    .await
                    .map_err(|_| CredentialIssuerMetadataRetrievalError)?;

                let credential_configurations: HashMap<String, CredentialConfigurationsSupportedObject> =
                    credential_issuer_metadata
                        .credential_configurations_supported
                        .iter()
                        .filter(|(id, _)| credential_offer.credential_configuration_ids.contains(id))
                        .map(|(id, credential_configuration)| (id.clone(), credential_configuration.clone()))
                        .collect();

                Ok(vec![CredentialOfferReceived {
                    received_offer_id,
                    credential_offer: Box::new(credential_offer),
                    credential_configurations,
                }])
            }
            AcceptCredentialOffer { received_offer_id } => {
                // TODO: reconsider business logic: can an offer be accepted multiple times? if not, should an error be thrown to the user?
                if self.status != Status::Pending {
                    warn!(
                        "Accepting Offer with ID: {received_offer_id} while its current status is: {:?}",
                        self.status
                    );
                }

                let wallet = &services.wallet;

                let credential_offer = self.credential_offer.as_ref().ok_or(MissingCredentialOfferError)?;

                let credential_issuer_url = credential_offer.credential_issuer.url();

                // Get the authorization server metadata.
                let authorization_server_metadata = wallet
                    .get_authorization_server_metadata(credential_issuer_url.clone())
                    .await
                    .map_err(|_| AuthorizationServerMetadataRetrievalError)?;

                // Create a token request with grant_type `pre_authorized_code`.
                let token_request = match credential_offer.grants.clone() {
                    Some(Grants {
                        pre_authorized_code: Some(pre_authorized_code),
                        // TODO: support `authorization_code` grant type.
                        ..
                    }) => TokenRequest::PreAuthorizedCode {
                        pre_authorized_code: pre_authorized_code.pre_authorized_code,
                        tx_code: None,
                        authorization_details: None,
                    },
                    _ => return Err(MissingPreAuthorizedCodeError),
                };

                debug!(
                    grant_type = "pre-authorized_code",
                    token_request = sensitive_debug(&token_request),
                    "Requesting access token"
                );

                // Get an access token.
                let token_response = wallet
                    .get_access_token(
                        authorization_server_metadata
                            .token_endpoint
                            .ok_or(MissingTokenEndpointError)?,
                        token_request,
                    )
                    .await
                    .map_err(|_| TokenResponseError)?;

                log_token_response(&token_response);

                Ok(vec![
                    CredentialOfferAccepted {
                        received_offer_id: received_offer_id.clone(),
                        status: Status::Accepted,
                    },
                    TokenResponseReceived {
                        received_offer_id,
                        token_response,
                    },
                ])
            }
            SendCredentialRequest { received_offer_id } => {
                if self.status != Status::Accepted {
                    return Err(CredentialOfferStatusNotAcceptedError);
                }

                let wallet = &services.wallet_now().await.map_err(PoliciesUnavailable)?;

                let credential_offer = self.credential_offer.as_ref().ok_or(MissingCredentialOfferError)?;

                let credential_issuer_url = credential_offer.credential_issuer.url();

                // Get an access token.
                let token_response = self.token_response.as_ref().ok_or(MissingTokenResponseError)?.clone();

                let credential_configuration_ids = credential_offer.credential_configuration_ids.clone();

                // Get the credential issuer metadata.
                let credential_issuer_metadata = wallet
                    .get_credential_issuer_metadata(credential_issuer_url.clone())
                    .await
                    .map_err(|_| CredentialIssuerMetadataRetrievalError)?;

                // Get the authorization server metadata.
                let authorization_server_metadata = wallet
                    .get_authorization_server_metadata(credential_issuer_url.clone())
                    .await
                    .map_err(|_| AuthorizationServerMetadataRetrievalError)?;

                let credential_configurations = self
                    .credential_configurations
                    .as_ref()
                    .ok_or(MissingCredentialConfigurationsError)?;

                let credentials: Vec<OfferCredential> = match credential_configuration_ids.len() {
                    0 => vec![],
                    1 => {
                        // Get a nonce if the credential issuer metadata contains a nonce endpoint.
                        let nonce = if let Some(nonce_endpoint) = &credential_issuer_metadata.nonce_endpoint {
                            wallet.get_nonce(nonce_endpoint.clone()).await.ok()
                        } else {
                            None
                        };

                        debug!(nonce = ?nonce, "Requested nonce");

                        // Determine if anonymous access is supported.
                        // See: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0-15.html#section-8.2.1.1-2.2.2.2
                        let with_anonymous_access = authorization_server_metadata
                            .pre_authorized_grant_anonymous_access_supported
                            .unwrap_or(false);

                        let credential_configuration_id = &credential_configuration_ids[0];

                        let credential_configuration = credential_configurations
                            .get(credential_configuration_id)
                            .ok_or(MissingCredentialConfigurationError)?;

                        // Get the credential.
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

                        // Only credential JWTs and `vc+sd-jwt` credentials can be stored, and an SD-JWT only once its
                        // issuer signature verifies, so anything else is refused here, before the offer is marked as
                        // having received its credentials.
                        let credential = match credential_response.credential {
                            CredentialResponseType::Immediate { credentials, .. } => {
                                let serialized = &credentials
                                    .first()
                                    // OpenID4VCI requires at least one credential in an immediate response.
                                    .ok_or(CredentialResponseError)?
                                    .credential;
                                if SdJwtJson::is_json(serialized) {
                                    // A credential in JWS JSON serialization is verified like a compact one, so
                                    // that one that does not verify is reported as such. `SignedCredential` holds
                                    // compact serializations only, so one that does verify is refused as well.
                                    verify_serialized_sd_jwt_credential(serialized, &*services.holder)
                                        .await
                                        .map_err(OfferError::from_sd_jwt_credential_error)?;
                                    return Err(UnsupportedCredentialFormatError);
                                }
                                let credential = serialized
                                    .parse::<SignedCredential>()
                                    .map_err(|_| UnsupportedCredentialFormatError)?;
                                if let SignedCredential::SdJwt(sd_jwt) = &credential {
                                    verify_sd_jwt_credential(sd_jwt, &*services.holder)
                                        .await
                                        .map_err(OfferError::from_sd_jwt_credential_error)?;
                                }
                                credential
                            }
                            CredentialResponseType::Deferred { .. } => {
                                return Err(UnsupportedDeferredCredentialResponseError)
                            }
                        };

                        #[cfg(not(feature = "test_utils"))]
                        let holder_credential_id = uuid::Uuid::new_v4().to_string();
                        #[cfg(feature = "test_utils")]
                        let holder_credential_id = test_utils::holder_credential_id();

                        vec![OfferCredential {
                            holder_credential_id,
                            credential,
                        }]
                    }
                    _batch => {
                        return Err(BatchCredentialRequestError);
                    }
                };

                debug!(
                    count = credentials.len(),
                    holder_credential_ids = ?credentials.iter().map(|credential| &credential.holder_credential_id).collect::<Vec<_>>(),
                    credentials = sensitive_debug(&credentials),
                    "Received credentials"
                );

                Ok(vec![CredentialResponseReceived {
                    received_offer_id,
                    status: Status::CredentialsReceived,
                    credentials,
                }])
            }
            RejectCredentialOffer { received_offer_id } => {
                // A never-received offer has no `credential_offer` but does default to `Pending`, so the
                // status check alone would let a rejection materialise an offer that never existed.
                if self.credential_offer.is_none() {
                    return Err(MissingCredentialOfferError);
                }

                // TODO: should we 'do nothing' or log a `warn!` message instead of returning an error?
                if self.status != Status::Pending {
                    return Err(CredentialOfferStatusNotPendingError);
                }

                Ok(vec![CredentialOfferRejected {
                    received_offer_id,
                    status: Status::Rejected,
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
            CredentialOfferReceived {
                credential_offer,
                credential_configurations,
                ..
            } => {
                self.credential_offer.replace(*credential_offer);
                self.credential_configurations.replace(credential_configurations);
            }
            CredentialOfferAccepted { status, .. } => {
                self.status = status;
            }
            TokenResponseReceived { token_response, .. } => {
                self.token_response.replace(token_response);
            }
            CredentialResponseReceived {
                status, credentials, ..
            } => {
                self.status = status;
                self.credentials = credentials;
            }
            CredentialOfferRejected { status, .. } => {
                self.status = status;
            }
        }
    }
}

/// Logs the token response; the access and refresh tokens, which are bearer credentials, only as sensitive values.
fn log_token_response(token_response: &TokenResponse) {
    debug!(
        token_type = %token_response.token_type,
        expires_in = ?token_response.expires_in,
        refresh_token = token_response.refresh_token.is_some(),
        response = sensitive_debug(token_response),
        "Received token response"
    );
}

#[cfg(test)]
pub mod tests {
    use super::test_utils::*;
    use super::*;
    use crate::credential::signed::{issue_vc_sd_jwt, with_forged_signature};
    use agent_api_http::v0::{authorization, issuance};
    use agent_api_http::API_VERSION;
    use agent_authorization::authorization_state;
    use agent_authorization::services::AuthorizationServices;
    use agent_issuance::issuance_state;
    use agent_issuance::server_config::command::ServerConfigCommand;
    use agent_issuance::services::IssuanceServices;
    use agent_issuance::state::SERVER_CONFIG_ID;
    use agent_library::library_state;
    use agent_library::template::aggregate::{
        DataModel, Display, HolderType, Logo, Status as TemplateStatus, Visibility,
    };
    use agent_library::template::command::TemplateCommand;
    use agent_secret_manager::service::Service;
    use agent_shared::config::{config, config_mut, Authorization, CredentialConfiguration};
    use agent_shared::generate_random_string;
    use agent_shared::handlers::public_command_handler as command_handler;
    use agent_store::in_memory::InMemory;
    use axum::{
        body::Body,
        http::{self, Request},
    };
    use cqrs_es::test::TestFramework;
    use oid4vci::credential_offer::CredentialOffer;
    use rstest::{fixture, rstest};
    use serde_json::json;
    use tokio::net::TcpListener;
    use tower::Service as _;
    use OfferError::*;

    const TEMPLATE_ID: &str = "001";

    type OfferTestFramework = TestFramework<Offer>;

    async fn bootstrap_issuer_server() -> CredentialOffer {
        let listener = TcpListener::bind("0.0.0.0:0").await.unwrap();
        let issuer_url = format!("http://{}", listener.local_addr().unwrap());

        config_mut().application_url = issuer_url.parse().unwrap();

        let application_url = config().application_url.clone();

        config_mut().public_url = application_url.clone();
        config_mut().token_endpoint = application_url.join("auth/token").unwrap();
        config_mut().credential_endpoint = application_url.join("openid4vci/credential").unwrap();
        config_mut().credential_offer_uri = application_url.join("openid4vci/credential-offer/").unwrap();

        let issuance_state =
            Arc::new(issuance_state(&InMemory, IssuanceServices::default().await, &Default::default()).await);
        agent_issuance::state::initialize(&issuance_state).await.unwrap();

        let library_state = Arc::new(library_state(&InMemory, &Default::default(), vec![]).await);

        // Create a template and register a credential configuration for it.
        // (The CredentialConfigurationProjection is not wired in tests, so we do this manually.)
        command_handler(
            TEMPLATE_ID,
            &library_state.command.template,
            TemplateCommand::CreateNewTemplate {
                template_id: TEMPLATE_ID.to_string(),
                source_template_id: None,
                title: "Test Template".to_string(),
                display: Box::new(Some(Display {
                    name: "Verifiable Credential".to_string(),
                    logo: Some(Logo {
                        uri: "https://www.impierce.com/external/impierce-logo.png".to_string(),
                        alt_text: Some("Impierce Logo".to_string()),
                    }),
                })),
                data_model: DataModel::W3CVcDataModelV1_1,
                holder_type: HolderType::Individual,
                tags: None,
                status: TemplateStatus::Published,
                visibility: Visibility::Private,
                credential_expiration: None,
                description: None,
                r#type: vec!["VerifiableCredential".to_string()],
                schema: Box::new(None),
                schema_properties_attributes: None,
                holder_authorization: Authorization::default(),
                origin: None,
            },
        )
        .await
        .unwrap();

        let credential_configuration: CredentialConfiguration = serde_json::from_value(json!({
            "credential_configuration_id": TEMPLATE_ID,
            "format": "jwt_vc_json",
            "type": ["VerifiableCredential"],
            "display": [
                {
                    "name": "Verifiable Credential",
                    "locale": "en",
                    "logo": {
                        "uri": "https://www.impierce.com/external/impierce-logo.png",
                        "alt_text": "Impierce Logo"
                    }
                }
            ],
            "authorization": { "pre_authorized": true }
        }))
        .unwrap();
        command_handler(
            SERVER_CONFIG_ID,
            &issuance_state.command.server_config,
            ServerConfigCommand::UpdateCredentialConfiguration {
                credential_configuration,
                provisioned: false,
            },
        )
        .await
        .unwrap();

        let mut issuance_router = issuance::router((issuance_state.clone(), library_state));

        let authorization_state = Arc::new(
            authorization_state(
                &InMemory,
                AuthorizationServices::default().await,
                &Default::default(),
                Default::default(),
            )
            .await,
        );
        agent_authorization::state::initialize(&authorization_state)
            .await
            .unwrap();
        let authorization_server = authorization::router((authorization_state, issuance_state));

        let received_offer_id = generate_random_string();

        let _ = issuance_router
            .call(
                Request::builder()
                    .method(http::Method::POST)
                    .uri(format!("{issuer_url}{API_VERSION}/credentials"))
                    .header(http::header::CONTENT_TYPE, mime::APPLICATION_JSON.as_ref())
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "offerId": received_offer_id,
                            "credential": {
                                "credentialSubject": {
                                    "first_name": "Ferris",
                                    "last_name": "Rustacean",
                                    "degree": {
                                        "type": "MasterDegree",
                                        "name": "Master of Oceanography"
                                    }
                            }},
                            "templateId": TEMPLATE_ID,
                            "expiresAt": "never",
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await;

        let response = issuance_router
            .call(
                Request::builder()
                    .method(http::Method::POST)
                    .uri(format!("{issuer_url}{API_VERSION}/offers"))
                    .header(http::header::CONTENT_TYPE, mime::APPLICATION_JSON.as_ref())
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "offerId": received_offer_id,
                            "templateIds": [TEMPLATE_ID],
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();

        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();

        let credential_offer: CredentialOffer = String::from_utf8(body.to_vec()).unwrap().parse().unwrap();

        tokio::spawn(async move {
            axum::serve(listener, issuance_router.merge(authorization_server))
                .await
                .unwrap();
        });

        credential_offer
    }

    #[fixture]
    async fn credential_offer_parameters() -> Box<CredentialOfferParameters> {
        let credential_offer = bootstrap_issuer_server().await;

        match credential_offer {
            CredentialOffer::CredentialOffer(credential_offer) => credential_offer,
            _ => unreachable!(),
        }
    }

    #[fixture]
    fn credential_configurations_supported() -> HashMap<String, CredentialConfigurationsSupportedObject> {
        use agent_issuance::credential::aggregate::test_utils::JWT_VC_JSON_VC1_1_CREDENTIAL_CONFIGURATION;
        HashMap::from_iter(vec![(
            TEMPLATE_ID.to_string(),
            JWT_VC_JSON_VC1_1_CREDENTIAL_CONFIGURATION.clone(),
        )])
    }

    #[rstest]
    #[serial_test::serial]
    #[tokio::test]
    async fn test_receive_credential_offer(
        received_offer_id: String,
        #[future(awt)] credential_offer_parameters: Box<CredentialOfferParameters>,
        credential_configurations_supported: HashMap<String, CredentialConfigurationsSupportedObject>,
    ) {
        OfferTestFramework::with(HolderServices::default().await)
            .given_no_previous_events()
            .when_async(OfferCommand::ReceiveCredentialOffer {
                received_offer_id: received_offer_id.clone(),
                credential_offer: CredentialOffer::CredentialOffer(credential_offer_parameters.clone()),
            })
            .await
            .then_expect_events(vec![OfferEvent::CredentialOfferReceived {
                received_offer_id,
                credential_offer: credential_offer_parameters,
                credential_configurations: credential_configurations_supported,
            }]);
    }

    // TODO: Update this test after Application logic is migrated to the Application layer. This test is currently
    // expected to fail due to the `access_token` in the `TokenResponse` being a dynamic JWT now which means that we
    // cannot make use of a static Access Token token value for testing anymore. This test is still useful to ensure
    // that the `OfferAggregate` is able to handle the `AcceptCredentialOffer` command and produce the expected events
    // and expected 'panic' message.
    #[should_panic(
        expected = "access_token: \"eyJ0eXAiOiJKV1QiLCJhbGciOiJFZERTQSIsImtpZCI6ImRpZDprZXk6ejZNa2dFODROQ01wTWVBeDlqSzljZjVXNEc4Z2NaOXh1d0p2RzFlN3dOazhLQ2d0I3o2TWtnRTg0TkNNcE1lQXg5aks5Y2Y1VzRHOGdjWjl4dXdKdkcxZTd3Tms4S0NndCJ9"
    )]
    #[rstest]
    #[serial_test::serial]
    #[tokio::test]
    async fn test_accept_credential_offer(
        received_offer_id: String,
        #[future(awt)] credential_offer_parameters: Box<CredentialOfferParameters>,
        credential_configurations_supported: HashMap<String, CredentialConfigurationsSupportedObject>,
    ) {
        OfferTestFramework::with(HolderServices::default().await)
            .given(vec![OfferEvent::CredentialOfferReceived {
                received_offer_id: received_offer_id.clone(),
                credential_offer: credential_offer_parameters,
                credential_configurations: credential_configurations_supported,
            }])
            .when_async(OfferCommand::AcceptCredentialOffer {
                received_offer_id: received_offer_id.clone(),
            })
            .await
            .then_expect_events(vec![
                OfferEvent::CredentialOfferAccepted {
                    received_offer_id: received_offer_id.clone(),
                    status: Status::Accepted,
                },
                OfferEvent::TokenResponseReceived {
                    received_offer_id,
                    token_response: TokenResponse {
                        // Placeholder Access Token which is expected to fail validation in the test.
                        access_token: "placeholder".to_string(),
                        token_type: "Bearer".to_string(),
                        expires_in: None,
                        scope: None,
                        refresh_token: None,
                        authorization_details: None,
                    },
                },
            ]);
    }

    // TODO: Similar to the test above, this test is expected to fail due to the dynamic JWT in the `TokenResponse`.
    // Sending HTTP requests as well as the signing and validation of JWTs is Application layer logic so these things
    // should not be implemented/tested here. For now we can expect this test to panic with the message "An error
    // occurred while requesting the credentials" which is the expected behavior when the `OfferAggregate` tries to
    // request credentials with the invalid placeholder Access Token.
    #[should_panic(expected = "An error occurred while requesting the credentials")]
    #[rstest]
    #[serial_test::serial]
    #[tokio::test]
    async fn test_send_credential_request(
        received_offer_id: String,
        #[future(awt)] credential_offer_parameters: Box<CredentialOfferParameters>,
        credential_configurations_supported: HashMap<String, CredentialConfigurationsSupportedObject>,
        signed_credentials: Vec<OfferCredential>,
    ) {
        OfferTestFramework::with(HolderServices::default().await)
            .given(vec![
                OfferEvent::CredentialOfferReceived {
                    received_offer_id: received_offer_id.clone(),
                    credential_offer: credential_offer_parameters,
                    credential_configurations: credential_configurations_supported,
                },
                OfferEvent::CredentialOfferAccepted {
                    received_offer_id: received_offer_id.clone(),
                    status: Status::Accepted,
                },
                OfferEvent::TokenResponseReceived {
                    received_offer_id: received_offer_id.clone(),
                    token_response: TokenResponse {
                        // Placeholder Access Token which is expected to fail validation in the test.
                        access_token: "placeholder".to_string(),
                        token_type: "Bearer".to_string(),
                        expires_in: None,
                        scope: None,
                        refresh_token: None,
                        authorization_details: None,
                    },
                },
            ])
            .when_async(OfferCommand::SendCredentialRequest {
                received_offer_id: received_offer_id.clone(),
            })
            .await
            .then_expect_events(vec![OfferEvent::CredentialResponseReceived {
                received_offer_id: received_offer_id.clone(),
                status: Status::CredentialsReceived,
                credentials: signed_credentials,
            }]);
    }

    /// Serves issuer metadata and answers every credential request with `credential_response`.
    async fn bootstrap_fake_issuer(credential_response: serde_json::Value) -> reqwest::Url {
        use axum::{routing::get, routing::post, Json};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer_url: reqwest::Url = format!("http://{}", listener.local_addr().unwrap()).parse().unwrap();

        let credential_issuer_metadata = json!({
            "credential_issuer": issuer_url,
            "credential_endpoint": issuer_url.join("credential").unwrap(),
            "credential_configurations_supported": credential_configurations_supported(),
        });
        let authorization_server_metadata = json!({
            "issuer": issuer_url,
            "token_endpoint": issuer_url.join("token").unwrap(),
        });

        let router = axum::Router::new()
            .route(
                "/.well-known/openid-credential-issuer",
                get(move || async move { Json(credential_issuer_metadata) }),
            )
            .route(
                "/.well-known/oauth-authorization-server",
                get(move || async move { Json(authorization_server_metadata) }),
            )
            .route("/credential", post(move || async move { Json(credential_response) }));

        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

        issuer_url
    }

    /// Sends the credential request of an accepted offer to a local issuer answering with `credential_response`.
    async fn send_credential_request(
        services: Arc<HolderServices>,
        received_offer_id: String,
        credential_configurations: HashMap<String, CredentialConfigurationsSupportedObject>,
        credential_response: serde_json::Value,
    ) -> Result<Vec<OfferEvent>, OfferError> {
        let issuer_url = bootstrap_fake_issuer(credential_response).await;
        let credential_offer: CredentialOfferParameters = serde_json::from_value(json!({
            "credential_issuer": issuer_url,
            "credential_configuration_ids": [TEMPLATE_ID],
            "grants": {
                "urn:ietf:params:oauth:grant-type:pre-authorized_code": { "pre-authorized_code": "code" }
            }
        }))
        .unwrap();

        OfferTestFramework::with(services)
            .given(vec![
                OfferEvent::CredentialOfferReceived {
                    received_offer_id: received_offer_id.clone(),
                    credential_offer: Box::new(credential_offer),
                    credential_configurations,
                },
                OfferEvent::CredentialOfferAccepted {
                    received_offer_id: received_offer_id.clone(),
                    status: Status::Accepted,
                },
                OfferEvent::TokenResponseReceived {
                    received_offer_id: received_offer_id.clone(),
                    token_response: token_response(),
                },
            ])
            .when_async(OfferCommand::SendCredentialRequest { received_offer_id })
            .await
            .inspect_result()
    }

    #[rstest]
    #[serial_test::serial]
    #[tokio::test]
    async fn credential_response_without_credentials_is_refused(
        received_offer_id: String,
        credential_configurations_supported: HashMap<String, CredentialConfigurationsSupportedObject>,
    ) {
        let error = send_credential_request(
            HolderServices::default().await,
            received_offer_id,
            credential_configurations_supported,
            json!({ "credentials": [] }),
        )
        .await
        .unwrap_err();
        assert!(matches!(error, CredentialResponseError), "{error:?}");
    }

    #[rstest]
    #[serial_test::serial]
    #[tokio::test]
    async fn received_vc_sd_jwt_credential_is_kept(
        received_offer_id: String,
        holder_credential_id: String,
        credential_configurations_supported: HashMap<String, CredentialConfigurationsSupportedObject>,
    ) {
        let services = HolderServices::default().await;
        let sd_jwt = issue_vc_sd_jwt(&services.holder, chrono::Utc::now() + chrono::Days::new(1)).await;

        let events = send_credential_request(
            services,
            received_offer_id.clone(),
            credential_configurations_supported,
            json!({ "credentials": [{ "credential": sd_jwt.to_string() }] }),
        )
        .await
        .unwrap();
        assert_eq!(
            events,
            vec![OfferEvent::CredentialResponseReceived {
                received_offer_id,
                status: Status::CredentialsReceived,
                credentials: vec![OfferCredential {
                    holder_credential_id,
                    credential: SignedCredential::SdJwt(sd_jwt),
                }],
            }]
        );
    }

    #[rstest]
    #[serial_test::serial]
    #[tokio::test]
    async fn received_sd_jwt_credential_that_does_not_verify_is_refused(
        received_offer_id: String,
        credential_configurations_supported: HashMap<String, CredentialConfigurationsSupportedObject>,
    ) {
        let services = HolderServices::default().await;
        let sd_jwt = issue_vc_sd_jwt(&services.holder, chrono::Utc::now() + chrono::Days::new(1)).await;

        let error = send_credential_request(
            services,
            received_offer_id,
            credential_configurations_supported,
            json!({ "credentials": [{ "credential": with_forged_signature(&sd_jwt).to_string() }] }),
        )
        .await
        .unwrap_err();
        assert!(matches!(error, InvalidCredentialError(_)), "{error:?}");
    }

    /// An SD-JWT VC (`dc+sd-jwt`) is not kept.
    #[rstest]
    #[serial_test::serial]
    #[tokio::test]
    async fn received_dc_sd_jwt_credential_is_refused(
        received_offer_id: String,
        credential_configurations_supported: HashMap<String, CredentialConfigurationsSupportedObject>,
    ) {
        let error = send_credential_request(
            HolderServices::default().await,
            received_offer_id,
            credential_configurations_supported,
            json!({ "credentials": [{ "credential": crate::credential::signed::SD_JWT }] }),
        )
        .await
        .unwrap_err();
        assert!(matches!(error, UnsupportedCredentialFormatError), "{error:?}");
    }

    mod by_policy {
        use super::*;
        use crate::credential::signed::issue_vc_sd_jwt_as;
        use agent_secret_manager::subject::Subject;
        use agent_shared::policy_verification::test_utils::{
            resolver_with_documents, with_tampered_signature, PoliciesGuard, TestIssuer, UnavailablePolicies,
        };
        use identity_kit::jose::JwsAlgorithm;
        use oid4vci::credential_issuer::credential_configurations_supported::AlgIdentifier;

        const ES256: JwsAlgorithm = JwsAlgorithm::ES256;
        const EDDSA: JwsAlgorithm = JwsAlgorithm::EdDSA;
        const ML_DSA_65: JwsAlgorithm = JwsAlgorithm::MlDsa65;

        async fn issuer() -> TestIssuer {
            TestIssuer::new("did:web:issuer.example", &[ES256, ML_DSA_65]).await
        }

        /// Holder services that resolve the keys of `issuer` as well.
        async fn services(issuer: &TestIssuer) -> Arc<HolderServices> {
            let mut holder = Subject::test_subject().await;
            holder.key_resolver = resolver_with_documents(&[issuer.document()]);
            let HolderServices { holder, wallet } = HolderServices::new(Arc::new(holder));
            Arc::new(HolderServices {
                holder,
                wallet: wallet.with_http_client(reqwest_0_13::Client::new()),
            })
        }

        /// The result of requesting the credential of an offer whose issuer answers with `credential`. The issuer
        /// takes key proofs signed with EdDSA only.
        async fn receive(services: Arc<HolderServices>, credential: String) -> Result<Vec<OfferEvent>, OfferError> {
            let mut credential_configurations = credential_configurations_supported();
            for key_proof in credential_configurations
                .values_mut()
                .flat_map(|configuration| configuration.proof_types_supported.values_mut())
            {
                key_proof.proof_signing_alg_values_supported = vec![AlgIdentifier::String("EdDSA".to_string())];
            }

            send_credential_request(
                services,
                received_offer_id(),
                credential_configurations,
                json!({ "credentials": [{ "credential": credential }] }),
            )
            .await
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn received_credential_in_an_accepted_algorithm_is_kept() {
            let _policies = PoliciesGuard::accepting(&[EDDSA, ES256]);
            let issuer = issuer().await;
            let sd_jwt = issue_vc_sd_jwt_as(&issuer, ES256).await;

            let events = receive(services(&issuer).await, sd_jwt.to_string()).await.unwrap();

            let [OfferEvent::CredentialResponseReceived { credentials, .. }] = events.as_slice() else {
                panic!("one credential response received");
            };
            assert_eq!(credentials[0].credential, SignedCredential::SdJwt(sd_jwt));
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn received_credential_in_an_algorithm_that_is_not_accepted_is_refused() {
            let _policies = PoliciesGuard::accepting(&[EDDSA, ML_DSA_65]);
            let issuer = issuer().await;
            let sd_jwt = issue_vc_sd_jwt_as(&issuer, ES256).await;

            let error = receive(services(&issuer).await, sd_jwt.to_string()).await.unwrap_err();

            let InvalidCredentialError(reason) = error else {
                panic!("invalid, not {error:?}");
            };
            assert_eq!(
                reason,
                "No signature of the credential is in an accepted algorithm: it is signed with ES256, accepted are \
                 EdDSA, ML-DSA-65"
            );
        }

        /// A credential in JWS JSON serialization is verified while policies decide, and never kept:
        /// `SignedCredential` holds compact serializations only.
        #[tokio::test]
        #[serial_test::serial]
        async fn received_json_serialized_credential_is_verified_and_not_kept() {
            let issuer = issuer().await;
            let compact = issue_vc_sd_jwt_as(&issuer, ES256).await.to_string();
            let dual = issuer.sign_with(&compact, &[ES256, ML_DSA_65]).await;

            let error = receive(services(&issuer).await, dual.to_string()).await.unwrap_err();
            assert!(matches!(error, UnsupportedCredentialFormatError), "{error:?}");

            let _policies = PoliciesGuard::accepting(&[EDDSA, ML_DSA_65]);

            let error = receive(services(&issuer).await, dual.to_string()).await.unwrap_err();
            assert!(matches!(error, UnsupportedCredentialFormatError), "{error:?}");

            let error = receive(services(&issuer).await, with_tampered_signature(&dual, 1).to_string())
                .await
                .unwrap_err();
            let InvalidCredentialError(reason) = error else {
                panic!("invalid, not {error:?}");
            };
            assert!(
                reason.starts_with("Signature 1, in algorithm ML-DSA-65, does not verify"),
                "{reason}"
            );
        }

        /// The wallet signs its key proof in an algorithm of the entry in force: with none the issuer takes, the
        /// credential request fails.
        #[tokio::test]
        #[serial_test::serial]
        async fn credential_request_needs_a_key_proof_algorithm_of_the_entry_in_force() {
            let _policies = PoliciesGuard::accepting(&[ES256, ML_DSA_65]);
            let issuer = issuer().await;
            let sd_jwt = issue_vc_sd_jwt_as(&issuer, ES256).await;

            let error = receive(services(&issuer).await, sd_jwt.to_string()).await.unwrap_err();

            assert!(matches!(error, CredentialResponseError), "{error:?}");
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn credential_request_fails_when_the_policies_cannot_be_read() {
            let _policies = PoliciesGuard::install(Arc::new(UnavailablePolicies));
            let issuer = issuer().await;
            let sd_jwt = issue_vc_sd_jwt_as(&issuer, ES256).await;

            let error = receive(services(&issuer).await, sd_jwt.to_string()).await.unwrap_err();

            assert_eq!(
                error.to_string(),
                "The policies can't be read: the store is unreachable"
            );
        }
    }

    #[rstest]
    #[serial_test::serial]
    #[tokio::test]
    async fn test_reject_credential_offer(
        received_offer_id: String,
        #[future(awt)] credential_offer_parameters: Box<CredentialOfferParameters>,
        credential_configurations_supported: HashMap<String, CredentialConfigurationsSupportedObject>,
    ) {
        OfferTestFramework::with(HolderServices::default().await)
            .given(vec![OfferEvent::CredentialOfferReceived {
                received_offer_id: received_offer_id.clone(),
                credential_offer: credential_offer_parameters,
                credential_configurations: credential_configurations_supported,
            }])
            .when_async(OfferCommand::RejectCredentialOffer {
                received_offer_id: received_offer_id.clone(),
            })
            .await
            .then_expect_events(vec![OfferEvent::CredentialOfferRejected {
                received_offer_id: received_offer_id.clone(),
                status: Status::Rejected,
            }]);
    }

    #[rstest]
    #[serial_test::serial]
    #[tokio::test]
    async fn test_reject_unknown_credential_offer(received_offer_id: String) {
        OfferTestFramework::with(HolderServices::default().await)
            .given_no_previous_events()
            .when_async(OfferCommand::RejectCredentialOffer { received_offer_id })
            .await
            .then_expect_error_message(&OfferError::MissingCredentialOfferError.to_string());
    }

    fn token_response() -> TokenResponse {
        TokenResponse {
            access_token: "secret-access-token".to_string(),
            token_type: "Bearer".to_string(),
            expires_in: Some(300),
            refresh_token: Some("secret-refresh-token".to_string()),
            scope: None,
            authorization_details: None,
        }
    }

    #[test]
    #[serial_test::serial]
    #[tracing_test::traced_test]
    fn token_response_is_logged_without_tokens() {
        log_token_response(&token_response());

        assert!(logs_contain("Received token response"));
        assert!(logs_contain("Bearer"));
        assert!(!logs_contain("secret-access-token"));
        assert!(!logs_contain("secret-refresh-token"));
    }

    #[test]
    #[serial_test::serial]
    #[tracing_test::traced_test]
    fn token_response_is_logged_in_full_when_sensitive_values_are_logged() {
        let _enabled = agent_shared::sensitive_logging::SensitiveValuesLogged::enable();

        log_token_response(&token_response());

        assert!(logs_contain("secret-access-token"));
        assert!(logs_contain("secret-refresh-token"));
    }
}

#[cfg(feature = "test_utils")]
pub mod test_utils {
    use super::*;
    use agent_shared::generate_random_string;
    use rstest::*;

    #[fixture]
    pub fn received_offer_id() -> String {
        generate_random_string()
    }

    #[fixture]
    pub fn holder_credential_id() -> String {
        "holder_credential_id".to_string()
    }

    #[fixture]
    pub fn signed_credentials(holder_credential_id: String) -> Vec<OfferCredential> {
        vec![OfferCredential { holder_credential_id, credential: "eyJ0eXAiOiJKV1QiLCJhbGciOiJFZERTQSIsImtpZCI6ImRpZDprZXk6ejZNa2dFODROQ01wTWVBeDlqSzljZjVXNEc4Z2NaOXh1d0p2RzFlN3dOazhLQ2d0I3o2TWtnRTg0TkNNcE1lQXg5aks5Y2Y1VzRHOGdjWjl4dXdKdkcxZTd3Tms4S0NndCJ9.eyJpc3MiOiJkaWQ6a2V5Ono2TWtnRTg0TkNNcE1lQXg5aks5Y2Y1VzRHOGdjWjl4dXdKdkcxZTd3Tms4S0NndCIsInN1YiI6ImRpZDprZXk6ekRuYWVSd1Q0ZzZBWkNIenh2Tkw3RExqcVRhVDg4YW00WFI2VFVHcktyNkRYajZUeiIsIm5iZiI6MTI2MjMwNDAwMCwiaWF0IjoxMjYyMzA0MDAwLCJ2YyI6eyJAY29udGV4dCI6WyJodHRwczovL3d3dy53My5vcmcvMjAxOC9jcmVkZW50aWFscy92MSJdLCJ0eXBlIjpbIlZlcmlmaWFibGVDcmVkZW50aWFsIl0sImNyZWRlbnRpYWxTdWJqZWN0Ijp7ImlkIjoiZGlkOmtleTp6RG5hZVJ3VDRnNkFaQ0h6eHZOTDdETGpxVGFUODhhbTRYUjZUVUdyS3I2RFhqNlR6IiwiZGVncmVlIjp7InR5cGUiOiJNYXN0ZXJEZWdyZWUiLCJuYW1lIjoiTWFzdGVyIG9mIE9jZWFub2dyYXBoeSJ9LCJmaXJzdF9uYW1lIjoiRmVycmlzIiwibGFzdF9uYW1lIjoiUnVzdGFjZWFuIn0sImlzc3VlciI6ImRpZDprZXk6ejZNa2dFODROQ01wTWVBeDlqSzljZjVXNEc4Z2NaOXh1d0p2RzFlN3dOazhLQ2d0IiwiaXNzdWFuY2VEYXRlIjoiMjAxMC0wMS0wMVQwMDowMDowMFoiLCJjcmVkZW50aWFsU3RhdHVzIjp7ImlkIjoiaHR0cHM6Ly9teS1kb21haW4uZXhhbXBsZS5vcmcvaWV0Zi1vYXV0aC10b2tlbi1zdGF0dXMtbGlzdC8wIiwidHlwZSI6InN0YXR1c2xpc3Qrand0IiwiaWR4IjoxMjMsInVyaSI6Imh0dHBzOi8vbXktZG9tYWluLmV4YW1wbGUub3JnL2lldGYtb2F1dGgtdG9rZW4tc3RhdHVzLWxpc3QvMCJ9fSwic3RhdHVzIjp7InN0YXR1c19saXN0Ijp7ImlkeCI6MTIzLCJ1cmkiOiJodHRwczovL215LWRvbWFpbi5leGFtcGxlLm9yZy9pZXRmLW9hdXRoLXRva2VuLXN0YXR1cy1saXN0LzAifX19.6oVjfN06dzQmd2oCVBm9lgOkhL0mLIHn-I8vUB0OX3n7MbjhIWjjfA_6SSvcofGGLj-BFt1fMCDUy1VriCviAA".parse().unwrap()}]
    }
}
