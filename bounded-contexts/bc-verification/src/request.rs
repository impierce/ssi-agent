//! An authorization request of the instance as relying party, from its creation to the verified response of a
//! wallet. Subject `/verification/authorization-request/{segment}`, the segment derived from the request's ID, its
//! `state`.
//!
//! A creation under a `state` that has a request starts that request over: the request is replaced, and an earlier
//! request object and verified response no longer count. A request object is signed, and a response verified, only for
//! a created request; a response only for a request of its kind, and only while none was verified. Every command
//! declares "state as read", so that of two commands at the same time on one request one fails with a conflict.

use crate::error::AuthorizationRequestError::{
    self, AuthorizationRequestSigningError, InvalidOID4VPAuthorizationResponse, InvalidSIOPv2AuthorizationResponse,
    MissingAuthorizationRequest, TooLarge,
};
use crate::generic_oid4vc::{GenericAuthorizationRequest, GenericAuthorizationResponse};
use crate::ports::{BuiltRequest, RelyingParty};
use crate::schemas::event;
use crate::subjects;
use architecturekit::{Command, Decider, Events, Precondition, State, Subject};
use eventsourcingdb::EventSize;
use oid4vp::token::vp_token_validator::DecodedVpToken;
use serde::{Deserialize, Serialize};
use shared_kernel::authorization::CommandOperation;
use std::sync::Arc;

/// An authorization request was created.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AuthorizationRequestCreated {
    pub authorization_request: Box<GenericAuthorizationRequest>,
}
event!(
    AuthorizationRequestCreated,
    "com.impierce.unicore.verification.authorization-request.created"
);

/// The request by reference of an authorization request was created.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FormUrlEncodedAuthorizationRequestCreated {
    pub form_url_encoded_authorization_request: String,
}
event!(
    FormUrlEncodedAuthorizationRequestCreated,
    "com.impierce.unicore.verification.authorization-request.form-url-encoded-created"
);

/// The request object of an authorization request was signed.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AuthorizationRequestObjectSigned {
    pub signed_authorization_request_object: String,
}
event!(
    AuthorizationRequestObjectSigned,
    "com.impierce.unicore.verification.authorization-request.object-signed"
);

/// A `SIOPv2` authorization response was verified.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SIOPv2AuthorizationResponseVerified {
    pub id_token: String,
    pub state: Option<String>,
    /// Always `true`.
    pub validated: bool,
}
event!(
    SIOPv2AuthorizationResponseVerified,
    "com.impierce.unicore.verification.authorization-request.siopv2-authorization-response-verified"
);

/// An `OpenID4VP` authorization response was verified.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OID4VPAuthorizationResponseVerified {
    pub vp_token: DecodedVpToken,
    pub state: Option<String>,
    /// Always `true`.
    pub validated: bool,
}
event!(
    OID4VPAuthorizationResponseVerified,
    "com.impierce.unicore.verification.authorization-request.oid4vp-authorization-response-verified"
);

#[allow(clippy::large_enum_variant, reason = "events are created one at a time")]
#[derive(Clone, Debug, PartialEq, Events)]
pub enum AuthorizationRequestEvent {
    Created(AuthorizationRequestCreated),
    FormUrlEncodedCreated(FormUrlEncodedAuthorizationRequestCreated),
    ObjectSigned(AuthorizationRequestObjectSigned),
    SIOPv2ResponseVerified(SIOPv2AuthorizationResponseVerified),
    OID4VPResponseVerified(OID4VPAuthorizationResponseVerified),
}

/// A request as its events say: the request since its last creation, whether a response to it was verified, and the
/// decoded VP token of a verified `OpenID4VP` response.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct AuthorizationRequest {
    pub authorization_request: Option<GenericAuthorizationRequest>,
    pub validated: bool,
    pub vp_token: Option<DecodedVpToken>,
}

impl State for AuthorizationRequest {
    type Event = AuthorizationRequestEvent;

    fn evolve(mut self, event: &AuthorizationRequestEvent) -> Self {
        match event {
            AuthorizationRequestEvent::Created(created) => {
                self = Self {
                    authorization_request: Some(*created.authorization_request.clone()),
                    validated: false,
                    vp_token: None,
                };
            }
            AuthorizationRequestEvent::SIOPv2ResponseVerified(verified) => self.validated = verified.validated,
            AuthorizationRequestEvent::OID4VPResponseVerified(verified) => {
                self.validated = verified.validated;
                self.vp_token = Some(verified.vp_token.clone());
            }
            AuthorizationRequestEvent::FormUrlEncodedCreated(_) | AuthorizationRequestEvent::ObjectSigned(_) => {}
        }
        self
    }

    /// The state is read from the latest `created` on: `created` starts a request over and keeps nothing of before, so
    /// a command on a `state` used many times does not read the requests of before.
    fn from_latest() -> Option<&'static str> {
        Some(<AuthorizationRequestCreated as architecturekit::Event>::EVENT_TYPE)
    }
}

/// The subject of the request `state`.
#[must_use]
pub fn subject(state: &str) -> Subject {
    subjects::of(state)
}

/// Creates the request `state`, built by the relying party before the decision, or starts it over.
#[derive(Clone, Debug)]
pub struct CreateAuthorizationRequest {
    pub state: String,
    pub request: BuiltRequest,
}

/// Signs the request object of the request `state`.
#[derive(Clone, Debug)]
pub struct SignAuthorizationRequestObject {
    pub state: String,
}

/// Verifies a wallet's response to the request `state`.
#[derive(Clone, Debug)]
pub struct VerifyAuthorizationResponse {
    pub state: String,
    pub authorization_response: GenericAuthorizationResponse,
}

macro_rules! request_command {
    ($command:ident, $operation:literal) => {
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
                subject(&self.state)
            }

            fn preconditions(&self) -> Vec<Precondition> {
                vec![Precondition::on_state_read()]
            }
        }
    };
}

request_command!(CreateAuthorizationRequest, "verification.authorization_requests.create");
request_command!(
    SignAuthorizationRequestObject,
    "verification.authorization_requests.sign"
);
request_command!(
    VerifyAuthorizationResponse,
    "verification.authorization_requests.response.verify"
);

/// The type of the deciders of a request.
pub type RequestDecider<C> = Decider<C, AuthorizationRequest, AuthorizationRequestError>;

/// The events, or [`AuthorizationRequestError::TooLarge`] if one would not fit into the database.
fn fitting(
    size: &EventSize,
    state: &str,
    events: Vec<AuthorizationRequestEvent>,
) -> Result<Vec<AuthorizationRequestEvent>, AuthorizationRequestError> {
    if size.all_fit(&subject(state), &events) {
        Ok(events)
    } else {
        Err(TooLarge)
    }
}

/// Creates a request, or starts over a request that exists: whatever it held before no longer counts.
#[must_use]
pub fn create_authorization_request(size: EventSize) -> RequestDecider<CreateAuthorizationRequest> {
    Decider::new(
        move |command: CreateAuthorizationRequest, _request: AuthorizationRequest| {
            let size = size.clone();
            async move {
                let BuiltRequest {
                    authorization_request,
                    form_url_encoded_authorization_request,
                } = command.request;
                let events = vec![
                    AuthorizationRequestEvent::Created(AuthorizationRequestCreated {
                        authorization_request: Box::new(authorization_request),
                    }),
                    AuthorizationRequestEvent::FormUrlEncodedCreated(FormUrlEncodedAuthorizationRequestCreated {
                        form_url_encoded_authorization_request,
                    }),
                ];
                fitting(&size, &command.state, events)
            }
        },
    )
}

/// Signs the request object of a created request, again on every command.
#[must_use]
pub fn sign_authorization_request_object(
    size: EventSize,
    relying_party: Arc<dyn RelyingParty>,
) -> RequestDecider<SignAuthorizationRequestObject> {
    Decider::new(
        move |command: SignAuthorizationRequestObject, request: AuthorizationRequest| {
            let size = size.clone();
            let relying_party = Arc::clone(&relying_party);
            async move {
                let authorization_request = request.authorization_request.ok_or(MissingAuthorizationRequest)?;
                let signed_authorization_request_object = relying_party
                    .sign_request_object(&authorization_request)
                    .await
                    .map_err(AuthorizationRequestSigningError)?;
                let events = vec![AuthorizationRequestEvent::ObjectSigned(
                    AuthorizationRequestObjectSigned {
                        signed_authorization_request_object,
                    },
                )];
                fitting(&size, &command.state, events)
            }
        },
    )
}

/// The refusal of a response to a request verified already.
fn verified_already() -> AuthorizationRequestError {
    InvalidOID4VPAuthorizationResponse("Nonce has already been validated.".to_string())
}

/// Takes a response for a created request of its kind while none was verified, if the relying party verifies it. The
/// relying party is asked inside the decision, after the request was found, is unverified and of the response's kind.
#[must_use]
pub fn verify_authorization_response(
    size: EventSize,
    relying_party: Arc<dyn RelyingParty>,
) -> RequestDecider<VerifyAuthorizationResponse> {
    Decider::new(
        move |command: VerifyAuthorizationResponse, request: AuthorizationRequest| {
            decide_verification(size.clone(), Arc::clone(&relying_party), command, request)
        },
    )
}

/// As [`verify_authorization_response`], but for a request whose `OpenID4VP` response was verified already, takes an
/// `OpenID4VP` response again, writing nothing, if the relying party verifies it to the decoded VP token recorded: the
/// identical response, or another presentation of the same credentials for the same request. Any other response is
/// refused as before. The relying party is asked again, and fetches status lists again. For the authorization context,
/// whose follow-up may be retried after its own write failed.
#[must_use]
pub fn verify_openid4vp_response_again(
    size: EventSize,
    relying_party: Arc<dyn RelyingParty>,
) -> RequestDecider<VerifyAuthorizationResponse> {
    Decider::new(
        move |command: VerifyAuthorizationResponse, request: AuthorizationRequest| {
            let size = size.clone();
            let relying_party = Arc::clone(&relying_party);
            async move {
                let (
                    true,
                    Some(recorded),
                    Some(GenericAuthorizationRequest::OID4VP(oid4vp_request)),
                    GenericAuthorizationResponse::OID4VP(response),
                ) = (
                    request.validated,
                    &request.vp_token,
                    &request.authorization_request,
                    &command.authorization_response,
                )
                else {
                    return decide_verification(size, relying_party, command, request).await;
                };
                let vp_token = relying_party
                    .verify_oid4vp_response(oid4vp_request, response)
                    .await
                    .map_err(|_| verified_already())?;
                if serde_json::to_value(&vp_token).ok() == serde_json::to_value(recorded).ok() {
                    Ok(Vec::new())
                } else {
                    Err(verified_already())
                }
            }
        },
    )
}

/// The decision of [`verify_authorization_response`]: existence, verified once, kind, then the relying party.
async fn decide_verification(
    size: EventSize,
    relying_party: Arc<dyn RelyingParty>,
    command: VerifyAuthorizationResponse,
    request: AuthorizationRequest,
) -> Result<Vec<AuthorizationRequestEvent>, AuthorizationRequestError> {
    let authorization_request = request.authorization_request.ok_or(MissingAuthorizationRequest)?;
    if request.validated {
        return Err(verified_already());
    }
    let event = match command.authorization_response {
        GenericAuthorizationResponse::SIOPv2(response) => {
            let GenericAuthorizationRequest::SIOPv2(siopv2_request) = &authorization_request else {
                return Err(InvalidSIOPv2AuthorizationResponse(
                    "The authorization request is not a SIOPv2 authorization request.".to_string(),
                ));
            };
            relying_party
                .verify_siopv2_response(siopv2_request, &response)
                .await
                .map_err(InvalidSIOPv2AuthorizationResponse)?;
            AuthorizationRequestEvent::SIOPv2ResponseVerified(SIOPv2AuthorizationResponseVerified {
                id_token: response.extension.id_token,
                state: response.state,
                validated: true,
            })
        }
        GenericAuthorizationResponse::OID4VP(response) => {
            let GenericAuthorizationRequest::OID4VP(oid4vp_request) = &authorization_request else {
                return Err(InvalidOID4VPAuthorizationResponse(
                    "The authorization request is not an OID4VP authorization request.".to_string(),
                ));
            };
            let vp_token = relying_party
                .verify_oid4vp_response(oid4vp_request, &response)
                .await
                .map_err(InvalidOID4VPAuthorizationResponse)?;
            AuthorizationRequestEvent::OID4VPResponseVerified(OID4VPAuthorizationResponseVerified {
                vp_token,
                state: response.state,
                validated: true,
            })
        }
    };
    fitting(&size, &command.state, vec![event])
}
