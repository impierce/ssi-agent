//! An `OAuth2` authorization request a wallet pushed to `/auth/par`, as a pushed or as an interactive authorization
//! request, from its creation to the end-user's consent, its refusal, a verified `OpenID4VP` presentation or its expiry.
//! Subject `/authorization/oauth2-authorization-request/{segment}`, the segment derived from the request's ID, its
//! `request_uri` or `auth_session`.
//!
//! A request is created once, and no decision is made on a request never created. Every command declares "state as
//! read", so that of two decisions at the same time one fails with a conflict.

use crate::error::OAuth2AuthorizationRequestError::{
    self, AlreadyCreated, ConsentAlreadyDecided, NotFound, OpenID4VpCreationError, OpenID4VpVerificationError,
    ResponseToAnotherRequest, TooLarge,
};
use crate::ports::{OpenId4VpPresentationService, PresentationRequestError};
use crate::schemas::event;
use crate::subjects::{self, Aggregate};
use crate::values::{Clock, ConsentStatus};
use architecturekit::{Command, Decider, Events, Precondition, State, Subject};
use eventsourcingdb::EventSize;
use oid4vci::authorization_details::AuthorizationDetailsObject;
use oid4vci::authorization_request::{AuthorizationRequest, CodeChallengeMethod};
use oid4vci::InteractionType;
use serde::{Deserialize, Serialize};
use shared_kernel::authorization::CommandOperation;
use std::sync::Arc;
use url::Url;

/// A pushed or interactive authorization request was recorded.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RequestCreated {
    pub oauth2_authorization_request_id: String,
    pub response_type: String,
    /// The `state` of the request; the empty string without one.
    pub state: String,
    pub client_id: String,
    pub redirect_uri: Option<Url>,
    pub scope: Option<String>,
    pub issuer_state: Option<String>,
    pub authorization_details: Option<Vec<AuthorizationDetailsObject>>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<CodeChallengeMethod>,
    /// Unix time in seconds.
    pub expires_at: i64,
    /// The `OpenID4VP` request of an interactive request.
    // TODO: This does not belong here, but with the current architecture for now we need it to be able to link the
    // authorization request to the interaction session in the interactive authorization flow.
    pub openid4vp_request: Option<serde_json::Value>,
    /// The `state` of the `OpenID4VP` request of an interactive request, which the facade generates for it, a UUID; a
    /// follow-up is taken only with a response of this `state`. `None` for a pushed request.
    pub presentation_request_state: Option<String>,
}
event!(
    RequestCreated,
    "com.impierce.unicore.authorization.oauth2-authorization-request.created"
);

/// The consent status of a request, which each consent event repeats.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ConsentChanged {
    pub oauth2_authorization_request_id: String,
    pub consent_status: ConsentStatus,
}

/// A decision came after the request's expiry.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RequestExpired(pub ConsentChanged);
event!(
    RequestExpired,
    "com.impierce.unicore.authorization.oauth2-authorization-request.expired"
);

/// The end-user granted consent, or the wallet answered with a verified `OpenID4VP` response.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ConsentGranted(pub ConsentChanged);
event!(
    ConsentGranted,
    "com.impierce.unicore.authorization.oauth2-authorization-request.consent-granted"
);

/// The end-user denied consent.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ConsentRejected(pub ConsentChanged);
event!(
    ConsentRejected,
    "com.impierce.unicore.authorization.oauth2-authorization-request.consent-rejected"
);

#[allow(clippy::large_enum_variant, reason = "events are created one at a time")]
#[derive(Clone, Debug, PartialEq, Events)]
pub enum RequestEvent {
    Created(RequestCreated),
    Expired(RequestExpired),
    ConsentGranted(ConsentGranted),
    ConsentRejected(ConsentRejected),
}

impl RequestEvent {
    /// The consent status a consent event sets, `None` for `created`.
    #[must_use]
    pub fn consent_status(&self) -> Option<ConsentStatus> {
        match self {
            Self::Created(_) => None,
            Self::Expired(RequestExpired(changed))
            | Self::ConsentGranted(ConsentGranted(changed))
            | Self::ConsentRejected(ConsentRejected(changed)) => Some(changed.consent_status),
        }
    }
}

/// A request as its events say: its record, once created, and where its consent stands.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Request {
    pub record: Option<RequestCreated>,
    pub consent_status: ConsentStatus,
}

impl State for Request {
    type Event = RequestEvent;

    fn evolve(mut self, event: &RequestEvent) -> Self {
        match event {
            RequestEvent::Created(created) => self.record = Some(created.clone()),
            other => {
                if let Some(status) = other.consent_status() {
                    self.consent_status = status;
                }
            }
        }
        self
    }
}

/// The subject of the request `id`.
#[must_use]
pub fn subject(id: &str) -> Subject {
    subjects::of(Aggregate::OAuth2AuthorizationRequest, id)
}

/// What the `OpenID4VP` presentation service answered when asked for the `OpenID4VP` request of an interactive request.
#[derive(Clone, Debug, PartialEq)]
pub enum OpenId4VpRequest {
    /// The request is no interactive one of the type `OpenID4VP`, or has no `state` for its `OpenID4VP` request; the
    /// service was not asked.
    NotAsked,
    /// The `OpenID4VP` request, created under `state`.
    Created { state: String, request: serde_json::Value },
    /// The service refused the request as too large to be kept.
    TooLarge,
    /// The service's write conflicted with another one.
    Conflict,
    /// The service failed, with this message.
    Failed(String),
}

/// Asks `service` for the `OpenID4VP` request of a request of `interaction_type`, with `presentation_request_state` as
/// its `state`, if it is an interactive request of the type `OpenID4VP`.
pub async fn ask_for_openid4vp_request(
    service: &dyn OpenId4VpPresentationService,
    interaction_type: Option<&InteractionType>,
    presentation_request_state: Option<&str>,
) -> OpenId4VpRequest {
    if !matches!(interaction_type, Some(InteractionType::OpenId4VpPresentation)) {
        return OpenId4VpRequest::NotAsked;
    }
    // TODO: refactor state handling according to https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#section-5.3
    // Currently the unwrap_or_default is a shortcut for the fact it's optional in the PAR but we haven't made it optional in the OID4VP request
    let Some(state) = presentation_request_state else {
        return OpenId4VpRequest::NotAsked;
    };
    match service.create_openid4vp_presentation_request(state.to_string()).await {
        Ok(request) => OpenId4VpRequest::Created {
            state: state.to_string(),
            request,
        },
        Err(PresentationRequestError::TooLarge) => OpenId4VpRequest::TooLarge,
        Err(PresentationRequestError::Conflict) => OpenId4VpRequest::Conflict,
        Err(PresentationRequestError::Other(error)) => OpenId4VpRequest::Failed(error.to_string()),
    }
}

/// Records a pushed or interactive authorization request.
#[derive(Clone, Debug)]
pub struct CreateRequest {
    pub id: String,
    pub pushed_authorization_request: AuthorizationRequest,
    /// Unix time in seconds.
    pub expires_at: i64,
    pub interaction_type: Option<InteractionType>,
    /// What the `OpenID4VP` presentation service answered, asked before the decision.
    pub openid4vp_request: OpenId4VpRequest,
}

/// Grants consent to a request, or records that it expired before. The decider reads the time.
#[derive(Clone, Debug)]
pub struct GrantConsent {
    pub id: String,
}

/// Denies consent to a request, or records that it expired before. The decider reads the time.
#[derive(Clone, Debug)]
pub struct RejectConsent {
    pub id: String,
}

/// Takes the wallet's `OpenID4VP` response to an interactive authorization request. The decider reads the time after
/// the response is verified.
#[derive(Clone, Debug)]
pub struct SubmitOpenId4VpResponse {
    pub id: String,
    pub openid4vp_response: serde_json::Value,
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
                subject(&self.id)
            }

            fn preconditions(&self) -> Vec<Precondition> {
                vec![Precondition::on_state_read()]
            }
        }
    };
}

request_command!(CreateRequest, "authorization.oauth2_authorization_requests.create");
request_command!(
    GrantConsent,
    "authorization.oauth2_authorization_requests.consent.grant"
);
request_command!(
    RejectConsent,
    "authorization.oauth2_authorization_requests.consent.reject"
);
request_command!(
    SubmitOpenId4VpResponse,
    "authorization.oauth2_authorization_requests.openid4vp_response.submit"
);

/// The type of the deciders of a request.
pub type RequestDecider<C> = Decider<C, Request, OAuth2AuthorizationRequestError>;

/// The events, or [`OAuth2AuthorizationRequestError::TooLarge`] if one would not fit into the database.
fn fitting(
    size: &EventSize,
    id: &str,
    events: Vec<RequestEvent>,
) -> Result<Vec<RequestEvent>, OAuth2AuthorizationRequestError> {
    if size.all_fit(&subject(id), &events) {
        Ok(events)
    } else {
        Err(TooLarge)
    }
}

/// Records a request that does not exist yet; an interactive one of the type `OpenID4VP` only with the `OpenID4VP`
/// request the presentation service created for it.
#[must_use]
pub fn create_request(size: EventSize) -> RequestDecider<CreateRequest> {
    Decider::new(move |command: CreateRequest, request: Request| {
        let size = size.clone();
        async move {
            if request.record.is_some() {
                return Err(AlreadyCreated);
            }
            let (openid4vp_request, presentation_request_state) = match command.openid4vp_request {
                OpenId4VpRequest::Created { state, request } => (Some(request), Some(state)),
                OpenId4VpRequest::TooLarge => return Err(TooLarge),
                OpenId4VpRequest::Conflict => {
                    return Err(OpenID4VpCreationError(
                        "the OpenID4VP request conflicted with another write".to_string(),
                    ))
                }
                OpenId4VpRequest::Failed(message) => return Err(OpenID4VpCreationError(message)),
                OpenId4VpRequest::NotAsked
                    if matches!(command.interaction_type, Some(InteractionType::OpenId4VpPresentation)) =>
                {
                    return Err(OpenID4VpCreationError(
                        "the OpenID4VP presentation service was not asked".to_string(),
                    ))
                }
                OpenId4VpRequest::NotAsked => (None, None),
            };
            let pushed = command.pushed_authorization_request;
            let events = vec![RequestEvent::Created(RequestCreated {
                oauth2_authorization_request_id: command.id.clone(),
                response_type: pushed.response_type,
                // TODO: required or optional?
                state: pushed.state.unwrap_or_default(),
                client_id: pushed.client_id,
                redirect_uri: pushed.redirect_uri,
                scope: pushed.scope,
                issuer_state: pushed.issuer_state,
                authorization_details: pushed.authorization_details,
                code_challenge: pushed.code_challenge,
                code_challenge_method: pushed.code_challenge_method,
                expires_at: command.expires_at,
                openid4vp_request,
                presentation_request_state,
            })];
            fitting(&size, &command.id, events)
        }
    })
}

/// The decision on a created request at `now`: `expired` after its expiry, else `decision`.
fn decide(
    size: &EventSize,
    request: &Request,
    now: i64,
    decision: impl FnOnce(ConsentChanged) -> RequestEvent,
    status: ConsentStatus,
) -> Result<Vec<RequestEvent>, OAuth2AuthorizationRequestError> {
    let Some(record) = &request.record else {
        return Err(NotFound);
    };
    let id = record.oauth2_authorization_request_id.clone();
    let event = if now > record.expires_at {
        RequestEvent::Expired(RequestExpired(ConsentChanged {
            oauth2_authorization_request_id: id.clone(),
            consent_status: ConsentStatus::Expired,
        }))
    } else {
        decision(ConsentChanged {
            oauth2_authorization_request_id: id.clone(),
            consent_status: status,
        })
    };
    fitting(size, &id, vec![event])
}

/// Grants consent to a created request whose consent is not decided; after its expiry by `clock`, records that it
/// expired.
#[must_use]
pub fn grant_consent(size: EventSize, clock: Clock) -> RequestDecider<GrantConsent> {
    Decider::new(move |_command: GrantConsent, request: Request| {
        let size = size.clone();
        let clock = Arc::clone(&clock);
        async move {
            if request.record.is_none() {
                return Err(NotFound);
            }
            if request.consent_status.is_decided() {
                return Err(ConsentAlreadyDecided);
            }
            decide(
                &size,
                &request,
                clock(),
                |changed| RequestEvent::ConsentGranted(ConsentGranted(changed)),
                ConsentStatus::Granted,
            )
        }
    })
}

/// Denies consent to a created request whose consent is not decided; after its expiry by `clock`, records that it
/// expired.
#[must_use]
pub fn reject_consent(size: EventSize, clock: Clock) -> RequestDecider<RejectConsent> {
    Decider::new(move |_command: RejectConsent, request: Request| {
        let size = size.clone();
        let clock = Arc::clone(&clock);
        async move {
            if request.record.is_none() {
                return Err(NotFound);
            }
            if request.consent_status.is_decided() {
                return Err(ConsentAlreadyDecided);
            }
            decide(
                &size,
                &request,
                clock(),
                |changed| RequestEvent::ConsentRejected(ConsentRejected(changed)),
                ConsentStatus::Rejected,
            )
        }
    })
}

/// Takes an `OpenID4VP` response for a created request whose consent is not decided, if it answers the `OpenID4VP`
/// request of the request, the one its `state` names, and `service` verifies it: the response is verified before the
/// expiry is looked at, and grants consent unless the request expired by `clock`, read
/// once the verification has answered. The service is asked inside the decision, since its refusal comes after that of
/// a decided request and before the expiry.
#[must_use]
pub fn submit_openid4vp_response(
    size: EventSize,
    service: Arc<dyn OpenId4VpPresentationService>,
    clock: Clock,
) -> RequestDecider<SubmitOpenId4VpResponse> {
    Decider::new(move |command: SubmitOpenId4VpResponse, request: Request| {
        let service = Arc::clone(&service);
        let size = size.clone();
        let clock = Arc::clone(&clock);
        async move {
            let Some(record) = &request.record else {
                return Err(NotFound);
            };
            if request.consent_status.is_decided() {
                return Err(ConsentAlreadyDecided);
            }
            let state = command
                .openid4vp_response
                .get("state")
                .and_then(serde_json::Value::as_str);
            if record.presentation_request_state.is_none() || state != record.presentation_request_state.as_deref() {
                return Err(ResponseToAnotherRequest);
            }
            service
                .verify_openid4vp_response(command.openid4vp_response)
                .await
                .map_err(|error| OpenID4VpVerificationError(error.to_string()))?;
            // TODO: is this expiry date the only factor preventing replay? Not sure to use Nonce, state, or auth_session but one of these need to be invalidated after being used once.
            decide(
                &size,
                &request,
                clock(),
                |changed| RequestEvent::ConsentGranted(ConsentGranted(changed)),
                ConsentStatus::Granted,
            )
        }
    })
}
