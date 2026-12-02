//! The integration events of authorization requests, with the types, payloads and IDs `docs/integration-events.md`
//! documents, from the stored events of this crate. The application publishes them to its event bus with a projection
//! of the request events (`Verification::start_request_projection`), numbering them with [`IntegrationEvents`].

use crate::generic_oid4vc::GenericAuthorizationRequest;
use crate::request::AuthorizationRequestEvent;
use crate::subjects;
use chrono::{DateTime, Utc};
use oid4vp::token::vp_token_validator::DecodedVpToken;
use serde::{Deserialize, Serialize};
use shared_kernel::event_bus::CloudEvent;
use shared_kernel::IntegrationEvent;
use std::collections::HashMap;

/// Public integration events emitted by the core presentation verification bounded context.
#[allow(
    clippy::doc_markdown,
    reason = "the descriptions `docs/integration-events.md` publishes"
)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, IntegrationEvent)]
#[serde(tag = "type", content = "data")]
#[integration_event(source = "/services/verification")]
pub enum VerificationIntegrationEvent {
    /// OID4VP presentation exchange requested from holder.
    #[serde(rename = "com.impierce.unicore.verification.presentation.requested")]
    PresentationRequested {
        /// Unique identifier of the authorization request.
        #[integration_event(subject)]
        request_id: String,
        /// Relying party `client_id` associated with the request.
        #[serde(skip_serializing_if = "Option::is_none")]
        client_id: Option<String>,
    },
    /// Cryptographic presentation verified successfully.
    #[serde(rename = "com.impierce.unicore.verification.presentation.verified")]
    PresentationVerified {
        /// Unique identifier of the authorization request.
        #[integration_event(subject)]
        request_id: String,
        /// Whether the cryptographic presentation validation succeeded (`true`).
        validated: bool,
        /// Optional OAuth2 `state` value echoed from the authorization response.
        #[serde(skip_serializing_if = "Option::is_none")]
        state: Option<String>,
        /// Decoded verifiable presentations extracted from an OID4VP `vp_token` response.
        #[serde(skip_serializing_if = "Option::is_none")]
        presentations: Option<DecodedVpToken>,
    },
    /// Presentation verification failed or rejected.
    #[serde(rename = "com.impierce.unicore.verification.presentation.failed")]
    PresentationFailed {
        /// Unique identifier of the authorization request.
        #[integration_event(subject)]
        request_id: String,
        /// Human-readable reason for the verification failure.
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
}

/// The aggregate type in the ID of a request's integration event, `authorization_request:<request ID>:<sequence>`, as
/// the context before names its events.
pub const AGGREGATE_TYPE: &str = "authorization_request";

/// The client ID of `request`.
fn client_id(request: &GenericAuthorizationRequest) -> String {
    match request {
        GenericAuthorizationRequest::SIOPv2(request) => request.body.client_id.clone(),
        GenericAuthorizationRequest::OID4VP(request) => request.body.client_id.clone(),
    }
}

/// The `state` of `request`, which is its ID.
fn state_of(request: &GenericAuthorizationRequest) -> Option<&str> {
    match request {
        GenericAuthorizationRequest::SIOPv2(request) => request.body.state.as_deref(),
        GenericAuthorizationRequest::OID4VP(request) => request.body.state.as_deref(),
    }
}

/// The integration event of `event` of the request `request_id`, if it has one: `created` is `presentation.requested`
/// with the request's client ID, a verified event `presentation.verified`, or `presentation.failed` were it not
/// validated, which no decider writes. The request by reference and the request object have none; the ID token of a
/// `SIOPv2` response is not passed on.
#[must_use]
pub fn integration_event(event: &AuthorizationRequestEvent, request_id: &str) -> Option<VerificationIntegrationEvent> {
    let failed = || VerificationIntegrationEvent::PresentationFailed {
        request_id: request_id.to_string(),
        reason: Some("Verification failed".to_string()),
    };
    match event {
        AuthorizationRequestEvent::Created(created) => Some(VerificationIntegrationEvent::PresentationRequested {
            request_id: request_id.to_string(),
            client_id: Some(client_id(&created.authorization_request)),
        }),
        AuthorizationRequestEvent::SIOPv2ResponseVerified(verified) => Some(if verified.validated {
            VerificationIntegrationEvent::PresentationVerified {
                request_id: request_id.to_string(),
                validated: true,
                state: verified.state.clone(),
                presentations: None,
            }
        } else {
            failed()
        }),
        AuthorizationRequestEvent::OID4VPResponseVerified(verified) => Some(if verified.validated {
            VerificationIntegrationEvent::PresentationVerified {
                request_id: request_id.to_string(),
                validated: true,
                state: verified.state.clone(),
                presentations: Some(verified.vp_token.clone()),
            }
        } else {
            failed()
        }),
        AuthorizationRequestEvent::FormUrlEncodedCreated(_) | AuthorizationRequestEvent::ObjectSigned(_) => None,
    }
}

/// The integration event of `event`, the `sequence`-th event of the request `request_id`, counted from 1, stored at
/// `time`, as a [`CloudEvent`] with the ID `authorization_request:<request ID>:<sequence>` that the context before gives
/// it. It carries no caller: the events of this crate record none.
#[must_use]
pub fn cloud_event(
    event: &AuthorizationRequestEvent,
    request_id: &str,
    sequence: usize,
    time: DateTime<Utc>,
) -> Option<CloudEvent> {
    let mut cloud_event = integration_event(event, request_id)?
        .into_cloud_event(None, None)
        .ok()?;
    cloud_event.id = format!("{AGGREGATE_TYPE}:{request_id}:{sequence}");
    cloud_event.time = Some(time);
    Some(cloud_event)
}

/// Numbers the events of each request from its first, as the event store of `cqrs-es` did, and knows the ID of each
/// request from its `created` event, since its subject names it by a segment only. A consumer feeds it every event of
/// the requests, from the first, in order.
#[derive(Debug, Default)]
pub struct IntegrationEvents {
    requests: HashMap<String, (Option<String>, usize)>,
}

impl IntegrationEvents {
    /// The integration event of `event`, stored on `subject` at `time`, if it has one. Every event counts for the
    /// sequence of its request, also one without an integration event; an event on a subject that names no request,
    /// or of a request whose `created` event was not seen, has none.
    pub fn next(
        &mut self,
        subject: &str,
        event: &AuthorizationRequestEvent,
        time: DateTime<Utc>,
    ) -> Option<CloudEvent> {
        let segment = subjects::AUTHORIZATION_REQUESTS.value(subject, "segment")?;
        let (request_id, sequence) = self.requests.entry(segment.to_string()).or_default();
        *sequence += 1;
        if let AuthorizationRequestEvent::Created(created) = event {
            *request_id = state_of(&created.authorization_request).map(ToString::to_string);
        }
        cloud_event(event, request_id.as_deref()?, *sequence, time)
    }
}
