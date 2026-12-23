//! The integration events of authorization requests, with the types and payloads `docs/integration-events.md`
//! documents, from the stored events of this crate. The integration event stream of the application turns each stored
//! request event into its integration event through [`INTEGRATION_EVENTS`], with the ID and time of the stored event.
//! [`cloud_event`] and [`IntegrationEvents`], which number them per request as the event bus did, are no longer used by
//! the application.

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
            client_id: Some(created.authorization_request.client_id()),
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

/// The integration events of the verification context, for the integration event stream of the application.
pub const INTEGRATION_EVENTS: shared_kernel::ContextIntegrationEvents = shared_kernel::ContextIntegrationEvents {
    docs: <VerificationIntegrationEvent as shared_kernel::IntegrationEvent>::DOCS,
    stored_event_types: &[<AuthorizationRequestEvent as architecturekit::Events>::EVENT_TYPES],
    integration_event: stored_integration_event,
};

/// The integration event of a stored request event, by its type and data, with the payload, type and subject of
/// [`integration_event`]; the stream sets its ID and time. The ID of the request is the `state` of the request of
/// `created`, and the `state` of a verified response, which the facade requires and by which it found the request.
/// `Ok(None)` for an event of another aggregate or context, of a type without integration event, or without `state`.
///
/// # Errors
///
/// If the data of a request event does not decode.
pub fn stored_integration_event(
    event_type: &str,
    data: &serde_json::Value,
) -> Result<Option<CloudEvent>, serde_json::Error> {
    use architecturekit::Events as _;
    let Some(event) = AuthorizationRequestEvent::from_data(event_type, data.clone()) else {
        return Ok(None);
    };
    let event = event?;
    let request_id = match &event {
        AuthorizationRequestEvent::Created(created) => {
            state_of(&created.authorization_request).map(ToString::to_string)
        }
        AuthorizationRequestEvent::SIOPv2ResponseVerified(verified) => verified.state.clone(),
        AuthorizationRequestEvent::OID4VPResponseVerified(verified) => verified.state.clone(),
        AuthorizationRequestEvent::FormUrlEncodedCreated(_) | AuthorizationRequestEvent::ObjectSigned(_) => None,
    };
    let Some(request_id) = request_id else {
        return Ok(None);
    };
    integration_event(&event, &request_id)
        .map(|integration_event| integration_event.into_cloud_event(None, None))
        .transpose()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::request::{OID4VPAuthorizationResponseVerified, SIOPv2AuthorizationResponseVerified};
    use serde_json::json;

    fn time() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z").unwrap().to_utc()
    }

    #[test]
    fn a_verified_siopv2_response_is_presentation_verified_without_its_id_token() {
        let event = AuthorizationRequestEvent::SIOPv2ResponseVerified(SIOPv2AuthorizationResponseVerified {
            id_token: "jwt".to_string(),
            state: None,
            validated: true,
        });
        assert_eq!(
            integration_event(&event, "req-1"),
            Some(VerificationIntegrationEvent::PresentationVerified {
                request_id: "req-1".to_string(),
                validated: true,
                state: None,
                presentations: None,
            })
        );
        let projected = cloud_event(&event, "req-1", 3, time()).unwrap();
        assert_eq!(projected.id, "authorization_request:req-1:3");
        assert_eq!(
            projected.event_type,
            "com.impierce.unicore.verification.presentation.verified"
        );
        assert_eq!(projected.source, "/services/verification");
        assert_eq!(projected.subject.as_deref(), Some("req-1"));
        assert_eq!(projected.time, Some(time()));
        assert_eq!(projected.extension.callerid, None);
    }

    #[test]
    fn a_verified_oid4vp_response_carries_its_presentations() {
        let vp_token: DecodedVpToken = serde_json::from_value(json!({
            "verified-email": [{
                "issuer": "did:web:issuer.example.com",
                "credentialSubject": { "email": "user@example.com" }
            }]
        }))
        .unwrap();
        let event = AuthorizationRequestEvent::OID4VPResponseVerified(OID4VPAuthorizationResponseVerified {
            vp_token: vp_token.clone(),
            state: Some("state-123".to_string()),
            validated: true,
        });
        assert_eq!(
            integration_event(&event, "req-1"),
            Some(VerificationIntegrationEvent::PresentationVerified {
                request_id: "req-1".to_string(),
                validated: true,
                state: Some("state-123".to_string()),
                presentations: Some(vp_token),
            })
        );
        let projected = cloud_event(&event, "req-1", 2, time()).unwrap();
        assert_eq!(
            projected.data.as_ref().unwrap()["presentations"]["verified-email"][0]["credentialSubject"]["email"],
            "user@example.com"
        );
    }

    #[test]
    fn a_response_not_validated_would_be_presentation_failed() {
        let event = AuthorizationRequestEvent::SIOPv2ResponseVerified(SIOPv2AuthorizationResponseVerified {
            id_token: "jwt".to_string(),
            state: None,
            validated: false,
        });
        assert_eq!(
            integration_event(&event, "req-1"),
            Some(VerificationIntegrationEvent::PresentationFailed {
                request_id: "req-1".to_string(),
                reason: Some("Verification failed".to_string()),
            })
        );
    }

    /// The pure function of the stream gives the integration event of a stored verified response under the request
    /// its `state` names, and none for a response without `state`.
    #[test]
    fn the_integration_event_of_a_stored_event_is_that_of_its_typed_event() {
        use architecturekit::Events as _;
        let verified = |state: Option<&str>| {
            AuthorizationRequestEvent::SIOPv2ResponseVerified(SIOPv2AuthorizationResponseVerified {
                id_token: "jwt".to_string(),
                state: state.map(ToString::to_string),
                validated: true,
            })
        };
        let event = verified(Some("req-1"));
        let projected = stored_integration_event(event.event_type(), &event.to_data().unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(
            projected.event_type,
            "com.impierce.unicore.verification.presentation.verified"
        );
        assert_eq!(projected.subject.as_deref(), Some("req-1"));
        assert_eq!(
            projected.data,
            Some(json!({ "request_id": "req-1", "validated": true, "state": "req-1" }))
        );
        let event = verified(None);
        assert_eq!(
            stored_integration_event(event.event_type(), &event.to_data().unwrap()).unwrap(),
            None
        );
        assert!(stored_integration_event(event.event_type(), &json!({ "validated": "yes" })).is_err());
    }
}
