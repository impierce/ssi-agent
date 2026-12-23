//! The read model `authorization-requests` (`model/verification/read-models.esdm.yaml`), in memory, rebuilt from the
//! first event on every start. The projection reads the subjects of the requests and keeps one item per request, by
//! the segment of its subject, in the shape in which the routes answer. `created` starts the item over; every other
//! event changes the item of its subject, or makes one from the defaults, so that the read model takes histories the
//! deciders do not write, as the views did.

use crate::generic_oid4vc::GenericAuthorizationRequest;
use crate::request::AuthorizationRequestEvent;
use crate::subjects;
use architecturekit::{Envelope, InMemoryView, Projection, Revision, ViewError};
use oid4vp::token::vp_token_validator::DecodedVpToken;
use serde::{Deserialize, Serialize};

/// An item of `authorization-requests`: what the routes answer of a request, without its ID.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct AuthorizationRequestItem {
    /// The segment of the request's subject, by which the item is kept; no field of the answer.
    #[serde(skip)]
    pub segment: String,
    pub authorization_request: Option<GenericAuthorizationRequest>,
    pub form_url_encoded_authorization_request: Option<String>,
    pub signed_authorization_request_object: Option<String>,
    pub id_token: Option<String>,
    pub vp_token: Option<DecodedVpToken>,
    pub state: Option<String>,
    pub validated: bool,
}

/// `authorization-requests`: every request, by the segment of its subject, in the order of its first event. Requests
/// are never taken out.
#[derive(Debug)]
pub struct AuthorizationRequests {
    pub(crate) view: InMemoryView<String, AuthorizationRequestItem>,
}

impl Default for AuthorizationRequests {
    fn default() -> Self {
        Self {
            view: InMemoryView::new(|item: &AuthorizationRequestItem| item.segment.clone()),
        }
    }
}

impl Projection for AuthorizationRequests {
    type Event = AuthorizationRequestEvent;
    type Error = ViewError;

    async fn apply(&self, event: Envelope<AuthorizationRequestEvent>) -> Result<(), ViewError> {
        // The deciders write on the subjects of requests only.
        let Some(segment) = subjects::AUTHORIZATION_REQUESTS.value(&event.subject, "segment") else {
            return Ok(());
        };
        let segment = segment.to_string();
        self.view.upsert(&segment, &event, |item| {
            item.segment.clone_from(&segment);
            match &event.data {
                AuthorizationRequestEvent::Created(created) => {
                    *item = AuthorizationRequestItem {
                        segment: segment.clone(),
                        authorization_request: Some(*created.authorization_request.clone()),
                        ..AuthorizationRequestItem::default()
                    };
                }
                AuthorizationRequestEvent::FormUrlEncodedCreated(created) => {
                    item.form_url_encoded_authorization_request =
                        Some(created.form_url_encoded_authorization_request.clone());
                }
                AuthorizationRequestEvent::ObjectSigned(signed) => {
                    item.signed_authorization_request_object = Some(signed.signed_authorization_request_object.clone());
                }
                AuthorizationRequestEvent::SIOPv2ResponseVerified(verified) => {
                    item.id_token = Some(verified.id_token.clone());
                    item.state.clone_from(&verified.state);
                    item.validated = verified.validated;
                }
                AuthorizationRequestEvent::OID4VPResponseVerified(verified) => {
                    item.vp_token = Some(verified.vp_token.clone());
                    item.state.clone_from(&verified.state);
                    item.validated = verified.validated;
                }
            }
        })?;
        Ok(())
    }

    fn seen(&self, event_id: Revision) {
        self.view.seen(event_id);
    }
}
