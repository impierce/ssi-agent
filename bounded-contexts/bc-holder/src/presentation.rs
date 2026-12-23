//! The presentation: a presentation of holder credentials, signed by the holder. Subject
//! `/holder/presentation/{presentation_id}`.

use crate::data::PresentationJwt;
use crate::error::PresentationError::{
    self, InvalidUrlError, KeyIdError, MissingIdentifierError, PresentationTooLargeError, SerializationError,
    SigningError,
};
use crate::size::EventSize;
use crate::subjects::PRESENTATIONS;
use crate::Id;
use agent_holder::credential::signed::SignedCredential;
use agent_holder::presentation::aggregate::presentation_claims;
use agent_holder::services::HolderServices;
use agent_shared::config::SupportedDidMethod;
use architecturekit::{Command, Decider, Event, Events, Precondition, State, Subject};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::{DateTime, Utc};
use identity_kit::{did::Did, vc::Jwt};
use jsonwebtoken::Algorithm;
use oid4vc_core::{Sign as _, Subject as _};
use serde::{Deserialize, Serialize};
use shared_kernel::authorization::CommandOperation;
use std::sync::Arc;

/// Named `created` in the model, so its type is `...presentation.created`.
#[derive(Clone, Debug, Serialize, Deserialize, Event)]
#[event(type = "com.impierce.unicore.holder.presentation.created")]
pub struct PresentationCreated {
    pub presentation_id: String,
    pub signed_presentation: PresentationJwt,
}

#[derive(Clone, Debug, Events)]
pub enum PresentationEvent {
    Created(PresentationCreated),
}

/// No decision on a presentation depends on earlier events.
#[derive(Clone, Debug, Default)]
pub struct Presentation;

impl State for Presentation {
    type Event = PresentationEvent;

    fn evolve(self, event: &PresentationEvent) -> Self {
        match event {
            PresentationEvent::Created(_) => self,
        }
    }
}

/// Signs a presentation of the given credentials with the holder's preferred DID method and signing algorithm.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreatePresentation {
    pub presentation_id: Id,
    pub signed_credentials: Vec<SignedCredential>,
}

/// As is, a presentation created again under the same ID replaces the earlier one; the decision reads no state.
impl CreatePresentation {
    /// The operation name of the command, for authorization and the log, as `agent_holder` names it.
    pub const OPERATION: &'static str = "holder.presentations.create";
}

impl CommandOperation for CreatePresentation {
    fn operation_name(&self) -> &'static str {
        Self::OPERATION
    }
}

impl Command for CreatePresentation {
    fn subject(&self) -> Subject {
        PRESENTATIONS.build(&[&self.presentation_id])
    }

    fn preconditions(&self) -> Vec<Precondition> {
        vec![Precondition::unconditionally()]
    }
}

/// Signs with the keys of `services`, with the DID method `did_method` and the algorithm `algorithm`. The presentation
/// is valid from `now`, which is read once per decision, before the decision. A presentation whose event would not
/// fit into the database (`size`) is refused.
#[must_use]
pub fn create_presentation(
    services: Arc<HolderServices>,
    did_method: SupportedDidMethod,
    algorithm: Algorithm,
    now: impl Fn() -> DateTime<Utc> + Send + Sync + 'static,
    size: EventSize,
) -> Decider<CreatePresentation, Presentation, PresentationError> {
    let did_method = did_method.to_string();
    Decider::new(move |command: CreatePresentation, _presentation: Presentation| {
        let services = Arc::clone(&services);
        let size = size.clone();
        let did_method = did_method.clone();
        let not_before = now().timestamp();
        async move {
            let subject = command.subject();
            let holder = &services.holder;
            let holder_did: Did = holder
                .identifier(&did_method, algorithm)
                .await
                .map_err(|error| MissingIdentifierError(error.to_string()))?
                .parse()
                .map_err(|error: identity_kit::did::DidError| InvalidUrlError(error.to_string()))?;
            let (mut claims, typ) = presentation_claims(holder_did, command.signed_credentials)?;
            claims.nbf = Some(not_before);

            let kid = holder.key_id(&did_method, algorithm).await.ok_or(KeyIdError)?;
            let header = jsonwebtoken::Header {
                alg: algorithm,
                typ: Some(typ.to_string()),
                kid: Some(kid),
                ..Default::default()
            };
            let message = [encode(&header)?, encode(&claims)?].join(".");
            let signature = holder
                .sign(&message, &did_method, algorithm)
                .await
                .map_err(|error| SigningError(error.to_string()))?;
            let jwt = Jwt::new(format!("{message}.{}", URL_SAFE_NO_PAD.encode(signature)))
                .map_err(|error| SerializationError(error.to_string()))?;

            let created = PresentationCreated {
                presentation_id: command.presentation_id.into(),
                signed_presentation: PresentationJwt::new(jwt),
            };
            if !size.fits(&subject, &created) {
                return Err(PresentationTooLargeError);
            }
            Ok(vec![PresentationEvent::Created(created)])
        }
    })
}

fn encode(value: &impl Serialize) -> Result<String, PresentationError> {
    serde_json::to_vec(value)
        .map(|json| URL_SAFE_NO_PAD.encode(json))
        .map_err(|error| SerializationError(error.to_string()))
}
