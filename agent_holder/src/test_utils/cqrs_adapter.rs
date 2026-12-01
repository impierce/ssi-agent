//! Runs scenarios of the model under `model/holder`, and the differential tests of `bc-holder`, against the
//! aggregates of this crate with the `cqrs-es` test framework.

use crate::credential::{command::CredentialCommand, signed::SignedCredential};
use crate::offer::command::OfferCommand;
use crate::presentation::command::PresentationCommand;
use cqrs_es::{test::TestFramework, Aggregate, DomainEvent as _};
use model_conformance::model::Names;
use model_conformance::scenario::{error_variant, tag, untag};
use model_conformance::{Message, Model, Outcome, ScenarioAdapter};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::Value;
use std::fmt::Debug;

/// Runs scenarios against an aggregate with the `cqrs-es` test framework. Events are read from and written as their
/// externally tagged serialization, `{"Variant": data}`; commands, which deserialize untagged, are built by
/// `command`, by variant. A refused command writes no event.
pub struct CqrsAdapter<A: Aggregate> {
    names: Names,
    services: A::Services,
    command: fn(&str, Value) -> Result<A::Command, String>,
}

impl<A: Aggregate> CqrsAdapter<A> {
    /// # Panics
    ///
    /// If the model has no names for `aggregate` of `holder`.
    pub fn new(
        model: &Model,
        aggregate: &str,
        services: A::Services,
        command: fn(&str, Value) -> Result<A::Command, String>,
    ) -> Self {
        Self {
            names: model.names("holder", aggregate).unwrap(),
            services,
            command,
        }
    }
}

impl<A> ScenarioAdapter for CqrsAdapter<A>
where
    A: Aggregate,
    A::Event: Serialize + DeserializeOwned,
    A::Error: Debug,
    A::Services: Clone,
{
    async fn run(&self, given: Vec<Message>, when: Message) -> Result<Outcome, String> {
        let given = given
            .into_iter()
            .map(|event| {
                let variant = self.names.event_variant(&event.name).map_err(|error| error.0)?;
                serde_json::from_value(tag(variant, event.data))
                    .map_err(|error| format!("event `{}` does not deserialize as `{variant}`: {error}", event.name))
            })
            .collect::<Result<Vec<A::Event>, String>>()?;
        let variant = self.names.command_variant(&when.name).map_err(|error| error.0)?;
        let command = (self.command)(variant, when.data)
            .map_err(|error| format!("command `{}` does not deserialize as `{variant}`: {error}", when.name))?;

        let result = TestFramework::<A>::with(self.services.clone())
            .given(given)
            .when_async(command)
            .await
            .inspect_result();

        match result {
            Ok(events) => events
                .into_iter()
                .map(|event| {
                    let event_type = event.event_type();
                    let (variant, data) = untag(serde_json::to_value(&event).map_err(|error| error.to_string())?)?;
                    if variant != event_type {
                        return Err(format!(
                            "event `{variant}` is persisted with the `event_type` `{event_type}`"
                        ));
                    }
                    let name = self.names.event_name(&variant).map_err(|error| error.0)?;
                    Ok(Message {
                        name: name.to_string(),
                        data,
                    })
                })
                .collect::<Result<_, _>>()
                .map(Outcome::Events),
            Err(error) => Ok(Outcome::Rejected {
                error: error_variant(&error),
            }),
        }
    }
}

fn from<T: DeserializeOwned>(data: Value) -> Result<T, String> {
    serde_json::from_value(data).map_err(|error| error.to_string())
}

/// The command `variant` of a received offer, from the data of a scenario.
///
/// # Errors
///
/// If there is no such command or the data does not deserialize.
pub fn offer_command(variant: &str, data: Value) -> Result<OfferCommand, String> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Receive {
        received_offer_id: String,
        credential_offer: oid4vci::credential_offer::CredentialOffer,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ById {
        received_offer_id: String,
    }

    Ok(match variant {
        "ReceiveCredentialOffer" => {
            let Receive {
                received_offer_id,
                credential_offer,
            } = from(data)?;
            OfferCommand::ReceiveCredentialOffer {
                received_offer_id,
                credential_offer,
            }
        }
        "AcceptCredentialOffer" => OfferCommand::AcceptCredentialOffer {
            received_offer_id: from::<ById>(data)?.received_offer_id,
        },
        "SendCredentialRequest" => OfferCommand::SendCredentialRequest {
            received_offer_id: from::<ById>(data)?.received_offer_id,
        },
        "RejectCredentialOffer" => OfferCommand::RejectCredentialOffer {
            received_offer_id: from::<ById>(data)?.received_offer_id,
        },
        other => return Err(format!("no command `{other}`")),
    })
}

/// The command `variant` of a holder credential, from the data of a scenario.
///
/// # Errors
///
/// If there is no such command or the data does not deserialize.
pub fn credential_command(variant: &str, data: Value) -> Result<CredentialCommand, String> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Add {
        holder_credential_id: String,
        received_offer_id: Option<String>,
        credential: SignedCredential,
    }

    match variant {
        "AddCredential" => {
            let Add {
                holder_credential_id,
                received_offer_id,
                credential,
            } = from(data)?;
            Ok(CredentialCommand::AddCredential {
                holder_credential_id,
                received_offer_id,
                credential,
            })
        }
        other => Err(format!("no command `{other}`")),
    }
}

/// The command `variant` of a presentation, from the data of a scenario.
///
/// # Errors
///
/// If there is no such command or the data does not deserialize.
pub fn presentation_command(variant: &str, data: Value) -> Result<PresentationCommand, String> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Create {
        presentation_id: String,
        signed_credentials: Vec<SignedCredential>,
    }

    match variant {
        "CreatePresentation" => {
            let Create {
                presentation_id,
                signed_credentials,
            } = from(data)?;
            Ok(PresentationCommand::CreatePresentation {
                presentation_id,
                signed_credentials,
            })
        }
        other => Err(format!("no command `{other}`")),
    }
}
