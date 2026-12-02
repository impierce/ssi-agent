//! Builds the commands of the scenarios of the model under `model/holder`, for the [`CqrsAdapter`] that runs them,
//! and the differential tests of `bc-holder`, against the aggregates of this crate with the `cqrs-es` test framework.

use crate::credential::{command::CredentialCommand, signed::SignedCredential};
use crate::offer::command::OfferCommand;
use crate::presentation::command::PresentationCommand;
use agent_shared::conformance::from_data as from;
pub use agent_shared::conformance::CqrsAdapter;
use serde::Deserialize;
use serde_json::Value;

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
