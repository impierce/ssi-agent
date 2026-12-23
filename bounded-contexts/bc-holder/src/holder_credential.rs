//! The holder credential: a signed credential the holder keeps. Subject
//! `/holder/holder-credential/{holder_credential_id}`.

use crate::data::{Credential, CredentialData};
use crate::error::CredentialError::{
    self, CredentialDecodingError, CredentialTooLarge, InvalidCredential, InvalidCredentialStatus,
};
use crate::size::EventSize;
use crate::subjects::HOLDER_CREDENTIALS;
use crate::Id;
use agent_holder::credential::signed::{verify_sd_jwt_credential_at, SdJwtCredentialError, SignedCredential};
use agent_holder::services::HolderServices;
use agent_shared::credential_status_checker::CredentialStatusChecker;
use architecturekit::{Command, Decider, Event, Events, Precondition, State, Subject};
use chrono::{DateTime, Utc};
use oid4vc_core::utils::jwt::get_unverified_jwt_claims;
use serde::{Deserialize, Serialize};
use shared_kernel::authorization::CommandOperation;
use std::sync::Arc;

#[derive(Clone, Debug, Serialize, Deserialize, Event)]
#[event(type = "com.impierce.unicore.holder.holder-credential.credential-added")]
pub struct CredentialAdded {
    pub holder_credential_id: String,
    pub received_offer_id: Option<String>,
    pub credential: Credential,
    pub data: CredentialData,
}

#[derive(Clone, Debug, Events)]
pub enum HolderCredentialEvent {
    CredentialAdded(CredentialAdded),
}

/// No decision on a holder credential depends on earlier events: a credential added again replaces the earlier one.
#[derive(Clone, Debug, Default)]
pub struct HolderCredential;

impl State for HolderCredential {
    type Event = HolderCredentialEvent;

    fn evolve(self, event: &HolderCredentialEvent) -> Self {
        match event {
            HolderCredentialEvent::CredentialAdded(_) => self,
        }
    }
}

/// Adds a signed credential to the credentials the holder keeps.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddCredential {
    pub holder_credential_id: Id,
    #[serde(default)]
    pub received_offer_id: Option<String>,
    pub credential: SignedCredential,
}

/// As is, adding a credential under an existing ID replaces it, and the decision reads no state, so nothing is
/// required of the subject. The ID is a new UUID anyway.
impl AddCredential {
    /// The operation name of the command, for authorization and the log, as `agent_holder` names it.
    pub const OPERATION: &'static str = "holder.credentials.add";
}

impl CommandOperation for AddCredential {
    fn operation_name(&self) -> &'static str {
        Self::OPERATION
    }
}

impl Command for AddCredential {
    fn subject(&self) -> Subject {
        HOLDER_CREDENTIALS.build(&[&self.holder_credential_id])
    }

    fn preconditions(&self) -> Vec<Precondition> {
        vec![Precondition::unconditionally()]
    }
}

/// Verifies a `vc+sd-jwt` credential with the keys of `services`, and checks the status of a credential with a
/// status claim at the host of its status list, which the status claim names, both at `now`, which is read once per
/// decision, before the decision. A credential whose event would not fit into the database (`size`) is refused
/// before its status is checked.
#[must_use]
pub fn add_credential(
    services: Arc<HolderServices>,
    now: impl Fn() -> DateTime<Utc> + Send + Sync + 'static,
    size: EventSize,
) -> Decider<AddCredential, HolderCredential, CredentialError> {
    Decider::new(move |command: AddCredential, _credential: HolderCredential| {
        let services = Arc::clone(&services);
        let size = size.clone();
        let now = now();
        async move {
            let (raw, status_claim) = match &command.credential {
                SignedCredential::Jwt(jwt) => {
                    let claims =
                        get_unverified_jwt_claims(&serde_json::json!(jwt)).map_err(|_| CredentialDecodingError)?;
                    (
                        claims.get("vc").cloned().ok_or(CredentialDecodingError)?,
                        claims.get("status").cloned(),
                    )
                }
                SignedCredential::SdJwt(sd_jwt) => {
                    let verified = verify_sd_jwt_credential_at(sd_jwt, &*services.holder, now)
                        .await
                        .map_err(|error| match error {
                            SdJwtCredentialError::UnsupportedFormat(_) => CredentialDecodingError,
                            SdJwtCredentialError::Invalid(reason) => InvalidCredential(reason),
                        })?;
                    let raw = serde_json::to_value(verified.credential()).map_err(|_| CredentialDecodingError)?;
                    let status = verified
                        .status()
                        .map(serde_json::to_value)
                        .transpose()
                        .map_err(|_| CredentialDecodingError)?;
                    (raw, status)
                }
            };

            let subject = command.subject();
            let added = CredentialAdded {
                holder_credential_id: command.holder_credential_id.into(),
                received_offer_id: command.received_offer_id,
                credential: Credential::new(command.credential),
                data: CredentialData { raw },
            };
            if !size.fits(&subject, &added) {
                return Err(CredentialTooLarge);
            }

            if let Some(status_claim) = status_claim {
                CredentialStatusChecker {
                    key_resolver: services.holder.clone(),
                }
                .check_credential_status_at(status_claim, now)
                .await
                .map_err(|_| InvalidCredentialStatus)?;
            }

            Ok(vec![HolderCredentialEvent::CredentialAdded(added)])
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_holder::credential::signed::issue_vc_sd_jwt;
    use agent_secret_manager::service::Service as _;
    use architecturekit::testing::given;
    use architecturekit::ExecuteError;
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

    /// The validity period of a `vc+sd-jwt` credential is checked at the injected time, not at the system clock.
    #[tokio::test]
    async fn verifies_at_the_injected_time() {
        let services = HolderServices::default().await;
        let valid_until = Utc::now() + chrono::Days::new(1);
        let credential = SignedCredential::SdJwt(issue_vc_sd_jwt(&services.holder, valid_until).await);
        let command = AddCredential {
            holder_credential_id: Id::new("credential-1").unwrap(),
            received_offer_id: None,
            credential,
        };
        let size = EventSize::new("https://unicore.test");

        let later = move || valid_until + chrono::Days::new(1);
        given(&add_credential(Arc::clone(&services), later, size.clone()), [])
            .when(command.clone())
            .await
            .then_failed_matching(|error| matches!(error, ExecuteError::Decider(InvalidCredential(_))));
        given(&add_credential(services, Utc::now, size), [])
            .when(command)
            .await
            .then_some_event(|HolderCredentialEvent::CredentialAdded(_)| true);
    }

    /// The claims of a credential are kept one level deeper than they are received, so claims that can just be parsed
    /// would become an event that cannot.
    #[tokio::test]
    async fn refuses_claims_nested_too_deep_to_be_read_back() {
        let services = HolderServices::default().await;
        let add = |levels: usize| {
            let vc = format!("{}1{}", "[".repeat(levels), "]".repeat(levels));
            let encode = |part: &str| URL_SAFE_NO_PAD.encode(part);
            let jwt = format!(
                "{}.{}.{}",
                encode(r#"{"alg":"EdDSA"}"#),
                encode(&format!(r#"{{"vc":{vc}}}"#)),
                encode("signature")
            );
            AddCredential {
                holder_credential_id: Id::new("credential-1").unwrap(),
                received_offer_id: None,
                credential: SignedCredential::Jwt(serde_json::from_value(serde_json::json!(jwt)).unwrap()),
            }
        };
        let size = EventSize::new("https://unicore.test");

        given(&add_credential(Arc::clone(&services), Utc::now, size.clone()), [])
            .when(add(125))
            .await
            .then_some_event(|HolderCredentialEvent::CredentialAdded(_)| true);
        given(&add_credential(services, Utc::now, size), [])
            .when(add(126))
            .await
            .then_failed_matching(|error| matches!(error, ExecuteError::Decider(CredentialTooLarge)));
    }
}
