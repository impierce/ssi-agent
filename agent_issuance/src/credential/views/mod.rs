pub mod all_credentials;

use super::event::CredentialEvent;
use crate::credential::aggregate::Credential;
use cqrs_es::{EventEnvelope, View};

pub type CredentialView = Credential;

impl View<Credential> for Credential {
    fn update(&mut self, event: &EventEnvelope<Credential>) {
        match &event.payload {
            CredentialEvent::UnsignedCredentialCreated {
                credential_id,
                template_id,
                data,
                credential_configuration,
                notification_id,
                created_at,
                expires_at,
                signing_algorithm,
            } => {
                self.credential_id.clone_from(credential_id);
                self.template_id.clone_from(template_id);
                self.data.replace(data.clone());
                self.credential_configuration = *credential_configuration.clone();
                self.notification_id.clone_from(notification_id);
                self.created_at.clone_from(created_at);
                self.expires_at.clone_from(expires_at);
                self.signing_algorithm = *signing_algorithm;
            }
            CredentialEvent::SignedCredentialCreated {
                credential_id,
                template_id,
                signed_credential,
                notification_id,
            } => {
                self.credential_id.clone_from(credential_id);
                self.template_id.clone_from(template_id);
                self.signed.replace(signed_credential.clone());
                self.notification_id.clone_from(notification_id);
            }
            CredentialEvent::CredentialSigned {
                credential_id,
                signed_credential,
                credential_status,
                status,
            } => {
                self.credential_id.clone_from(credential_id);
                self.signed.replace(signed_credential.clone());
                self.credential_status.clone_from(credential_status);
                self.status.clone_from(status);
            }
            CredentialEvent::NotificationReceived {
                credential_id,
                notification,
            } => {
                self.credential_id.clone_from(credential_id);
                self.holder_notifications.push(notification.clone());
            }
            CredentialEvent::CredentialStatusUpdated {
                credential_id,
                credential_status,
            } => {
                self.credential_id.clone_from(credential_id);
                self.credential_status.clone_from(credential_status);
            }
        }
    }
}
