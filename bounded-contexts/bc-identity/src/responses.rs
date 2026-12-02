//! The answers of the queries in the shapes the HTTP API of `agent_identity` answers them, which the read-model
//! scenarios of the model pin down.

use crate::connection::ConnectionAdded;
use crate::profile::Source;
use crate::projections::{ConnectionItem, ProfileItem};
use agent_identity::connection::aggregate::{ConnectionDisplayProperties, PendingChanges, Validation};
use agent_shared::config::Logo;
use chrono::{DateTime, Utc};
use identity_kit::did::Did;
use serde::Serialize;

/// The profile as `GET /v0/profile` answers it: in camelCase, without its ID, fields without a value left out.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileDto {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logo: Option<Logo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    pub source: Source,
}

impl From<ProfileItem> for ProfileDto {
    fn from(item: ProfileItem) -> Self {
        let profile = item.profile;
        Self {
            display_name: profile.display_name,
            description: profile.description,
            logo: profile.logo,
            country: profile.country,
            source: profile.source,
        }
    }
}

/// A connection as `GET /v0/connections/{id}` and `GET /v0/connections` answer it, the fields in the order of
/// `ConnectionView` of `agent_identity`.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ConnectionDto {
    pub id: String,
    pub url: String,
    pub dids: Vec<Did>,
    pub validations: Vec<Validation>,
    pub display: Option<ConnectionDisplayProperties>,
    pub pending_changes: Option<PendingChanges>,
    pub first_interacted_at: Option<DateTime<Utc>>,
    pub last_interacted_at: Option<DateTime<Utc>>,
}

impl From<ConnectionItem> for ConnectionDto {
    fn from(item: ConnectionItem) -> Self {
        Self {
            id: item.connection_id,
            url: item.url,
            dids: item.dids,
            validations: item.validations,
            display: item.display,
            pending_changes: item.pending_changes,
            first_interacted_at: item.first_interacted_at,
            last_interacted_at: item.last_interacted_at,
        }
    }
}

impl From<ConnectionAdded> for ConnectionDto {
    fn from(added: ConnectionAdded) -> Self {
        Self {
            id: added.connection_id,
            url: added.url.to_string(),
            dids: added.dids,
            validations: added.validations,
            display: added.display,
            pending_changes: None,
            first_interacted_at: added.first_interacted_at,
            last_interacted_at: added.last_interacted_at,
        }
    }
}

/// The key an algorithm of the `did:web` document signs with, as `GET /v0/get-signing-keys` answers it.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SigningKeyDto {
    pub algorithm: jsonwebtoken::Algorithm,
    pub verification_method_id: identity_kit::did::DidUrl,
    pub selected_verification_method_id: Option<identity_kit::did::DidUrl>,
    pub problem: Option<String>,
}

impl From<agent_identity::document::keys::SigningKey> for SigningKeyDto {
    fn from(signing_key: agent_identity::document::keys::SigningKey) -> Self {
        Self {
            algorithm: signing_key.algorithm,
            verification_method_id: signing_key.verification_method_id,
            selected_verification_method_id: signing_key.selected_verification_method_id,
            problem: signing_key.problem,
        }
    }
}

/// A service as `GET /v0/services` and `GET /v0/services/{id}` answer it.
#[derive(Clone, Debug, Serialize)]
pub struct ServiceDto {
    #[serde(rename = "id")]
    pub service_id: String,
    pub service: Option<identity_kit::did::Service>,
    pub presentations: Vec<agent_identity::service::aggregate::LinkedVerifiablePresentation>,
    pub resource: Option<agent_identity::service::aggregate::ServiceResource>,
    pub origins: Vec<url::Url>,
}

impl From<agent_identity::service::aggregate::Service> for ServiceDto {
    fn from(service: agent_identity::service::aggregate::Service) -> Self {
        Self {
            service_id: service.service_id,
            service: service.service,
            presentations: service.presentations,
            resource: service.resource,
            origins: service.origins,
        }
    }
}
