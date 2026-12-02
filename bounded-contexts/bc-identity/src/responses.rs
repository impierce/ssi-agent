//! The answers of the queries in the shapes the HTTP API of `agent_identity` answers them, which the read-model
//! scenarios of the model pin down.

use crate::profile::Source;
use crate::projections::ProfileItem;
use agent_shared::config::Logo;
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
