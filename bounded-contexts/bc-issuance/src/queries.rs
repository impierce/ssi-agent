//! The queries of `model/issuance/queries.esdm.yaml` that this crate answers. A query that looks up one instance by the
//! ID its subject is named by is answered from the state of that subject, which [`crate::facade::Issuance`] loads; a
//! query that lists, or looks up by something else, reads a read model of [`crate::projections`].

use crate::credential::Credential;
use crate::nonce::Nonce;
use crate::offer::Offer;
use crate::public_offer::PublicOffer;
use crate::reissuance::{Reissuance, ReissuanceCreated};
use crate::server_config::{Configuration, ServerConfig};
use crate::status_list::StatusListState;
use architecturekit::{KeyedView, View};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::{DateTime, Utc};
use futures::TryStreamExt as _;
use identity_kit::sd_jwt_vc::{ClaimDisplay, ClaimMetadata, ClaimPath, DisplayMetadata, SdPolicy, TypeMetadata};
use identity_kit::status_list::StatusList;
use jsonwebtoken::Algorithm;
use oid4vci::credential_format_profiles::CredentialFormats;
use oid4vci::credential_issuer::authorization_server_metadata::AuthorizationServerMetadata;
use oid4vci::credential_issuer::credential_configurations_supported::{
    ClaimDescription, CredentialConfigurationsSupportedDisplay,
};
use oid4vci::credential_issuer::credential_issuer_metadata::CredentialIssuerMetadata;
use oid4vci::credential_offer::{CredentialOffer, CredentialOfferParameters};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::convert::Infallible;

/// The answer of `get-nonce`: the nonce and whether it was redeemed.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NonceItem {
    pub c_nonce: String,
    pub is_redeemed: bool,
}

/// `get-nonce`, from the state of the nonce's subject: `None` for a nonce with no event; a nonce only redeemed, which
/// the deciders never write, has an empty `c_nonce`. No use case reads it.
#[must_use]
pub fn nonce(state: &Nonce) -> Option<NonceItem> {
    (state.c_nonce.is_some() || state.is_redeemed).then(|| NonceItem {
        c_nonce: state.c_nonce.clone().unwrap_or_default(),
        is_redeemed: state.is_redeemed,
    })
}

/// The answer of `get-public-offer`, and an item of the `public-offers` read model: the public offer of the offer `id`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct PublicOfferItem {
    /// The ID of the offer.
    pub id: String,
    pub template_id: String,
    pub active: bool,
    pub deleted: bool,
    pub created_at: Option<DateTime<Utc>>,
}

/// `get-public-offer`, from the state of the public offer's subject: `None` if the offer is no public offer. A deleted
/// public offer is answered, so that the offer stays a public offer that cannot be resolved.
#[must_use]
pub fn public_offer(state: &PublicOffer) -> Option<PublicOfferItem> {
    state.offer_id.as_ref().map(|offer_id| PublicOfferItem {
        id: offer_id.clone(),
        template_id: state.template_id.clone(),
        active: state.active,
        deleted: state.deleted,
        created_at: state.created_at,
    })
}

/// Whether a public offer is online and not deleted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PublicOfferStatus {
    Active,
    Inactive,
}

/// An entry of `list-public-offers`, in the shape `GET /v0/get-all-public-offers` answers.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicOfferSummary {
    pub id: String,
    pub template_id: String,
    /// The number of credential responses of the offer.
    pub amount_issued: u32,
    pub status: PublicOfferStatus,
}

/// `list-public-offers`: every public offer that is not deleted, newest first by its creation, with the number of
/// credential responses of its offer in `offers`.
pub async fn list_public_offers<V, O>(view: &V, offers: &O) -> Vec<PublicOfferSummary>
where
    V: View<PublicOfferItem, Error = Infallible>,
    O: KeyedView<str, Offer, Error = Infallible>,
{
    let Ok(items) = view.all().try_collect::<Vec<_>>().await;
    let mut summaries = Vec::with_capacity(items.len());
    for item in items.into_iter().rev().filter(|item| !item.deleted) {
        let Ok(offer) = offers.get(item.id.as_str()).await;
        summaries.push(PublicOfferSummary {
            status: if item.active {
                PublicOfferStatus::Active
            } else {
                PublicOfferStatus::Inactive
            },
            id: item.id,
            template_id: item.template_id,
            amount_issued: offer.map_or(0, |offer| offer.successful_issuances),
        });
    }
    summaries
}

/// `get-credential`, from the state of the credential's subject: `None` for a credential with no event.
#[must_use]
pub fn credential(state: &Credential) -> Option<Credential> {
    (!state.credential_id.is_empty()).then(|| state.clone())
}

/// `list-credentials`: every credential, newest first by its first event.
pub async fn list_credentials<V: View<Credential, Error = Infallible>>(view: &V) -> Vec<Credential> {
    let Ok(mut items) = view.all().try_collect::<Vec<_>>().await;
    items.reverse();
    items
}

/// The ID of the credential whose notification ID is `notification_id`, as the notification endpoint finds it; the
/// first by its first event if several have it.
pub async fn credential_of_notification<V: View<Credential, Error = Infallible>>(
    view: &V,
    notification_id: &str,
) -> Option<String> {
    let Ok(items) = view.all().try_collect::<Vec<_>>().await;
    items
        .into_iter()
        .find(|credential| credential.notification_id.as_deref() == Some(notification_id))
        .map(|credential| credential.credential_id)
}

/// `get-offer`, from the state of the offer's subject: `None` for an offer with no event.
#[must_use]
pub fn offer(state: &Offer) -> Option<Offer> {
    (!state.offer_id.is_empty()).then(|| state.clone())
}

/// `list-offers`: every offer, newest first by its first event.
pub async fn list_offers<V: View<Offer, Error = Infallible>>(view: &V) -> Vec<Offer> {
    let Ok(mut items) = view.all().try_collect::<Vec<_>>().await;
    items.reverse();
    items
}

/// The offer whose pre-authorized code is `pre_authorized_code`, as the token endpoint of the authorization context
/// finds it.
pub async fn offer_of_pre_authorized_code<V: View<Offer, Error = Infallible>>(
    view: &V,
    pre_authorized_code: &str,
) -> Option<Offer> {
    let Ok(items) = view.all().try_collect::<Vec<_>>().await;
    items
        .into_iter()
        .find(|offer| offer.pre_authorized_code == pre_authorized_code)
}

/// `get-credential-offer`, from the states of the offer and of its public offer: the offer by value, unless the offer
/// is a public offer that is offline or deleted; `None` for an offer never created.
#[must_use]
pub fn credential_offer(offer: &Offer, public_offer: &PublicOffer) -> Option<CredentialOfferParameters> {
    // Deleted offers must stay visible here: without a record, the offer would count as a normal offer.
    if public_offer.offer_id.is_some() && (!public_offer.active || public_offer.deleted) {
        return None;
    }
    match &offer.credential_offer {
        Some(CredentialOffer::CredentialOffer(parameters)) => Some((**parameters).clone()),
        _ => None,
    }
}

// The answer of `get-credential-reissuance`, and an item of the `reissuances` read model: the fields of a
// reissuance, its ID as `id`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
#[schema(as = Reissuance)]
pub struct ReissuanceItem {
    pub id: String,
    pub original_credential_id: String,
    pub new_credential_id: String,
    pub offer_id: String,
    pub credential_configuration_id: String,
    pub reason: Option<String>,
    pub trigger_type: Option<String>,
    pub triggered_by: Option<String>,
    pub created_at: Option<DateTime<Utc>>,
}

impl From<&ReissuanceCreated> for ReissuanceItem {
    fn from(created: &ReissuanceCreated) -> Self {
        Self {
            id: created.reissuance_id.clone(),
            original_credential_id: created.original_credential_id.clone(),
            new_credential_id: created.new_credential_id.clone(),
            offer_id: created.offer_id.clone(),
            credential_configuration_id: created.credential_configuration_id.clone(),
            reason: created.reason.clone(),
            trigger_type: created.trigger_type.clone(),
            triggered_by: created.triggered_by.clone(),
            created_at: Some(created.created_at),
        }
    }
}

/// `get-credential-reissuance`, from the state of the reissuance's subject: `None` for one never created.
#[must_use]
pub fn reissuance(state: &Reissuance) -> Option<ReissuanceItem> {
    state.record.as_ref().map(ReissuanceItem::from)
}

/// `list-credential-reissuances`: every reissuance, in the order of their creation.
pub async fn list_reissuances<V: View<ReissuanceItem, Error = Infallible>>(view: &V) -> Vec<ReissuanceItem> {
    let Ok(items) = view.all().try_collect::<Vec<_>>().await;
    items
}

/// The answer of `get-status-list`, and an item of the `status-lists` read model: a list, its entries and the indices
/// in use.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StatusListItem {
    pub id: String,
    pub list: StatusList,
    pub used_indices: Vec<usize>,
}

impl Default for StatusListItem {
    fn default() -> Self {
        Self {
            id: String::new(),
            list: crate::status_list::empty_list(),
            used_indices: vec![],
        }
    }
}

/// `get-status-list`, from the state of the list's subject: `None` for a list never created.
#[must_use]
pub fn status_list(state: &StatusListState) -> Option<StatusListItem> {
    state.id.as_ref().map(|id| StatusListItem {
        id: id.clone(),
        list: state.list.clone(),
        used_indices: state.used_indices.clone(),
    })
}

/// `list-status-lists`: every status list, in the order of their creation.
pub async fn list_status_lists<V: View<StatusListItem, Error = Infallible>>(view: &V) -> Vec<StatusListItem> {
    let Ok(items) = view.all().try_collect::<Vec<_>>().await;
    items
}

/// The answer of `get-server-config`: the fields of the server config, the configurations as `[provisioned,
/// configuration, holder authorization]`, as `agent_issuance`'s view has them.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ServerConfigItem {
    pub authorization_server_metadata: AuthorizationServerMetadata,
    pub credential_issuer_metadata: CredentialIssuerMetadata,
    pub credential_configurations: BTreeMap<String, Configuration>,
    pub cryptographic_binding_methods_supported: Vec<String>,
    pub signing_algorithms_supported: Vec<Algorithm>,
}

/// `get-server-config`, from the state of its subject: `None` before its first event.
#[must_use]
pub fn server_config(state: &ServerConfig) -> Option<ServerConfigItem> {
    state.exists.then(|| ServerConfigItem {
        authorization_server_metadata: state.authorization_server_metadata.clone(),
        credential_issuer_metadata: state.credential_issuer_metadata.clone(),
        credential_configurations: state.credential_configurations.clone(),
        cryptographic_binding_methods_supported: state.cryptographic_binding_methods_supported.clone(),
        signing_algorithms_supported: state.signing_algorithms_supported.clone(),
    })
}

/// `get-credential-issuer-metadata`: the credential issuer metadata of the state with `display` replaced by `display`,
/// every `display` entry of the configuration; `None` before the first event of the server config.
#[must_use]
pub fn credential_issuer_metadata(
    state: &ServerConfig,
    display: Vec<serde_json::Value>,
) -> Option<CredentialIssuerMetadata> {
    state.exists.then(|| {
        let mut credential_issuer_metadata = state.credential_issuer_metadata.clone();
        credential_issuer_metadata.display = Some(display);
        credential_issuer_metadata
    })
}

/// `get-authorization-server-metadata`: `None` before the first event of the server config.
#[must_use]
pub fn authorization_server_metadata(state: &ServerConfig) -> Option<AuthorizationServerMetadata> {
    state.exists.then(|| state.authorization_server_metadata.clone())
}

/// `get-sd-jwt-vc-type-metadata`: the SD-JWT VC type metadata of the configuration whose ID `encoded_id` is, in
/// base64url without padding, with `vct` under `public_url`; `None` for an ID that does not decode or names no
/// configuration.
#[must_use]
pub fn type_metadata(state: &ServerConfig, encoded_id: &str, version: &str, public_url: &str) -> Option<TypeMetadata> {
    let credential_configuration_id = URL_SAFE_NO_PAD
        .decode(encoded_id)
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())?;
    let (_, credential_configuration, _) = state
        .credential_configurations
        .get(&credential_configuration_id)?
        .clone();

    // Issuance conceals each top-level property of the credential subject (`vc+sd-jwt`) or of the credential
    // (`dc+sd-jwt`) as a whole.
    let top_level_path_len = match credential_configuration.credential_format {
        CredentialFormats::VcSdJwt(_) => 2,
        _ => 1,
    };
    let (display, claims) = credential_configuration
        .credential_metadata
        .map(|credential_metadata| {
            let display = credential_metadata
                .display
                .map(credential_configuration_display_to_display_metadata)
                .unwrap_or_default();
            let claims = credential_metadata
                .claims
                .map(|claims| claim_description_to_claims(claims, top_level_path_len))
                .unwrap_or_default();

            (display, claims)
        })
        .unwrap_or_default();

    // TODO: Fill in more of these fields once the library context supports it.
    // TODO: instead of contructing `TypeMetadata` here, we should store it as a View/Read Model and simply query it here.
    let vct = format!("{public_url}vct/{encoded_id}/{version}");
    let mut type_metadata = TypeMetadata::new(vct).with_name(credential_configuration_id);
    type_metadata.display = display;
    type_metadata.claims = claims;
    Some(type_metadata)
}

fn credential_configuration_display_to_display_metadata(
    supported_display: Vec<CredentialConfigurationsSupportedDisplay>,
) -> Vec<DisplayMetadata> {
    supported_display
        .into_iter()
        .map(|display| {
            let mut display_metadata = DisplayMetadata::new(display.locale.unwrap_or_default(), display.name);
            display_metadata.description = display.description;
            display_metadata
        })
        .collect()
}

/// Converts claims descriptions to the claims of type metadata. A top-level claim, whose path has
/// `top_level_path_len` elements, is always selectively disclosable; a claim inside one never is.
fn claim_description_to_claims(
    claim_descriptions: Vec<ClaimDescription>,
    top_level_path_len: usize,
) -> Vec<ClaimMetadata> {
    claim_descriptions
        .into_iter()
        .filter_map(|claim| {
            let sd = if claim.path.as_ref().len() == top_level_path_len {
                SdPolicy::Always
            } else {
                SdPolicy::Never
            };
            let path: ClaimPath = serde_json::from_value(serde_json::json!(claim.path)).ok()?;

            let mut claim_metadata = ClaimMetadata::new(path).with_sd(sd);
            claim_metadata.mandatory = claim.mandatory.then_some(true);
            claim_metadata.display = claim
                .display
                .into_iter()
                .filter_map(|display| Some(ClaimDisplay::new(display.locale.unwrap_or_default(), display.name?)))
                .collect();

            Some(claim_metadata)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mandatory_claims_are_marked_mandatory() {
        let claim_descriptions = serde_json::from_value(serde_json::json!([
            { "path": ["credentialSubject", "first_name"], "mandatory": true },
            { "path": ["credentialSubject", "last_name"] },
        ]))
        .unwrap();

        assert_eq!(
            serde_json::to_value(claim_description_to_claims(claim_descriptions, 2)).unwrap(),
            serde_json::json!([
                { "path": ["credentialSubject", "first_name"], "mandatory": true, "sd": "always" },
                { "path": ["credentialSubject", "last_name"], "sd": "always" },
            ])
        );
    }

    /// Only a top-level claim is selectively disclosable: a claim inside one is disclosed with it.
    #[rstest::rstest]
    #[case::vc_sd_jwt(serde_json::json!(["credentialSubject"]))]
    #[case::dc_sd_jwt(serde_json::json!([]))]
    fn only_top_level_claims_are_selectively_disclosable(#[case] prefix: serde_json::Value) {
        let path = |segments: serde_json::Value| {
            let mut path = prefix.as_array().unwrap().clone();
            path.extend(segments.as_array().unwrap().iter().cloned());
            path
        };
        let claim_descriptions = serde_json::from_value(serde_json::json!([
            { "path": path(serde_json::json!(["Address"])) },
            { "path": path(serde_json::json!(["Address", "Street"])) },
            { "path": path(serde_json::json!(["Courses"])) },
            { "path": path(serde_json::json!(["Courses", null, "Code"])) },
        ]))
        .unwrap();

        assert_eq!(
            serde_json::to_value(claim_description_to_claims(
                claim_descriptions,
                prefix.as_array().unwrap().len() + 1
            ))
            .unwrap(),
            serde_json::json!([
                { "path": path(serde_json::json!(["Address"])), "sd": "always" },
                { "path": path(serde_json::json!(["Address", "Street"])), "sd": "never" },
                { "path": path(serde_json::json!(["Courses"])), "sd": "always" },
                { "path": path(serde_json::json!(["Courses", null, "Code"])), "sd": "never" },
            ])
        );
    }
}
