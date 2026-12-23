//! The values of connections: what the validation of an issuer's DIDs and linked presentations found, the pending
//! changes of a sync, and the display of an issuer.

use chrono::{DateTime, Utc};
use identity_kit::did::Did;
#[allow(deprecated, reason = "VCDM 1.1 JWT profile")]
use identity_kit::vc::Credential;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use url::Url;
use utoipa::openapi::{RefOr, Schema};
use utoipa::{PartialSchema, ToSchema};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, utoipa::ToSchema)]
pub enum Validation {
    DomainLinkage(DomainLinkageValidation),
    LinkedVp(LinkedVpValidation),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, utoipa::ToSchema)]
pub struct LinkedVpValidation {
    pub url: Url,
    /// The linked DID whose DID Document advertised this presentation.
    pub did: String,
    /// Whether `did` is verifiably linked to the connection's domain. When `false` the
    /// presentation is still fetched, validated and returned, but nothing ties it to the domain.
    /// The corresponding [`DomainLinkageValidation`] contains the linkage error.
    pub domain_linkage_valid: bool,
    /// Outcome of validating the presentation itself. `valid` is `true` only when the
    /// presentation's signature verified *and* every embedded credential validated.
    pub result: ValidationResult,
    /// Every credential embedded in the presentation, each with its own validation outcome.
    /// Credentials that failed validation are still returned, flagged as invalid.
    pub credentials: Vec<LinkedCredentialValidation>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, utoipa::ToSchema)]
#[allow(deprecated, reason = "VCDM 1.1 JWT profile")]
pub struct LinkedCredentialValidation {
    /// The credential. Decoded from the JWT *without* verifying its signature when
    /// `result.valid` is `false`, and `None` when it could not be decoded at all.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<W3cCredential>)]
    pub credential: Option<Credential>,
    /// The credential of a VCDM 2.0 presentation (`vp+jwt`), unwrapped from its envelope, a credential secured with
    /// SD-JWT with the disclosures it carries applied. Decoded *without* verifying its signature when `result.valid`
    /// is `false`, and `None` when it could not be decoded at all. A VCDM 1.1 presentation's credentials are in
    /// `credential`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<identity_kit::vc::CredentialV2>)]
    pub credential_v2: Option<identity_kit::vc::CredentialV2>,
    /// The raw credential exactly as it appeared in the presentation: a JWT, or the SD-JWT of a `vc+sd-jwt`
    /// credential, with the disclosures it was presented with.
    pub jwt: String,
    /// Cryptographic and semantic validity against the credential's declared issuer DID. A valid
    /// result does not establish that the issuer is trusted or associated with a known domain.
    pub result: ValidationResult,
}

/// The schema of `IdentityKit`'s [`Credential`], renamed because the issuance aggregate's `Credential`
/// already takes its component name.
struct W3cCredential;

#[allow(deprecated, reason = "VCDM 1.1 JWT profile")]
impl PartialSchema for W3cCredential {
    fn schema() -> RefOr<Schema> {
        Credential::schema()
    }
}

#[allow(deprecated, reason = "VCDM 1.1 JWT profile")]
impl ToSchema for W3cCredential {
    fn name() -> Cow<'static, str> {
        Cow::Borrowed("W3cCredential")
    }

    fn schemas(schemas: &mut Vec<(String, RefOr<Schema>)>) {
        Credential::schemas(schemas);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, utoipa::ToSchema)]
pub struct DomainLinkageValidation {
    pub domain: Url,
    /// The linked DID this result applies to, or `None` when the result covers the domain as a
    /// whole (e.g. no linked DIDs could be extracted from its DID configuration).
    pub did: Option<String>,
    pub result: ValidationResult,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, utoipa::ToSchema)]
pub struct ValidationResult {
    pub valid: bool,
    pub error: Option<String>,
    pub last_validated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default, utoipa::ToSchema)]
pub struct PendingChanges {
    #[schema(value_type = Vec<String>)]
    pub dids: Option<Vec<Did>>,
    // TODO: Should all changes to the display be notified to a user? Or only changes to the name
    pub display: Option<ConnectionDisplayProperties>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default, utoipa::ToSchema)]
pub struct ConnectionDisplayProperties {
    pub name: Option<String>,
    pub locale: Option<String>,
    pub logo: Option<LogoProperties>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default, utoipa::ToSchema)]
pub struct LogoProperties {
    pub uri: Option<Url>,
    pub alt_text: Option<String>,
}
