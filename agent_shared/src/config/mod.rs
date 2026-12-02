mod openapi;
mod provisioned;

use agent_macros::Config;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use identity_kit::keys::KeyId;
use jsonwebtoken::Algorithm;
use oid4vc_core::SubjectSyntaxType;
use oid4vci::credential_issuer::credential_configurations_supported::CredentialMetadata;
use oid4vci::credential_offer::TxCodeConstraints;
use oid4vp::authorization_request::AlgValues;
use oid4vp::authorization_request::VcSdJwtParameters;
use oid4vp::authorization_request::{DcSdJwtParameters, JwtVcJsonParameters, VpFormatsSupported};
use once_cell::sync::Lazy;
use rand::Rng;
use serde::{Deserialize, Serialize};
use serde_json::json;
use serde_with::{skip_serializing_none, SerializeDisplay};
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{RwLock, RwLockReadGuard},
};
use strum::VariantArray;
use url::Url;

use crate::{config::openapi::credential_metadata, error::SharedError, profile::ApplicationProfile};
// Re-export
pub use provisioned::{load_provisioned_config, warn_deprecated_settings};

pub const BITS_PER_STATUS: u8 = 2; // Amount of bits per status
pub const STATUS_LIST_BYTES_AMOUNT: usize = 2048; // Amount of bytes in the status list. Equates to 8192 statuses for BITS_PER_STATUS = 2.
#[cfg(feature = "test_utils")]
pub const TESTINDEX: usize = 123;
#[cfg(feature = "test_utils")]
pub const TEST_STATUS_LIST_ID: &str = "0";

static STRONGHOLD_PATH: &str = "./stronghold.dat";

// TODO: Once we have a proper state implementation for `agent_secret_manager` we can make use of randomly generated Key
// IDs. For now we need to make use of these static variables.
static ED25519_KEY_ID: &str = "ed25519-0";
static ES256_KEY_ID: &str = "es256-0";

// Static configuration instance
pub static CONFIG: Lazy<RwLock<ApplicationConfiguration>> = Lazy::new(|| {
    let application_configuration =
        ApplicationConfiguration::load(load_provisioned_config().unwrap(), ApplicationProfile::load())
            // Fail fast when the configuration is not suitable for the current application profile.
            .unwrap_or_else(|e| panic!("{e}"));

    RwLock::new(application_configuration)
});

fn convert_url(url: Url, with_trailing_slash: bool) -> Url {
    let mut new_url = url.clone();
    let mut new_path = new_url.path().trim_matches('/').to_string();
    if with_trailing_slash {
        new_path.push('/');
    }
    new_url.set_path(&new_path);
    new_url
}

/// Converts a URL into a directory URL by adding a trailing slash if it doesn't already have one.
fn into_directory(url: Url) -> Url {
    convert_url(url, true)
}

/// The value without surrounding whitespace, or `None` when nothing else is left.
fn non_empty_trimmed(value: Option<String>) -> Option<String> {
    value
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

/// Converts a URL into a resource URL by removing the trailing slash if it has one.
fn into_resource(url: Url) -> Url {
    convert_url(url, false)
}

// Accessor for the configuration
pub fn config() -> RwLockReadGuard<'static, ApplicationConfiguration> {
    CONFIG.read().unwrap()
}

pub fn config_mut() -> std::sync::RwLockWriteGuard<'static, ApplicationConfiguration> {
    CONFIG.write().unwrap()
}

/// Whether `dev.log_sensitive_values` is enabled, which is only possible with the `development` profile. Reads without
/// blocking, so that logging while the configuration is being written cannot deadlock; reports `false` meanwhile.
pub fn log_sensitive_values() -> bool {
    CONFIG
        .try_read()
        .map(|config| config.dev.log_sensitive_values)
        .unwrap_or(false)
}

#[skip_serializing_none]
#[derive(Debug, Deserialize, Clone, Serialize, Config)]
pub struct ApplicationConfiguration {
    #[config(default)]
    #[serde(default, skip_serializing_if = "DevConfig::is_empty")]
    pub dev: DevConfig,
    /// Switches for features that are still under development and hidden unless explicitly enabled.
    #[config(default)]
    #[serde(default, skip_serializing_if = "FeatureFlags::all_disabled")]
    pub feature: FeatureFlags,
    #[config(default)]
    pub log_format: LogFormat,
    #[config(development_default = "EventStoreConfig {
            type_: EventStoreType::InMemory,
            connection_string: None
        }")]
    pub event_store: EventStoreConfig,
    /// The EventSourcingDB the holder context runs on. Required: the application does not start without it. It is
    /// optional here so that the configuration loads, and the start can name what is missing.
    #[config(default)]
    pub eventsourcingdb: Option<EventSourcingDbConfig>,
    #[config(
        development_default = r#"{
            Url::parse(&format!("http://localhost:3033")).unwrap()
        }"#,
        transform_with = "into_directory"
    )]
    pub application_url: Url,
    #[config(
        default = "Self::fn_application_url(provisioned_config, application_profile).unwrap()",
        transform_with = "into_directory"
    )]
    pub public_url: Url,
    #[config(default)]
    pub overwrite_previous_did_web: Option<String>,
    /// The name of the deployment this instance belongs to, such as `eridani`, which scopes its keys in AWS KMS. Set
    /// through `UNICORE__DEPLOYMENT_ALIAS`; trimmed, and empty means none.
    #[config(default, transform_with = "non_empty_trimmed")]
    pub deployment_alias: Option<String>,
    /// Where the workload identity token is that this instance signs in to STACKIT KMS with, renewed by its host. Set
    /// through `UNICORE__STACKIT_FEDERATED_TOKEN_FILE`; defaults to where STACKIT's own SDKs look for it.
    #[config(default = r#"PathBuf::from("/var/run/secrets/stackit.cloud/serviceaccount/token")"#)]
    pub stackit_federated_token_file: PathBuf,
    #[config(
        default = r#"{
            let public_url = Self::fn_public_url(provisioned_config, application_profile).unwrap();

            provisioned_config.get::<Url>("token_endpoint").unwrap_or_else(|_| {
                public_url.join("auth/token").unwrap()
            })
        }"#,
        transform_with = "into_resource"
    )]
    pub token_endpoint: Url,
    #[config(
        default = r#"{
            let public_url = Self::fn_public_url(provisioned_config, application_profile).unwrap();

            provisioned_config.get::<Url>("credential_endpoint").unwrap_or_else(|_| {
                public_url.join("openid4vci/credential").unwrap()
            })
        }"#,
        transform_with = "into_resource"
    )]
    pub credential_endpoint: Url,
    #[config(
        default = r#"{
            let public_url = Self::fn_public_url(provisioned_config, application_profile).unwrap();

            provisioned_config.get::<Url>("credential_offer_uri").unwrap_or_else(|_| {
                public_url.join("openid4vci/credential-offer/").unwrap()
            })
        }"#,
        transform_with = "into_resource"
    )]
    pub credential_offer_uri: Url,
    #[config(
        default = r#"{
            let public_url = Self::fn_public_url(provisioned_config, application_profile).unwrap();

            provisioned_config.get::<Url>("request_uri").unwrap_or_else(|_| {
                public_url.join("request/").unwrap()
            })
        }"#,
        transform_with = "into_resource"
    )]
    pub request_uri: Url,
    #[config(
        default = r#"{
            let public_url = Self::fn_public_url(provisioned_config, application_profile).unwrap();

            provisioned_config.get::<Url>("ietf_oauth_token_status_list_uri").unwrap_or_else(|_| {
                public_url.join("ietf-oauth-token-status-list").unwrap()
            })
        }"#,
        transform_with = "into_resource"
    )]
    pub ietf_oauth_token_status_list_uri: Url,
    #[config(
        default = r#"{
            let public_url = Self::fn_public_url(provisioned_config, application_profile).unwrap();

            provisioned_config.get::<Url>("redirect_uri").unwrap_or_else(|_| {
                public_url.join("redirect").unwrap()
            })
        }"#,
        transform_with = "into_resource"
    )]
    pub redirect_uri: Url,
    #[config(default)]
    pub cors_enabled: bool,
    #[config(default)]
    pub serve_openapi_enabled: bool,
    #[config(
        default,
        development_default = "HashMap::from(
            [
                (
                    SupportedDidMethod::Jwk,
                    ToggleOptions {
                        enabled: true,
                        preferred: Some(true)
                    }
                ),
                (
                    SupportedDidMethod::Key,
                    ToggleOptions {
                        enabled: true,
                        preferred: None
                    }
                )
            ]
        )",
        production_default = "HashMap::from(
            [
                (
                    SupportedDidMethod::Jwk,
                    ToggleOptions {
                        enabled: false,
                        preferred: None
                    }
                ),
                (
                    SupportedDidMethod::Key,
                    ToggleOptions {
                        enabled: false,
                        preferred: None
                    }
                ),
                (
                    SupportedDidMethod::Web,
                    ToggleOptions {
                        enabled: true,
                        preferred: Some(true)
                    }
                )
            ]
        )"
    )]
    pub did_methods: HashMap<SupportedDidMethod, ToggleOptions>,
    #[config(default = "1000")]
    pub external_server_response_timeout_ms: u64,
    /// Maximum size, in bytes, of an HTTP request body. A request whose body exceeds this is
    /// rejected with `413 Payload Too Large` before the body is read in full, so an
    /// unauthenticated client cannot exhaust the process memory with a single oversized request.
    /// Raise it for deployments that legitimately accept large requests, such as big
    /// credential-issuance batches. The limit applies before authorization, to every request,
    /// so keep it as low as those requests allow. There is deliberately no "unlimited" value.
    #[config(default = "2097152")] // 2 MiB, matching axum's own default body limit.
    pub max_request_body_bytes: usize,
    #[config(default)]
    pub credential_offer_by_value_enabled: bool,
    #[config(development_default = "SecretManagerConfig::development_default()")]
    pub secret_manager: SecretManagerConfig,
    #[config(default = "
        HashMap::from(
            [
                (
                    Algorithm::EdDSA,
                    ToggleOptions {
                        enabled: true,
                        preferred: None
                    }
                ),
                (
                    Algorithm::ES256,
                    ToggleOptions {
                        enabled: true,
                        preferred: Some(true)
                    }
                )
            ]
        )")]
    pub signing_algorithms_supported: HashMap<Algorithm, ToggleOptions>,
    #[config(
        default,
        development_default = r#"vec![
            Display {
                name: "UniCore".to_string(),
                locale: Some("en".to_string()),
                description: None,
                logo: Some(Logo {
                    uri: Some(Url::parse("https://www.impierce.com/external/impierce-icon.png").unwrap()),
                    alt_text: Some("Impierce Icon".to_string()),
                }),
                country: None
            }
        ]"#
    )]
    pub display: Vec<Display>,
    #[config(default = "VpFormatsSupported {
        jwt_vc_json: Some(JwtVcJsonParameters {
            alg_values: Some(AlgValues::try_new(vec![Algorithm::ES256, Algorithm::EdDSA]).unwrap())
        }),
        jwt_vp_json: None,
        dc_sd_jwt: Some(DcSdJwtParameters {
            sd_jwt_alg_values: Some(AlgValues::try_new(vec![Algorithm::ES256]).unwrap()),
            kb_jwt_alg_values: Some(AlgValues::try_new(vec![Algorithm::ES256]).unwrap())
                }),
        vc_sd_jwt: Some(VcSdJwtParameters {
            sd_jwt_alg_values: Some(AlgValues::try_new(vec![Algorithm::ES256]).unwrap()),
            kb_jwt_alg_values: Some(AlgValues::try_new(vec![Algorithm::ES256]).unwrap())
                }),
        ldp_vc: None,
        di_vp: None,
        mso_mdoc: None,
    }")]
    pub vp_formats_supported: VpFormatsSupported,
    // WARNING: When this is enabled, the authorization flow will be interactive. However, in the current form this
    // means that the issuance flow will always include an OpenID4VP Presentation Request containing a hardcoded DCQL
    // Query.
    #[config(default)]
    pub enable_interactive_authorization_flow: bool,
}

impl ApplicationConfiguration {
    fn apply_profile(&mut self, application_profile: &ApplicationProfile) {
        if let ApplicationProfile::Production = application_profile {
            self.dev = DevConfig::default();
        }
    }

    /// Validates whether the configuration is suitable for development (enforce restrictions).
    pub fn validate_development(&self) -> Result<(), SharedError> {
        Ok(())
    }

    /// Validates whether the configuration is suitable for production (enforce restrictions).
    pub fn validate(&self) -> Result<(), SharedError> {
        if self.secret_manager.stronghold_password.is_empty() {
            return Err(SharedError::ConfigurationNotSuitableForProduction(
                "Stronghold password missing".to_string(),
            ));
        }

        #[cfg(not(feature = "test_utils"))]
        if std::env::var("UNICORE__SECRET_MANAGER__STRONGHOLD_PASSWORD")
            .ok()
            .is_none()
        {
            return Err(SharedError::ConfigurationNotSuitableForProduction(
                "Stronghold password must be provided as environment variable".to_string(),
            ));
        }

        // Password policy
        // TODO: refine
        if self.secret_manager.stronghold_password.len() < 12 {
            return Err(SharedError::ConfigurationNotSuitableForProduction(
                "Stronghold password must be at least 12 characters long".to_string(),
            ));
        }

        if self.event_store.type_ == EventStoreType::InMemory {
            return Err(SharedError::ConfigurationNotSuitableForProduction(
                "Events persisted in-memory would be lost on restart".to_string(),
            ));
        }

        if self.event_store.connection_string.is_none() {
            return Err(SharedError::ConfigurationNotSuitableForProduction(
                "Event store connection string must be provided".to_string(),
            ));
        }

        Ok(())
    }

    pub fn set_preferred_did_method(&mut self, preferred_did_method: SupportedDidMethod) {
        // Set the current preferred did_method to false if available.
        if let Some((_, options)) = self.did_methods.iter_mut().find(|(_, v)| v.preferred == Some(true)) {
            options.preferred = Some(false);
        }

        // Set the current preferred did_method to true.
        let entry = self
            .did_methods
            .entry(preferred_did_method)
            .or_insert_with(|| ToggleOptions {
                enabled: true,
                preferred: Some(true),
            });
        entry.enabled = true;
        entry.preferred = Some(true);
    }

    pub fn disable_did_method(&mut self, did_method: SupportedDidMethod) {
        if let Some(options) = self.did_methods.get_mut(&did_method) {
            options.enabled = false;
        }
    }

    pub fn set_secret_manager_config(&mut self, config: SecretManagerConfig) {
        self.secret_manager = config;
    }

    /// The serialized configuration with all secrets redacted, for logging. On top of the fields the
    /// serialization already redacts, the usernames, passwords and query values in URLs are redacted.
    pub fn redacted(&self) -> serde_json::Value {
        let mut value = serde_json::to_value(self).unwrap_or_default();
        redact_url_credentials(&mut value);
        value
    }
}

/// Redacts the userinfo (e.g. `nats://token@host`) and the query values (e.g. `?api_key=...`) of
/// every URL, keeping the query parameter names.
fn redact_url_credentials(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::String(text) => {
            let Ok(mut url) = Url::parse(text) else {
                return;
            };
            let mut redacted = false;
            if !url.username().is_empty() {
                redacted |= url.set_username("REDACTED").is_ok();
            }
            if url.password().is_some() {
                redacted |= url.set_password(Some("REDACTED")).is_ok();
            }
            if url.query().is_some() {
                let names: Vec<String> = url.query_pairs().map(|(name, _)| name.into_owned()).collect();
                url.query_pairs_mut()
                    .clear()
                    .extend_pairs(names.iter().map(|name| (name, "REDACTED")));
                redacted = true;
            }
            if redacted {
                *text = url.to_string();
            }
        }
        serde_json::Value::Array(values) => values.iter_mut().for_each(redact_url_credentials),
        serde_json::Value::Object(map) => map.values_mut().for_each(redact_url_credentials),
        _ => {}
    }
}

#[derive(Debug, Deserialize, Clone, Default, Serialize)]
pub struct DevConfig {
    #[serde(serialize_with = "redact")]
    pub api_key: Option<String>,
    /// Logs tokens, codes, credential offers and personal data at `debug` that are redacted otherwise. Like every
    /// `dev` setting, ignored with the `production` profile.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub log_sensitive_values: bool,
}

impl DevConfig {
    fn is_empty(&self) -> bool {
        self.api_key.is_none() && !self.log_sensitive_values
    }
}

#[derive(Debug, Deserialize, Clone, Default, Serialize)]
pub struct FeatureFlags {
    /// Enables the Key Management System. Set through `UNICORE__FEATURE__KMS`; absent or empty means disabled.
    #[serde(default, deserialize_with = "deserialize_feature_flag")]
    pub kms: bool,
}

impl FeatureFlags {
    fn all_disabled(&self) -> bool {
        !self.kms
    }
}

/// Reads a feature flag that is either a boolean or a string, so that an empty environment variable disables the
/// feature instead of failing to load the configuration.
fn deserialize_feature_flag<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Flag {
        Bool(bool),
        Text(String),
    }

    match Option::<Flag>::deserialize(deserializer)? {
        None => Ok(false),
        Some(Flag::Bool(enabled)) => Ok(enabled),
        Some(Flag::Text(value)) => match value.trim().to_ascii_lowercase().as_str() {
            "" | "false" | "0" | "off" | "no" => Ok(false),
            "true" | "1" | "on" | "yes" => Ok(true),
            other => Err(serde::de::Error::custom(format!(
                "invalid feature flag value `{other}`, expected `true` or `false`"
            ))),
        },
    }
}

#[derive(Debug, Deserialize, Clone, Default, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    #[default]
    Json,
    Text,
}

#[skip_serializing_none]
#[derive(Debug, Deserialize, Clone, Default, Serialize)]
pub struct EventStoreConfig {
    #[serde(rename = "type", default)]
    pub type_: EventStoreType,
    #[serde(serialize_with = "redact")]
    pub connection_string: Option<String>,
}

/// The EventSourcingDB the holder context runs on; the other contexts run on the event store.
#[skip_serializing_none]
#[derive(Deserialize, Clone, Serialize)]
pub struct EventSourcingDbConfig {
    /// The base URL of its HTTP API.
    pub url: Url,
    /// Empty if absent, which the start of the application refuses with an error that names the setting, rather than
    /// loading the configuration failing on a missing field.
    #[serde(serialize_with = "redact", default)]
    pub api_token: String,
    /// The source of every event written, the public URL of the instance if absent.
    pub source: Option<String>,
    /// How long startup waits for the holder's read models to catch up, in milliseconds, 300000 (5 minutes) if absent.
    pub start_timeout_ms: Option<u64>,
}

/// Shows the API token as `<REDACTED>`, and the URL without its password, as serializing does.
impl std::fmt::Debug for EventSourcingDbConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut url = self.url.clone();
        if url.password().is_some() {
            let _ = url.set_password(Some("REDACTED"));
        }
        f.debug_struct("EventSourcingDbConfig")
            .field("url", &url.as_str())
            .field("api_token", &"<REDACTED>")
            .field("source", &self.source)
            .field("start_timeout_ms", &self.start_timeout_ms)
            .finish()
    }
}

#[derive(Debug, Deserialize, Clone, Eq, PartialEq, Default, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EventStoreType {
    InMemory,
    #[default]
    #[serde(rename = "mongodb")]
    MongoDb,
    // Postgres(EventStorePostgresConfig), // <== TODO: "config-rs" panics with "unreachable code", other solution?
    Postgres,
}

#[derive(Debug, Deserialize, Clone)]
pub struct EventStorePostgresConfig {
    pub connection_string: String,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct SecretManagerConfig {
    #[serde(default = "default_stronghold_path")]
    pub stronghold_path: String,
    #[serde(serialize_with = "redact")]
    pub stronghold_password: String,
    #[serde(default = "default_issuer_eddsa_key_id")]
    pub issuer_eddsa_key_id: KeyId,
    #[serde(default = "default_issuer_es256_key_id")]
    pub issuer_es256_key_id: KeyId,
}

impl SecretManagerConfig {
    fn development_default() -> Self {
        let random_bytes: [u8; 32] = rand::rng().random();
        let stronghold_password = URL_SAFE_NO_PAD.encode(random_bytes)[..24].to_string();

        println!(
            r#"
            #####################################################
            #                                                   #
            #   A new Stronghold password has been generated!   #
            #                                                   #
            #             {stronghold_password}              #
            #                                                   #
            #####################################################
            "#
        );

        Self {
            stronghold_path: default_stronghold_path(),
            stronghold_password,
            issuer_eddsa_key_id: default_issuer_eddsa_key_id(),
            issuer_es256_key_id: default_issuer_es256_key_id(),
        }
    }
}

fn default_stronghold_path() -> String {
    STRONGHOLD_PATH.to_string()
}

pub fn default_issuer_eddsa_key_id() -> KeyId {
    KeyId::new(ED25519_KEY_ID)
}

pub fn default_issuer_es256_key_id() -> KeyId {
    KeyId::new(ES256_KEY_ID)
}

#[derive(Deserialize, Serialize, Debug, Clone, utoipa::ToSchema)]
pub struct CredentialConfiguration {
    pub credential_configuration_id: String,
    pub format: String,
    // The `type` field is only used when `format` is `jwt_vc_json`.
    #[serde(default, rename = "type")]
    pub type_: Vec<String>,
    #[schema(schema_with = credential_metadata)]
    #[serde(flatten)]
    pub credential_metadata: CredentialMetadata,
    #[serde(default)]
    pub authorization: Authorization,
}

#[derive(Deserialize, Serialize, Debug, Clone, PartialEq, utoipa::ToSchema)]
#[schema(as = HolderAuthorization)]
pub struct Authorization {
    pub pre_authorized: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tx_code_constraints: Option<TxCodeConstraints>,
}

impl Default for Authorization {
    fn default() -> Self {
        Self {
            pre_authorized: true,
            tx_code_constraints: None,
        }
    }
}

#[skip_serializing_none]
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, utoipa::ToSchema)]
#[schema(as = ProfileLogo)]
pub struct Logo {
    pub uri: Option<Url>,
    pub alt_text: Option<String>,
}

#[skip_serializing_none]
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct Display {
    pub name: String,
    pub description: Option<String>,
    pub locale: Option<String>,
    pub logo: Option<Logo>,
    pub country: Option<String>,
}

/// All DID methods supported by UniCore
/// ```
/// use agent_shared::config::SupportedDidMethod;
/// use serde_json::json;
///
/// let supported_did_method: SupportedDidMethod = serde_json::from_value(json!("did_jwk")).unwrap();
/// assert_eq!(supported_did_method, SupportedDidMethod::Jwk);
/// assert_eq!(supported_did_method.to_string(), "did:jwk");
/// ```
#[derive(
    Debug,
    Deserialize,
    Copy,
    Clone,
    Eq,
    PartialEq,
    Hash,
    strum::EnumString,
    strum::Display,
    SerializeDisplay,
    Ord,
    PartialOrd,
    VariantArray,
    utoipa::ToSchema,
)]
/// Serialized as `did:jwk`, `did:key`, `did:web` (`Display`); `did_jwk` etc. are accepted as input too.
#[schema(description = "DID methods supported by UniCore")]
pub enum SupportedDidMethod {
    #[serde(rename = "did:jwk", alias = "did_jwk")]
    #[strum(serialize = "did:jwk")]
    Jwk,
    #[serde(rename = "did:key", alias = "did_key")]
    #[strum(serialize = "did:key")]
    Key,
    #[serde(rename = "did:web", alias = "did_web")]
    #[strum(serialize = "did:web")]
    Web,
}

/// (A subset of) DID method traits. The methods follow a naming convention that expresses boolean predicates as verb
/// phrases, as specified in the DID traits documentation:
/// https://github.com/decentralized-identity/did-traits/blob/v0.8.0/schemas/v0.8.0/traits.json
impl SupportedDidMethod {
    pub fn supports_update(&self) -> bool {
        match self {
            SupportedDidMethod::Web => true,
            SupportedDidMethod::Jwk | SupportedDidMethod::Key => false,
        }
    }

    pub fn hosted_centrally(&self) -> bool {
        match self {
            SupportedDidMethod::Jwk | SupportedDidMethod::Key => false,
            SupportedDidMethod::Web => true,
        }
    }
}

// See specification: "Since did:jwk only contains a single key, the DID URL fragment identifier is always a fixed #0 value."
const JWK_FRAGMENT: &str = "0";

impl SupportedDidMethod {
    pub fn fragment(&self) -> Option<&str> {
        match self {
            SupportedDidMethod::Jwk => Some(JWK_FRAGMENT),
            SupportedDidMethod::Key | SupportedDidMethod::Web => None,
        }
    }
}

impl From<SupportedDidMethod> for SubjectSyntaxType {
    fn from(val: SupportedDidMethod) -> Self {
        SubjectSyntaxType::try_from(val.to_string().as_str()).expect("conversion into `SubjectSyntaxType` failed")
    }
}

/// Generic options that add an "enabled" field and a "preferred" field (optional) to a configuration.
#[skip_serializing_none]
#[derive(Debug, Deserialize, Default, Clone, Serialize)]
pub struct ToggleOptions {
    pub enabled: bool,
    pub preferred: Option<bool>,
}

/// Returns Write Guard for the application configuration that can be used to update the configuration during runtime.
#[cfg(feature = "test_utils")]
pub fn set_config<'a>() -> std::sync::RwLockWriteGuard<'a, ApplicationConfiguration> {
    CONFIG.write().unwrap()
}

// TODO: should fail when none is enabled
pub fn get_all_enabled_did_methods() -> Vec<SupportedDidMethod> {
    let mut did_methods: Vec<_> = config()
        .did_methods
        .iter()
        .filter(|(_, v)| v.enabled)
        .map(|(k, _)| *k)
        .collect();

    did_methods.sort();

    did_methods
}

// TODO: should fail when none is enabled
pub fn get_all_enabled_signing_algorithms_supported() -> Vec<Algorithm> {
    let mut signing_algorithms_supported: Vec<_> = config()
        .signing_algorithms_supported
        .iter()
        .filter(|(_, v)| v.enabled)
        .map(|(k, _)| *k)
        .collect();

    // `jsonwebtoken::Algorithm` does not implement `Display` so we need to serialize it through `serde_json` first in
    // order to sort.
    signing_algorithms_supported.sort_by(|a, b| json!(a).as_str().cmp(&json!(b).as_str()));

    signing_algorithms_supported
}

// TODO: should fail when there's more than one result
pub fn get_preferred_did_method() -> SupportedDidMethod {
    config()
        .did_methods
        .iter()
        .filter(|(_, v)| v.enabled)
        .filter(|(_, v)| v.preferred.unwrap_or(false))
        .map(|(k, _)| *k)
        .collect::<Vec<SupportedDidMethod>>()
        .first()
        .cloned()
        .expect("Please set a DID method as `preferred` in the configuration")
}

pub fn get_preferred_signing_algorithm() -> jsonwebtoken::Algorithm {
    config()
        .signing_algorithms_supported
        .iter()
        .filter(|(_, v)| v.enabled)
        .filter(|(_, v)| v.preferred.unwrap_or(false))
        .map(|(k, _)| *k)
        .collect::<Vec<jsonwebtoken::Algorithm>>()
        .first()
        .cloned()
        .expect("Please set a signing algorithm as `preferred` in the configuration")
}

/// Extension trait for `jsonwebtoken::Algorithm` to provide a method to get the string representation.
pub trait AlgorithmExt {
    fn as_str(&self) -> &str;
}

impl AlgorithmExt for jsonwebtoken::Algorithm {
    fn as_str(&self) -> &str {
        match self {
            jsonwebtoken::Algorithm::HS256 => "HS256",
            jsonwebtoken::Algorithm::HS384 => "HS384",
            jsonwebtoken::Algorithm::HS512 => "HS512",
            jsonwebtoken::Algorithm::RS256 => "RS256",
            jsonwebtoken::Algorithm::RS384 => "RS384",
            jsonwebtoken::Algorithm::RS512 => "RS512",
            jsonwebtoken::Algorithm::ES256 => "ES256",
            jsonwebtoken::Algorithm::ES384 => "ES384",
            jsonwebtoken::Algorithm::PS256 => "PS256",
            jsonwebtoken::Algorithm::PS384 => "PS384",
            jsonwebtoken::Algorithm::PS512 => "PS512",
            jsonwebtoken::Algorithm::EdDSA => "EdDSA",
            // `Algorithm` is `non_exhaustive`; all variants of jsonwebtoken 11 are listed above.
            _ => unreachable!("unknown algorithm {self:?}"),
        }
    }
}

/// Serializes the passed `String` into the value `"<REDACTED>"` to prevent leaking secrets.
const REDACTED: &str = "<REDACTED>";

pub(crate) fn redact<S, T>(_str: &T, serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    REDACTED.serialize(serializer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serial_test::serial;

    #[test]
    #[serial]
    fn all_supported_did_methods_can_be_converted_into_subject_syntax_type() {
        for variant in SupportedDidMethod::VARIANTS {
            let _subject_syntax_type: SubjectSyntaxType = (*variant).into();
        }
    }

    #[test]
    #[serial]
    fn test_redact_custom_serializer_overwrites_value() {
        let value = EventStoreConfig {
            type_: EventStoreType::Postgres,
            connection_string: Some("postgres://localhost:5432".to_string()),
        };

        let json = serde_json::to_value(&value).unwrap();
        assert_eq!(json, json!({"type": "postgres", "connection_string": "<REDACTED>"}));
    }

    #[test]
    #[serial]
    fn test_redact_custom_serializer_ignores_none() {
        let value = EventStoreConfig {
            type_: EventStoreType::InMemory,
            connection_string: None,
        };

        let json = serde_json::to_value(&value).unwrap();
        assert_eq!(json, json!({"type": "in_memory"}));
    }

    #[test]
    #[serial]
    fn provisioned_config_successfully_merged_into_default_config() {
        let provisioned_config = config::Config::builder()
            .add_source(config::File::from_str(
                r#"
                    log_format: "text"
                    event_store:
                        type: "in_memory"
                    cors_enabled: true
                    secret_manager:
                        stronghold_password: "sup3rSecr3t"
                "#,
                config::FileFormat::Yaml,
            ))
            .build()
            .unwrap();

        let config = ApplicationConfiguration::load(provisioned_config, ApplicationProfile::Development).unwrap();

        assert_eq!(
            json!(config),
            json!({
              "log_format": "text",
              "event_store": {
                "type": "in_memory"
              },
              "application_url": "http://localhost:3033/",
              "public_url": "http://localhost:3033/",
              "stackit_federated_token_file": "/var/run/secrets/stackit.cloud/serviceaccount/token",
              "token_endpoint": "http://localhost:3033/auth/token",
              "credential_endpoint": "http://localhost:3033/openid4vci/credential",
              "credential_offer_uri": "http://localhost:3033/openid4vci/credential-offer",
              "request_uri": "http://localhost:3033/request",
              "ietf_oauth_token_status_list_uri": "http://localhost:3033/ietf-oauth-token-status-list",
              "redirect_uri": "http://localhost:3033/redirect",
              "cors_enabled": true,
              "serve_openapi_enabled": false,
              "did_methods": {
                "did:jwk": {
                  "enabled": true,
                  "preferred": true
                },
                "did:key": {
                  "enabled": true
                }
              },
              "external_server_response_timeout_ms": 1000,
              "max_request_body_bytes": 2097152,
              "credential_offer_by_value_enabled": false,
              "secret_manager": {
                "stronghold_path": "./stronghold.dat",
                "stronghold_password": "<REDACTED>",
                "issuer_eddsa_key_id": "ed25519-0",
                "issuer_es256_key_id": "es256-0"
              },
              "signing_algorithms_supported": {
                "EdDSA": {
                  "enabled": true
                },
                "ES256": {
                  "enabled": true,
                  "preferred": true
                }
              },
              "display": [
                {
                  "name": "UniCore",
                  "locale": "en",
                  "logo": {
                    "uri": "https://www.impierce.com/external/impierce-icon.png",
                    "alt_text": "Impierce Icon"
                  }
                }
              ],
              "vp_formats_supported": {
                "jwt_vc_json": {
                  "alg_values": ["ES256", "EdDSA"]
                },
                "dc+sd-jwt": {
                  "sd-jwt_alg_values": ["ES256"],
                  "kb-jwt_alg_values": ["ES256"]
                },
                "vc+sd-jwt": {
                  "sd-jwt_alg_values": ["ES256"],
                  "kb-jwt_alg_values": ["ES256"]
                },
              },
              "enable_interactive_authorization_flow": false
            })
        );

        assert_eq!(
            config.get_provisioned_config(),
            json!({
                "log_format": "text",
                "event_store": {
                    "type": "in_memory"
                },
                "cors_enabled": true,
                "secret_manager": {
                    "stronghold_password": "<REDACTED>"
                }
            })
        );
    }

    #[test]
    fn debug_of_the_eventsourcingdb_section_shows_no_secrets() {
        let config = EventSourcingDbConfig {
            url: "http://user:url-password@localhost:3000".parse().unwrap(),
            api_token: "secret-api-token-of-at-least-32-characters".to_string(),
            source: Some("https://unicore.example".to_string()),
            start_timeout_ms: Some(1_000),
        };
        let debug = format!("{config:?}");
        assert!(!debug.contains("secret-api-token"), "{debug}");
        assert!(!debug.contains("url-password"), "{debug}");
        assert!(debug.contains("<REDACTED>"), "{debug}");
        assert!(debug.contains("localhost:3000"), "{debug}");
        assert!(debug.contains("https://unicore.example"), "{debug}");
    }

    #[test]
    #[serial]
    fn redacted_configuration_contains_no_secrets() {
        let provisioned_config = config::Config::builder()
            .add_source(config::File::from_str(
                r#"
                    dev:
                        api_key: "dev-api-key"
                    event_store:
                        type: "mongodb"
                        connection_string: "mongodb://user:db-password@localhost:27017"
                    eventsourcingdb:
                        url: "http://localhost:3000"
                        api_token: "eventsourcingdb-token"
                    secret_manager:
                        stronghold_password: "stronghold-password"
                "#,
                config::FileFormat::Yaml,
            ))
            .build()
            .unwrap();

        let config = ApplicationConfiguration::load(provisioned_config, ApplicationProfile::Development).unwrap();
        let redacted = config.redacted().to_string();

        for secret in [
            "dev-api-key",
            "db-password",
            "stronghold-password",
            "eventsourcingdb-token",
        ] {
            assert!(!redacted.contains(secret), "`{secret}` in {redacted}");
        }

        let redacted = config.redacted();
        assert_eq!(redacted["public_url"], json!(config.public_url.as_str()));
        assert_eq!(
            redacted["eventsourcingdb"],
            json!({ "url": "http://localhost:3000/", "api_token": "<REDACTED>" })
        );
    }

    #[test]
    #[serial]
    fn test_development_config_loads_static_api_key() {
        let provisioned_config = config::Config::builder()
            .add_source(config::File::from_str(
                r#"
                    dev:
                        api_key: "local-development-key"
                "#,
                config::FileFormat::Yaml,
            ))
            .build()
            .unwrap();

        let config = ApplicationConfiguration::load(provisioned_config, ApplicationProfile::Development).unwrap();

        assert_eq!(config.dev.api_key.as_deref(), Some("local-development-key"));
        assert_eq!(
            serde_json::to_value(&config.dev).unwrap(),
            json!({"api_key": "<REDACTED>"})
        );
        assert_eq!(
            config.get_provisioned_config(),
            json!({
                "dev": {
                    "api_key": "<REDACTED>"
                }
            })
        );
    }

    #[test]
    #[serial]
    fn test_production_config_ignores_static_development_api_key() {
        temp_env::with_vars(
            [
                ("UNICORE__SECRET_MANAGER__STRONGHOLD_PASSWORD", Some("unsafe-password")),
                ("UNICORE__DEV__API_KEY", Some("local-development-key")),
            ],
            || {
                let provisioned_config = config::Config::builder()
                    .add_source(config::File::from_str(
                        r#"
                            dev:
                                api_key: "yaml-development-key"
                            application_url: "http://localhost"
                            event_store:
                                type: "postgres"
                                connection_string: "postgresql://:test:"
                            display:
                                - name: "UniCore"
                        "#,
                        config::FileFormat::Yaml,
                    ))
                    .add_source(config::Environment::with_prefix("UNICORE").separator("__"))
                    .build()
                    .unwrap();

                let config =
                    ApplicationConfiguration::load(provisioned_config, ApplicationProfile::Production).unwrap();

                assert!(config.dev.api_key.is_none());
                assert!(config.get_provisioned_config().get("dev").is_none());
            },
        );
    }

    #[test]
    #[serial]
    fn eventsourcingdb_section_loads_from_the_environment() {
        temp_env::with_vars(
            [
                ("UNICORE__SECRET_MANAGER__STRONGHOLD_PASSWORD", Some("unsafe-password")),
                ("UNICORE__EVENTSOURCINGDB__URL", Some("http://eventsourcingdb:3000")),
                ("UNICORE__EVENTSOURCINGDB__API_TOKEN", Some("eventsourcingdb-token")),
                ("UNICORE__EVENTSOURCINGDB__SOURCE", Some("https://unicore.example")),
                ("UNICORE__EVENTSOURCINGDB__START_TIMEOUT_MS", Some("60000")),
            ],
            || {
                let provisioned_config = config::Config::builder()
                    .add_source(config::File::from_str(
                        r#"
                            application_url: "http://localhost"
                            event_store:
                                type: "in_memory"
                            display:
                                - name: "UniCore"
                        "#,
                        config::FileFormat::Yaml,
                    ))
                    .add_source(config::Environment::with_prefix("UNICORE").separator("__"))
                    .build()
                    .unwrap();

                let config =
                    ApplicationConfiguration::load(provisioned_config, ApplicationProfile::Development).unwrap();
                let eventsourcingdb = config.eventsourcingdb.expect("the section");
                assert_eq!(eventsourcingdb.url.as_str(), "http://eventsourcingdb:3000/");
                assert_eq!(eventsourcingdb.api_token, "eventsourcingdb-token");
                assert_eq!(eventsourcingdb.source.as_deref(), Some("https://unicore.example"));
                assert_eq!(eventsourcingdb.start_timeout_ms, Some(60_000));
            },
        );
    }

    #[test]
    #[serial]
    fn test_log_sensitive_values_only_with_development_profile() {
        temp_env::with_vars(
            [
                ("UNICORE__SECRET_MANAGER__STRONGHOLD_PASSWORD", Some("unsafe-password")),
                ("UNICORE__DEV__LOG_SENSITIVE_VALUES", Some("true")),
            ],
            || {
                let provisioned_config = || {
                    config::Config::builder()
                        .add_source(config::File::from_str(
                            r#"
                                application_url: "http://localhost"
                                event_store:
                                    type: "postgres"
                                    connection_string: "postgresql://:test:"
                                display:
                                    - name: "UniCore"
                            "#,
                            config::FileFormat::Yaml,
                        ))
                        .add_source(config::Environment::with_prefix("UNICORE").separator("__"))
                        .build()
                        .unwrap()
                };

                let development =
                    ApplicationConfiguration::load(provisioned_config(), ApplicationProfile::Development).unwrap();
                assert!(development.dev.log_sensitive_values);

                let production =
                    ApplicationConfiguration::load(provisioned_config(), ApplicationProfile::Production).unwrap();
                assert!(!production.dev.log_sensitive_values);
            },
        );
    }

    #[test]
    #[serial]
    fn test_validate_production_config_without_stronghold_password_fails() {
        temp_env::with_var("UNICORE__SECRET_MANAGER__STRONGHOLD_PASSWORD", Some(""), || {
            let provisioned_config = config::Config::builder()
                .add_source(config::File::from_str(
                    r#"
                        application_url: "http://localhost"
                        event_store:
                            type: "in_memory"
                        display:
                            - name: "UniCore"
                    "#,
                    config::FileFormat::Yaml,
                ))
                .add_source(config::Environment::with_prefix("UNICORE").separator("__"))
                .build()
                .unwrap();

            let config = ApplicationConfiguration::load(provisioned_config, ApplicationProfile::Production);

            assert_eq!(
                config.unwrap_err().to_string(),
                "Configuration is not suitable for production: Stronghold password missing"
            );
        });
    }

    #[test]
    #[serial]
    fn test_validate_production_config_when_disrespecting_password_policy_fails() {
        temp_env::with_vars(
            [("UNICORE__SECRET_MANAGER__STRONGHOLD_PASSWORD", Some("too_short"))],
            || {
                let provisioned_config = config::Config::builder()
                    .add_source(config::File::from_str(
                        r#"
                            application_url: "http://localhost"
                            event_store:
                                type: "in_memory"
                            display:
                                - name: "UniCore"
                        "#,
                        config::FileFormat::Yaml,
                    ))
                    .add_source(config::Environment::with_prefix("UNICORE").separator("__"))
                    .build()
                    .unwrap();

                let config = ApplicationConfiguration::load(provisioned_config, ApplicationProfile::Production);

                assert_eq!(
                    config.unwrap_err().to_string(),
                    "Configuration is not suitable for production: Stronghold password must be at least 12 characters long"
                );
            },
        );
    }

    #[test]
    #[serial]
    fn test_validate_production_config_disallows_in_memory_persistence() {
        temp_env::with_vars(
            [
                ("UNICORE__EVENT_STORE__TYPE", Some("in_memory")),
                ("UNICORE__SECRET_MANAGER__STRONGHOLD_PASSWORD", Some("unsafe-password")),
            ],
            || {
                let provisioned_config = config::Config::builder()
                    .add_source(config::File::from_str(
                        r#"
                            application_url: "http://localhost"
                            display:
                                - name: "UniCore"
                        "#,
                        config::FileFormat::Yaml,
                    ))
                    .add_source(config::Environment::with_prefix("UNICORE").separator("__"))
                    .build()
                    .unwrap();

                let config = ApplicationConfiguration::load(provisioned_config, ApplicationProfile::Production);

                assert_eq!(
                    config.unwrap_err().to_string(),
                    "Configuration is not suitable for production: Events persisted in-memory would be lost on restart"
                );
            },
        );
    }

    #[test]
    #[serial]
    fn test_validate_production_config_requires_database_connection_string() {
        temp_env::with_var(
            "UNICORE__SECRET_MANAGER__STRONGHOLD_PASSWORD",
            Some("unsafe-password"),
            || {
                let provisioned_config = config::Config::builder()
                    .add_source(config::File::from_str(
                        r#"
                            application_url: "http://localhost"
                            event_store:
                                type: "postgres"
                            display:
                                - name: "UniCore"
                        "#,
                        config::FileFormat::Yaml,
                    ))
                    .add_source(config::Environment::with_prefix("UNICORE").separator("__"))
                    .build()
                    .unwrap();

                let config = ApplicationConfiguration::load(provisioned_config, ApplicationProfile::Production);

                assert_eq!(
                    config.unwrap_err().to_string(),
                    "Configuration is not suitable for production: Event store connection string must be provided"
                );
            },
        );
    }

    #[test]
    #[serial]
    fn test_validate_production_config_requires_explicit_application_url() {
        temp_env::with_vars(
            [
                ("UNICORE__EVENT_STORE__CONNECTION_STRING", Some("postgresql://:test:")),
                ("UNICORE__SECRET_MANAGER__STRONGHOLD_PASSWORD", Some("unsafe-password")),
                ("UNICORE__APPLICATION_URL", None::<&str>),
            ],
            || {
                let provisioned_config = config::Config::builder()
                    .add_source(config::File::from_str(
                        r#"
                            event_store:
                                type: "postgres"
                        "#,
                        config::FileFormat::Yaml,
                    ))
                    .add_source(config::Environment::with_prefix("UNICORE").separator("__"))
                    .build()
                    .unwrap();

                let config = ApplicationConfiguration::load(provisioned_config, ApplicationProfile::Production);

                assert_eq!(
                    config.unwrap_err().to_string(),
                    "Configuration is not suitable for production: `application_url` must be provided"
                );
            },
        );
    }

    #[test]
    #[serial]
    fn test_config_file_not_found_only_includes_provisioned_env_vars() {
        temp_env::with_vars(
            [
                ("UNICORE__CONFIG_FILE", Some("./does-not-exist.yaml")),
                ("UNICORE__EVENT_STORE__CONNECTION_STRING", Some("postgresql://:test:")),
                ("UNICORE__SECRET_MANAGER__STRONGHOLD_PASSWORD", Some("unsafe-password")),
                ("UNICORE__APPLICATION_URL", Some("http://localhost")),
            ],
            || {
                let provisioned_config = config::Config::builder()
                    .add_source(load_provisioned_config().unwrap())
                    .add_source(config::File::from_str(
                        r#"
                            display:
                                - name: "UniCore"
                        "#,
                        config::FileFormat::Yaml,
                    ))
                    .build()
                    .unwrap();

                let config =
                    ApplicationConfiguration::load(provisioned_config, ApplicationProfile::Production).unwrap();

                assert_eq!(
                    config.get_provisioned_config(),
                    json!({
                      "application_url": "http://localhost/",
                      "event_store": {
                        "connection_string": "<REDACTED>"
                      },
                      "secret_manager": {
                        "stronghold_password": "<REDACTED>"
                      },
                      "display": [
                        {
                          "name": "UniCore"
                        }
                      ]
                    })
                );
            },
        );
    }

    #[test]
    #[serial]
    fn test_loads_config_file() {
        temp_env::with_vars(
            [
                ("UNICORE__CONFIG_FILE", Some("../agent_application/example.config.yaml")),
                ("UNICORE__SECRET_MANAGER__STRONGHOLD_PASSWORD", Some("unsafe-password")),
                ("UNICORE__EVENTSOURCINGDB__API_TOKEN", Some("unsafe-token")),
            ],
            || {
                let provisioned_config = load_provisioned_config().unwrap();

                let config =
                    ApplicationConfiguration::load(provisioned_config, ApplicationProfile::Production).unwrap();

                let serialized = serde_json::to_value(&config).unwrap();

                assert_eq!(
                    serialized.get("application_url").unwrap(),
                    &json!("https://ssi-agent.example.org/")
                );
                let eventsourcingdb = config.eventsourcingdb.expect("the example names the required section");
                assert_eq!(eventsourcingdb.url.as_str(), "http://eventsourcingdb:3000/");
                assert_eq!(eventsourcingdb.api_token, "unsafe-token");
                assert_eq!(eventsourcingdb.source, None);
            },
        );
    }

    /// Without `UNICORE__EVENTSOURCINGDB__API_TOKEN`, the example loads with an empty token, which the start of the
    /// application refuses with an error that names the variable.
    #[test]
    #[serial]
    fn the_example_config_file_loads_without_an_api_token() {
        temp_env::with_vars(
            [
                ("UNICORE__CONFIG_FILE", Some("../agent_application/example.config.yaml")),
                ("UNICORE__SECRET_MANAGER__STRONGHOLD_PASSWORD", Some("unsafe-password")),
                ("UNICORE__EVENTSOURCINGDB__API_TOKEN", None),
            ],
            || {
                let provisioned_config = load_provisioned_config().unwrap();
                let config =
                    ApplicationConfiguration::load(provisioned_config, ApplicationProfile::Production).unwrap();
                assert_eq!(config.eventsourcingdb.unwrap().api_token, "");
            },
        );
    }

    #[test]
    #[serial]
    fn test_loads_fuzz_config_file() {
        temp_env::with_vars(
            [(
                "UNICORE__CONFIG_FILE",
                Some("../agent_application/docker/fuzz.config.yaml"),
            )],
            || {
                let provisioned_config = load_provisioned_config().unwrap();
                let config =
                    ApplicationConfiguration::load(provisioned_config, ApplicationProfile::Development).unwrap();

                assert!(config.signing_algorithms_supported[&Algorithm::EdDSA].enabled);
            },
        );
    }

    #[test]
    #[serial]
    fn test_env_var_overwrites_config_file() {
        temp_env::with_vars(
            [
                ("UNICORE__LOG_FORMAT", Some("text")),
                ("UNICORE__SECRET_MANAGER__STRONGHOLD_PASSWORD", Some("unsafe-password")),
            ],
            || {
                let provisioned_config = load_provisioned_config().unwrap();

                let config =
                    ApplicationConfiguration::load(provisioned_config, ApplicationProfile::Production).unwrap();

                let serialized = serde_json::to_value(&config).unwrap();

                assert_eq!(serialized.get("log_format").unwrap(), &json!("text"));
            },
        );
    }

    #[test]
    #[serial]
    fn test_serve_openapi_enabled_environment_variable() {
        temp_env::with_var("UNICORE__SERVE_OPENAPI_ENABLED", Some("true"), || {
            let provisioned_config = config::Config::builder()
                .add_source(config::Environment::with_prefix("UNICORE").separator("__"))
                .build()
                .unwrap();

            let config = ApplicationConfiguration::load(provisioned_config, ApplicationProfile::Development).unwrap();

            assert!(config.serve_openapi_enabled);
        });
    }

    #[test]
    #[serial]
    fn test_development_default_config() {
        // In development mode provisioned config variables are not required so we can use the default config.
        let provisioned_config = config::Config::default();

        let config = ApplicationConfiguration::load(provisioned_config, ApplicationProfile::Development).unwrap();

        // Use in-memory event store (no dependency on a database)
        assert_eq!(config.event_store.type_, EventStoreType::InMemory);

        // Stronghold file is in the default directory
        assert_eq!(config.secret_manager.stronghold_path, "./stronghold.dat");

        // A password is set
        assert!(!config.secret_manager.stronghold_password.is_empty());

        // The UniCore Application URL points to localhost
        assert_eq!(config.application_url, Url::parse("http://localhost:3033").unwrap());

        // The public URL points to localhost
        assert_eq!(config.public_url, Url::parse("http://localhost:3033").unwrap());

        // The OpenID4VCI endpoints are set correctly
        assert_eq!(
            config.token_endpoint,
            Url::parse("http://localhost:3033/auth/token").unwrap()
        );
        assert_eq!(
            config.credential_endpoint,
            Url::parse("http://localhost:3033/openid4vci/credential").unwrap()
        );
        assert_eq!(
            config.credential_offer_uri,
            Url::parse("http://localhost:3033/openid4vci/credential-offer").unwrap()
        );

        // The OpenID4VP endpoints are set correctly
        assert_eq!(config.request_uri, Url::parse("http://localhost:3033/request").unwrap());
        assert_eq!(
            config.redirect_uri,
            Url::parse("http://localhost:3033/redirect").unwrap()
        );

        // Enable centrally hosted DID methods
        assert!(config.did_methods.get(&SupportedDidMethod::Jwk).unwrap().enabled);
        assert!(config.did_methods.get(&SupportedDidMethod::Key).unwrap().enabled);

        // Some display information is set
        assert_eq!(config.display.len(), 1);
    }

    #[test]
    #[serial]
    fn test_production_default_config() {
        // In production mode we need to set some required environment variables.
        temp_env::with_vars(
            [
                ("UNICORE__EVENT_STORE__CONNECTION_STRING", Some("postgresql://:test:")),
                ("UNICORE__SECRET_MANAGER__STRONGHOLD_PASSWORD", Some("unsafe-password")),
                ("UNICORE__APPLICATION_URL", Some("http://localhost")),
            ],
            || {
                let provisioned_config = config::Config::builder()
                    .add_source(config::File::from_str(
                        r#"
                            display:
                                - name: "UniCore"
                        "#,
                        config::FileFormat::Yaml,
                    ))
                    .add_source(config::Environment::with_prefix("UNICORE").separator("__"))
                    .build()
                    .unwrap();
                let config =
                    ApplicationConfiguration::load(provisioned_config, ApplicationProfile::Production).unwrap();

                // Disable DID methods that do not support updates
                assert!(!config.did_methods.get(&SupportedDidMethod::Jwk).unwrap().enabled);
                assert!(!config.did_methods.get(&SupportedDidMethod::Key).unwrap().enabled);
                assert!(config.did_methods.get(&SupportedDidMethod::Web).unwrap().enabled);
            },
        );
    }

    #[test]
    #[serial]
    fn test_public_url_defaults_to_application_url() {
        let provisioned_config = config::Config::builder()
            .add_source(config::Environment::with_prefix("UNICORE").separator("__"))
            .build()
            .unwrap();
        let config = ApplicationConfiguration::load(provisioned_config, ApplicationProfile::Development).unwrap();

        // Assert that the public URL is set to the application URL
        assert_eq!(config.public_url, config.application_url);
    }

    #[test]
    #[serial]
    fn test_did_web_overwrite_authorization_is_loaded_from_environment() {
        temp_env::with_var(
            "UNICORE__OVERWRITE_PREVIOUS_DID_WEB",
            Some("did:web:old.example.org"),
            || {
                let provisioned_config = load_provisioned_config().unwrap();
                let config =
                    ApplicationConfiguration::load(provisioned_config, ApplicationProfile::Development).unwrap();

                assert_eq!(
                    config.overwrite_previous_did_web.as_deref(),
                    Some("did:web:old.example.org")
                );
            },
        );
    }

    #[test]
    #[serial]
    fn test_oid4vc_endpoint_variables_overwrite_defaults() {
        temp_env::with_vars(
            [
                (
                    "UNICORE__TOKEN_ENDPOINT",
                    Some("https://my-domain.example.org/my/token/endpoint"),
                ),
                (
                    "UNICORE__CREDENTIAL_ENDPOINT",
                    Some("https://my-domain.example.org/my/credential/endpoint"),
                ),
                (
                    "UNICORE__CREDENTIAL_OFFER_URI",
                    Some("https://my-domain.example.org/my/credential/offer/uri"),
                ),
                (
                    "UNICORE__REQUEST_URI",
                    Some("https://my-domain.example.org/my/request/uri"),
                ),
                (
                    "UNICORE__REDIRECT_URI",
                    Some("https://my-domain.example.org/my/redirect/uri"),
                ),
            ],
            || {
                let provisioned_config = config::Config::builder()
                    .add_source(config::Environment::with_prefix("UNICORE").separator("__"))
                    .build()
                    .unwrap();
                let config =
                    ApplicationConfiguration::load(provisioned_config, ApplicationProfile::Development).unwrap();

                // Assert that the OpenID4VCI endpoints are set correctly and do not contain a trailing slash
                assert_eq!(
                    config.token_endpoint,
                    Url::parse("https://my-domain.example.org/my/token/endpoint").unwrap()
                );
                assert_eq!(
                    config.credential_endpoint,
                    Url::parse("https://my-domain.example.org/my/credential/endpoint").unwrap()
                );
                assert_eq!(
                    config.credential_offer_uri,
                    Url::parse("https://my-domain.example.org/my/credential/offer/uri").unwrap()
                );
                assert_eq!(
                    config.request_uri,
                    Url::parse("https://my-domain.example.org/my/request/uri").unwrap()
                );
                assert_eq!(
                    config.redirect_uri,
                    Url::parse("https://my-domain.example.org/my/redirect/uri").unwrap()
                );
            },
        );
    }
    fn kms_feature_flag(value: Option<&str>) -> Result<bool, SharedError> {
        temp_env::with_var("UNICORE__FEATURE__KMS", value, || {
            let provisioned_config = config::Config::builder()
                .add_source(config::File::from_str(
                    r#"
                        event_store:
                            type: "in_memory"
                    "#,
                    config::FileFormat::Yaml,
                ))
                .add_source(config::Environment::with_prefix("UNICORE").separator("__"))
                .build()
                .unwrap();

            ApplicationConfiguration::load(provisioned_config, ApplicationProfile::Development)
                .map(|config| config.feature.kms)
        })
    }

    fn deployment_alias(value: &str) -> Option<String> {
        temp_env::with_var("UNICORE__DEPLOYMENT_ALIAS", Some(value), || {
            let provisioned_config = config::Config::builder()
                .add_source(config::File::from_str(
                    r#"
                        event_store:
                            type: "in_memory"
                    "#,
                    config::FileFormat::Yaml,
                ))
                .add_source(config::Environment::with_prefix("UNICORE").separator("__"))
                .build()
                .unwrap();

            ApplicationConfiguration::load(provisioned_config, ApplicationProfile::Development)
                .unwrap()
                .deployment_alias
        })
    }

    #[test]
    #[serial]
    fn reads_the_deployment_alias() {
        assert_eq!(deployment_alias("eridani"), Some("eridani".to_string()));
    }

    #[test]
    #[serial]
    fn trims_the_deployment_alias() {
        assert_eq!(deployment_alias("  eridani "), Some("eridani".to_string()));
    }

    #[test]
    #[serial]
    fn an_empty_deployment_alias_is_none() {
        assert_eq!(deployment_alias("  "), None);
    }

    #[test]
    #[serial]
    fn kms_feature_is_disabled_when_its_variable_is_missing_or_empty() {
        assert!(!kms_feature_flag(None).unwrap());
        assert!(!kms_feature_flag(Some("")).unwrap());
        assert!(!kms_feature_flag(Some("false")).unwrap());
    }

    #[test]
    #[serial]
    fn kms_feature_is_enabled_when_its_variable_is_true() {
        assert!(kms_feature_flag(Some("true")).unwrap());
    }

    #[test]
    #[serial]
    fn kms_feature_flag_rejects_unrecognized_values() {
        assert!(kms_feature_flag(Some("maybe")).is_err());
    }
}
