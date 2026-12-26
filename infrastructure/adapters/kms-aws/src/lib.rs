//! AWS KMS key provider, authenticated with the credentials of the environment `UniCore` runs in ("ambient").
//!
//! Credentials and region are resolved through the standard AWS chain: environment variables, shared config files,
//! container or instance roles. Nothing about the AWS account is stored in `UniCore`.

use async_trait::async_trait;
use aws_config::{timeout::TimeoutConfig, BehaviorVersion};
use aws_sdk_kms::{
    config::{retry::RetryConfig, Builder as KmsConfigBuilder},
    error::{ProvideErrorMetadata, SdkError},
    types::{KeyState, Tag},
    Client,
};
use bc_key_management::adapter::{
    ConnectionError, KeyProviderAdapter, KeyRefusal, ProviderKey, ProviderKeyState, ProviderKeys,
};
use futures::{stream, StreamExt as _, TryStreamExt as _};
use identity_kit::{
    jose::{Jwk, JwsAlgorithm},
    keys::{KeyId, KeySpec, KeyStoreError},
};
use std::{collections::HashMap, sync::RwLock, time::Duration};
use thiserror::Error;
use tokio::sync::OnceCell;
use tracing::debug;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const OPERATION_TIMEOUT: Duration = Duration::from_secs(10);
/// Upper bound for one whole request, including resolving the ambient AWS configuration and credentials on first
/// use, which the SDK's own timeouts don't cover.
const REQUEST_DEADLINE: Duration = Duration::from_secs(30);
/// How many keys AWS KMS lists per page, its maximum.
const LIST_PAGE_SIZE: i32 = 1000;
/// How many keys are described at the same time when listing keys.
const DESCRIBE_CONCURRENCY: usize = 8;

/// The tag that names the deployment a key belongs to.
const DEPLOYMENT_ALIAS_TAG: &str = "unitrust-alias";
/// AWS KMS's limit on the length of an alias name, `alias/` included.
const MAX_ALIAS_NAME: usize = 256;

mod key_store;
pub use key_store::AwsKmsError;
use key_store::{arn, aws_key_spec, create_named_key, signing_algorithm, Label, MAX_RAW_MESSAGE};

#[cfg(test)]
mod fake_kms;

pub struct AwsKmsAmbientKeyProvider {
    client: OnceCell<Client>,
    deadline: Duration,
    /// The algorithm of every key looked up so far by key ID or key ARN, which always name the same key. A key's spec
    /// never changes in AWS KMS.
    algorithms: RwLock<HashMap<String, JwsAlgorithm>>,
    /// The public key of every key fetched so far by key ID or key ARN, which never changes in AWS KMS. Only signing
    /// reads it, so that an ML-DSA signature doesn't ask AWS KMS for the key its external μ is computed from.
    public_keys: RwLock<HashMap<String, Jwk>>,
    /// The deployment this instance belongs to, which names and tags its keys, if any.
    deployment_alias: Option<String>,
}

/// Why a deployment alias can't scope the keys of a deployment in AWS KMS.
#[derive(Debug, Error, PartialEq, Eq)]
#[error("`{alias}` can't be a deployment alias for AWS KMS: {reason}")]
pub struct InvalidDeploymentAlias {
    alias: String,
    reason: &'static str,
}

impl AwsKmsAmbientKeyProvider {
    /// Creates the provider. The AWS configuration is only resolved on first use, so `UniCore` starts without AWS
    /// credentials as long as this provider isn't used.
    #[must_use]
    pub fn new() -> Self {
        Self::with_cell(OnceCell::new())
    }

    fn with_cell(client: OnceCell<Client>) -> Self {
        Self {
            client,
            deadline: REQUEST_DEADLINE,
            algorithms: RwLock::default(),
            public_keys: RwLock::default(),
            deployment_alias: None,
        }
    }

    /// Creates the provider with a preconfigured client, e.g. one pointing at a test endpoint.
    #[must_use]
    pub fn with_client(client: Client) -> Self {
        Self::with_cell(OnceCell::new_with(Some(client)))
    }

    /// Scopes the keys this provider creates to the deployment `alias` (e.g. `eridani`): each is tagged
    /// `unitrust-alias = <alias>`, and a label names it as `alias/<alias>/<label>` instead of `alias/<label>`. IAM
    /// policies can then limit a deployment to its own keys and aliases.
    ///
    /// # Errors
    ///
    /// When AWS KMS can't name keys under `alias`: it has characters other than letters, digits, `_` and `-` (a `/`
    /// would let two deployments name a key alike), it is `aws`, which AWS reserves, or it leaves no room for a label
    /// in an alias name.
    pub fn with_deployment_alias(self, alias: &str) -> Result<Self, InvalidDeploymentAlias> {
        let reason = if alias.is_empty()
            || !alias
                .chars()
                .all(|character| character.is_ascii_alphanumeric() || matches!(character, '_' | '-'))
        {
            "use letters, digits, `_` and `-`"
        } else if alias == "aws" {
            "AWS reserves `alias/aws/`"
        } else if format!("alias/{alias}/").len() >= MAX_ALIAS_NAME {
            "it leaves no room for a label in an alias name of at most 256 characters"
        } else {
            return Ok(Self {
                deployment_alias: Some(alias.to_string()),
                ..self
            });
        };
        Err(InvalidDeploymentAlias {
            alias: alias.to_string(),
            reason,
        })
    }

    /// Replaces the upper bound for one whole request.
    #[must_use]
    pub fn with_deadline(self, deadline: Duration) -> Self {
        Self { deadline, ..self }
    }

    /// Runs `request`, failing with a [`ConnectionError`] once the deadline passes.
    async fn within_deadline<T>(
        &self,
        request: impl std::future::Future<Output = Result<T, ConnectionError>>,
    ) -> Result<T, ConnectionError> {
        // The SDK's futures are large, so keep them on the heap rather than in every caller's future.
        tokio::time::timeout(self.deadline, Box::pin(request))
            .await
            .unwrap_or_else(|_| {
                Err(ConnectionError(format!(
                    "AWS KMS did not respond within {} seconds",
                    self.deadline.as_secs_f32()
                )))
            })
    }

    async fn client(&self) -> &Client {
        self.client
            .get_or_init(|| async {
                let config = aws_config::defaults(BehaviorVersion::latest())
                    .timeout_config(
                        TimeoutConfig::builder()
                            .connect_timeout(CONNECT_TIMEOUT)
                            .operation_timeout(OPERATION_TIMEOUT)
                            .build(),
                    )
                    .load()
                    .await;
                Client::new(&config)
            })
            .await
    }
}

impl Default for AwsKmsAmbientKeyProvider {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl KeyProviderAdapter for AwsKmsAmbientKeyProvider {
    /// Lists at most one key, which needs working credentials, a region and the `kms:ListKeys` permission. The
    /// check is not retried, so an unreachable provider is reported straight away.
    async fn test_connection(&self) -> Result<(), ConnectionError> {
        self.within_deadline(async {
            self.client()
                .await
                .list_keys()
                .limit(1)
                .customize()
                .config_override(KmsConfigBuilder::default().retry_config(RetryConfig::disabled()))
                .send()
                .await
                .map(|_| ())
                .map_err(|error| ConnectionError(describe(&error)))
        })
        .await
    }

    /// Lists the keys these credentials may use.
    ///
    /// `kms:ListKeys` can't be limited in IAM and returns every key in the AWS account, including other tenants'
    /// keys when an account is shared. Each key is therefore described as well, and keys whose `kms:DescribeKey` is
    /// denied are left out and counted, so the IAM policy of the deployment decides which keys it sees. Keys
    /// deleted in the meantime, and keys this provider can't sign with, such as encryption keys, are left out
    /// without being counted. Any other failure fails the whole listing rather than hiding keys.
    ///
    /// Each request has its own deadline, so listing a large account takes longer instead of failing.
    async fn list_keys(&self) -> Result<ProviderKeys, ConnectionError> {
        let client = self.within_deadline(async { Ok(self.client().await) }).await?;
        let ids = self.list_key_ids(client).await?;
        let listed = ids.len();

        let described: Vec<Described> = stream::iter(ids)
            .map(|id| self.within_deadline(describe_key(client, id)))
            .buffered(DESCRIBE_CONCURRENCY)
            .try_collect()
            .await?;

        let mut listing = ProviderKeys::default();
        for key in described {
            match key {
                Described::Visible(key) => listing.keys.push(key),
                Described::Hidden => listing.hidden_keys += 1,
                Described::Gone | Described::Unsupported => {}
            }
        }

        debug!(
            listed,
            visible = listing.keys.len(),
            hidden = listing.hidden_keys,
            "Listed AWS KMS keys"
        );
        Ok(listing)
    }

    /// Refuses Ed25519 keys: AWS KMS must be given the whole message to sign with one and takes at most 4096 bytes,
    /// which credentials such as Open Badges with embedded images exceed. Refuses labels that can't name an alias.
    fn check_spec(&self, spec: &KeySpec) -> Result<(), KeyRefusal> {
        if spec.alg == JwsAlgorithm::EdDSA {
            return Err(KeyRefusal::AlgorithmRefused(format!(
                "AWS KMS signs at most {MAX_RAW_MESSAGE} bytes with an Ed25519 key, too little for credentials such as \
                 Open Badges with embedded images; create an ES256 or ML-DSA key instead"
            )));
        }
        if let Some(label) = &spec.label {
            self.alias(label)?;
        }
        Ok(())
    }

    /// Returns the key's ARN, since a label's alias can later be pointed at another key. Under a deployment alias, the
    /// key is tagged with it.
    ///
    /// When AWS KMS fails to name the new key by its label, the key is kept if the label names it anyway (the
    /// response was lost) and deleted again if the label names no key or another key. When AWS KMS can't tell, the
    /// key is kept and the error names it.
    async fn create_key(&self, spec: KeySpec) -> Result<KeyId, KeyStoreError> {
        let key_spec = aws_key_spec(&spec)?;
        let label = match spec.label {
            Some(label) => Some(Label {
                alias: self.alias(&label).map_err(KeyStoreError::backend)?,
                name: label,
            }),
            None => None,
        };
        let tags = self
            .deployment_alias
            .iter()
            .map(|alias| Tag::builder().tag_key(DEPLOYMENT_ALIAS_TAG).tag_value(alias).build())
            .collect::<Result<Vec<_>, _>>()
            .map_err(KeyStoreError::backend)?;

        let client = self
            .bounded(async {
                if let Some(label) = &label {
                    if self.metadata(&KeyId::new(label.alias.as_str())).await?.is_some() {
                        return Err(KeyStoreError::AlreadyExists(KeyId::new(label.name.as_str())));
                    }
                }
                // Resolves the AWS configuration, which the SDK's own timeouts don't cover.
                Ok(self.client().await.clone())
            })
            .await?;

        // Creating the key and naming it are neither cut off by the deadline nor by the caller giving up, either of
        // which could leave the key behind unnamed. The SDK's own timeouts bound each request.
        let key = tokio::spawn(create_named_key(client, key_spec, tags, label))
            .await
            .unwrap_or_else(|error| std::panic::resume_unwind(error.into_panic()))?;

        self.algorithms
            .write()
            .expect("lock poisoned")
            .insert(key.as_str().to_string(), spec.alg);
        Ok(key)
    }

    async fn find_key(&self, label: &str) -> Result<Option<KeyId>, KeyStoreError> {
        // A label that can't be an alias names no key.
        let Ok(alias) = self.alias(label) else {
            return Ok(None);
        };
        self.bounded(async { Ok(self.metadata(&KeyId::new(alias)).await?.as_ref().map(arn)) })
            .await
    }
}

impl AwsKmsAmbientKeyProvider {
    /// Lists the IDs of every key in the account, following AWS's pagination.
    async fn list_key_ids(&self, client: &Client) -> Result<Vec<String>, ConnectionError> {
        let mut ids = Vec::new();
        let mut marker = None;
        loop {
            let page = self
                .within_deadline(async {
                    client
                        .list_keys()
                        .limit(LIST_PAGE_SIZE)
                        .set_marker(marker.take())
                        .send()
                        .await
                        .map_err(|error| ConnectionError(describe(&error)))
                })
                .await?;
            ids.extend(page.keys().iter().filter_map(|key| key.key_id().map(str::to_string)));
            match page.next_marker() {
                Some(next) if page.truncated() => marker = Some(next.to_string()),
                _ => return Ok(ids),
            }
        }
    }
}

/// What describing one listed key showed.
enum Described {
    Visible(ProviderKey),
    /// These credentials may not describe the key.
    Hidden,
    /// The key was deleted after it was listed.
    Gone,
    /// The key can't sign with an algorithm this provider supports.
    Unsupported,
}

async fn describe_key(client: &Client, id: String) -> Result<Described, ConnectionError> {
    match client.describe_key().key_id(&id).send().await {
        Ok(output) => Ok(output.key_metadata().map_or(Described::Gone, |metadata| {
            if signing_algorithm(metadata).is_none() {
                return Described::Unsupported;
            }
            Described::Visible(ProviderKey {
                id: metadata.key_id().to_string(),
                resource_name: metadata.arn().map(str::to_string),
                state: match metadata.key_state() {
                    Some(KeyState::Enabled) => ProviderKeyState::Enabled,
                    Some(KeyState::Disabled) => ProviderKeyState::Disabled,
                    Some(KeyState::PendingDeletion) => ProviderKeyState::PendingDeletion,
                    _ => ProviderKeyState::Unavailable,
                },
            })
        })),
        Err(error) if error.code() == Some("AccessDeniedException") => Ok(Described::Hidden),
        Err(error) if error.code() == Some("NotFoundException") => Ok(Described::Gone),
        Err(error) => Err(ConnectionError(describe(&error))),
    }
}

/// Describes why AWS could not be reached. AWS's own error code and message are clear enough to show as is; other
/// failures, such as missing credentials or network errors, need their full context to be understood.
fn describe<E, R>(error: &SdkError<E, R>) -> String
where
    E: ProvideErrorMetadata + std::error::Error + 'static,
    R: std::fmt::Debug,
{
    match error.as_service_error().map(|error| (error.code(), error.message())) {
        Some((Some(code), Some(message))) => format!("{code}: {message}"),
        Some((Some(code), None)) => code.to_string(),
        _ => {
            let mut causes = vec![error.to_string()];
            let mut source = std::error::Error::source(error);
            while let Some(cause) = source {
                causes.push(cause.to_string());
                source = cause.source();
            }
            causes.join(": ")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_sdk_kms::config::{Credentials, Region};
    use serde_json::json;
    use wiremock::{
        matchers::{body_partial_json, header, method},
        Mock, MockBuilder, MockServer, ResponseTemplate,
    };

    fn provider(endpoint: &str) -> AwsKmsAmbientKeyProvider {
        let config = KmsConfigBuilder::default()
            .behavior_version(BehaviorVersion::latest())
            .region(Region::new("eu-central-1"))
            .credentials_provider(Credentials::new("access-key", "secret-key", None, None, "test"))
            .endpoint_url(endpoint)
            .build();
        AwsKmsAmbientKeyProvider::with_client(Client::from_conf(config))
    }

    fn list_keys() -> MockBuilder {
        Mock::given(method("POST")).and(header("x-amz-target", "TrentService.ListKeys"))
    }

    fn describe_key(id: &str) -> MockBuilder {
        Mock::given(method("POST"))
            .and(header("x-amz-target", "TrentService.DescribeKey"))
            .and(body_partial_json(json!({ "KeyId": id })))
    }

    fn arn(id: &str) -> String {
        format!("arn:aws:kms:eu-central-1:123456789012:key/{id}")
    }

    fn described(id: &str, state: &str) -> ResponseTemplate {
        described_as(id, state, "SIGN_VERIFY", "ECC_NIST_P256")
    }

    fn described_as(id: &str, state: &str, usage: &str, spec: &str) -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_json(json!({
            "KeyMetadata": { "KeyId": id, "Arn": arn(id), "KeyState": state, "KeyUsage": usage, "KeySpec": spec }
        }))
    }

    fn aws_error(code: &str) -> ResponseTemplate {
        ResponseTemplate::new(400)
            .insert_header("x-amzn-ErrorType", code)
            .set_body_json(json!({ "__type": code, "message": format!("{code} for this key") }))
    }

    async fn account_with_keys(ids: &[&str]) -> MockServer {
        let server = MockServer::start().await;
        let keys: Vec<_> = ids.iter().map(|id| json!({ "KeyId": id, "KeyArn": arn(id) })).collect();
        list_keys()
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "Keys": keys, "Truncated": false })))
            .mount(&server)
            .await;
        server
    }

    fn deployment_alias_error(alias: &str) -> Option<String> {
        AwsKmsAmbientKeyProvider::new()
            .with_deployment_alias(alias)
            .err()
            .map(|error| error.to_string())
    }

    #[test]
    fn accepts_a_deployment_alias_of_letters_digits_underscores_and_hyphens() {
        assert_eq!(deployment_alias_error("Eridani_2-eu"), None);
    }

    #[test]
    fn refuses_a_deployment_alias_with_a_slash() {
        assert_eq!(
            deployment_alias_error("eridani/eu"),
            Some("`eridani/eu` can't be a deployment alias for AWS KMS: use letters, digits, `_` and `-`".to_string())
        );
    }

    #[test]
    fn refuses_the_deployment_alias_aws_reserves() {
        assert_eq!(
            deployment_alias_error("aws"),
            Some("`aws` can't be a deployment alias for AWS KMS: AWS reserves `alias/aws/`".to_string())
        );
    }

    #[test]
    fn refuses_a_deployment_alias_too_long_to_name_a_key_under() {
        // `alias/` and `/` around 249 characters make 256, leaving no room for a label.
        let alias = "a".repeat(249);

        assert!(deployment_alias_error(&alias).is_some());
    }

    #[tokio::test]
    async fn is_reachable_when_keys_can_be_listed() {
        let server = MockServer::start().await;
        list_keys()
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "Keys": [], "Truncated": false })))
            .mount(&server)
            .await;

        assert!(provider(&server.uri()).test_connection().await.is_ok());
    }

    #[tokio::test]
    async fn reports_why_the_provider_is_unreachable() {
        let server = MockServer::start().await;
        list_keys()
            .respond_with(aws_error("AccessDeniedException"))
            .mount(&server)
            .await;

        let error = provider(&server.uri()).test_connection().await.unwrap_err();

        assert_eq!(
            error.to_string(),
            "AccessDeniedException: AccessDeniedException for this key"
        );
    }

    #[tokio::test]
    async fn lists_keys_across_pages() {
        let server = MockServer::start().await;
        list_keys()
            .and(body_partial_json(json!({ "Marker": "page-2" })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "Keys": [{ "KeyId": "key-2", "KeyArn": arn("key-2") }],
                "Truncated": false
            })))
            .mount(&server)
            .await;
        list_keys()
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "Keys": [{ "KeyId": "key-1", "KeyArn": arn("key-1") }],
                "Truncated": true,
                "NextMarker": "page-2"
            })))
            .mount(&server)
            .await;
        for id in ["key-1", "key-2"] {
            describe_key(id)
                .respond_with(described(id, "Enabled"))
                .mount(&server)
                .await;
        }

        let ids: Vec<_> = provider(&server.uri())
            .list_keys()
            .await
            .unwrap()
            .keys
            .into_iter()
            .map(|key| key.id)
            .collect();

        assert_eq!(ids, ["key-1", "key-2"]);
    }

    #[tokio::test]
    async fn leaves_out_keys_these_credentials_may_not_describe() {
        let server = account_with_keys(&["mine", "other-tenant", "deleted"]).await;
        describe_key("mine")
            .respond_with(described("mine", "Enabled"))
            .mount(&server)
            .await;
        describe_key("other-tenant")
            .respond_with(aws_error("AccessDeniedException"))
            .mount(&server)
            .await;
        describe_key("deleted")
            .respond_with(aws_error("NotFoundException"))
            .mount(&server)
            .await;

        let listing = provider(&server.uri()).list_keys().await.unwrap();

        assert_eq!(
            listing,
            ProviderKeys {
                keys: vec![ProviderKey {
                    id: "mine".to_string(),
                    resource_name: Some(arn("mine")),
                    state: ProviderKeyState::Enabled,
                }],
                hidden_keys: 1,
            }
        );
    }

    #[tokio::test]
    async fn leaves_out_keys_this_provider_cannot_sign_with() {
        let server = account_with_keys(&["p-256", "ed25519", "encryption", "rsa"]).await;
        for (id, usage, spec) in [
            ("p-256", "SIGN_VERIFY", "ECC_NIST_P256"),
            ("ed25519", "SIGN_VERIFY", "ECC_NIST_EDWARDS25519"),
            ("encryption", "ENCRYPT_DECRYPT", "SYMMETRIC_DEFAULT"),
            ("rsa", "SIGN_VERIFY", "RSA_2048"),
        ] {
            describe_key(id)
                .respond_with(described_as(id, "Enabled", usage, spec))
                .mount(&server)
                .await;
        }

        let listing = provider(&server.uri()).list_keys().await.unwrap();

        let ids: Vec<_> = listing.keys.iter().map(|key| key.id.as_str()).collect();
        assert_eq!(ids, ["p-256", "ed25519"]);
        assert_eq!(listing.hidden_keys, 0);
    }

    #[tokio::test]
    async fn ml_dsa_keys_are_listed() {
        let server = account_with_keys(&["ml-dsa-44", "ml-dsa-65", "ml-dsa-87"]).await;
        for (id, spec) in [
            ("ml-dsa-44", "ML_DSA_44"),
            ("ml-dsa-65", "ML_DSA_65"),
            ("ml-dsa-87", "ML_DSA_87"),
        ] {
            describe_key(id)
                .respond_with(described_as(id, "Enabled", "SIGN_VERIFY", spec))
                .mount(&server)
                .await;
        }

        let listing = provider(&server.uri()).list_keys().await.unwrap();

        let ids: Vec<_> = listing.keys.iter().map(|key| key.id.as_str()).collect();
        assert_eq!(ids, ["ml-dsa-44", "ml-dsa-65", "ml-dsa-87"]);
    }

    #[tokio::test]
    async fn fails_the_listing_instead_of_hiding_a_key_on_other_errors() {
        let server = account_with_keys(&["mine", "broken"]).await;
        describe_key("mine")
            .respond_with(described("mine", "Enabled"))
            .mount(&server)
            .await;
        describe_key("broken")
            .respond_with(aws_error("InvalidArnException"))
            .mount(&server)
            .await;

        let error = provider(&server.uri()).list_keys().await.unwrap_err();

        assert_eq!(
            error.to_string(),
            "InvalidArnException: InvalidArnException for this key"
        );
    }

    #[tokio::test]
    async fn reports_whether_each_key_can_be_used() {
        let server = account_with_keys(&["enabled", "disabled", "deleting", "creating"]).await;
        for (id, aws_state) in [
            ("enabled", "Enabled"),
            ("disabled", "Disabled"),
            ("deleting", "PendingDeletion"),
            ("creating", "Creating"),
        ] {
            describe_key(id)
                .respond_with(described(id, aws_state))
                .mount(&server)
                .await;
        }

        let keys = provider(&server.uri()).list_keys().await.unwrap().keys;

        let states: Vec<_> = keys.iter().map(|key| (key.id.as_str(), key.state)).collect();
        assert_eq!(
            states,
            [
                ("enabled", ProviderKeyState::Enabled),
                ("disabled", ProviderKeyState::Disabled),
                ("deleting", ProviderKeyState::PendingDeletion),
                ("creating", ProviderKeyState::Unavailable),
            ]
        );
    }

    #[tokio::test]
    async fn gives_up_when_aws_does_not_respond_in_time() {
        let server = MockServer::start().await;
        list_keys()
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(5)))
            .mount(&server)
            .await;
        let provider = provider(&server.uri()).with_deadline(Duration::from_millis(200));

        let error = provider.test_connection().await.unwrap_err();

        assert_eq!(error.to_string(), "AWS KMS did not respond within 0.2 seconds");
    }

    #[tokio::test]
    async fn keeps_listing_past_the_deadline_while_each_request_answers_in_time() {
        let server = MockServer::start().await;
        list_keys()
            .and(body_partial_json(json!({ "Marker": "page-2" })))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({ "Keys": [], "Truncated": false }))
                    .set_delay(Duration::from_millis(150)),
            )
            .mount(&server)
            .await;
        list_keys()
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({ "Keys": [], "Truncated": true, "NextMarker": "page-2" }))
                    .set_delay(Duration::from_millis(150)),
            )
            .mount(&server)
            .await;
        let provider = provider(&server.uri()).with_deadline(Duration::from_millis(250));

        let result = provider.list_keys().await;

        assert!(result.is_ok(), "{result:?}");
    }

    #[tokio::test]
    async fn reports_an_unreachable_endpoint_without_retrying() {
        let server = MockServer::start().await;
        list_keys()
            .respond_with(ResponseTemplate::new(503))
            .mount(&server)
            .await;

        let result = provider(&server.uri()).test_connection().await;

        assert!(result.is_err());
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }
}
