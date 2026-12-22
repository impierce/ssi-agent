//! Which keys and algorithms sign and which algorithms are accepted, for the code that signs and verifies.
//!
//! Without the `kms` feature flag, the configuration decides (`signing_algorithms_supported`). With it, Signature
//! Policies decide which keys sign the credentials of templates, the Default Verification Policy decides which algorithms
//! are accepted when verifying, and everything else is signed with [`PROTOCOL_SIGNING_ALGORITHM`]. The functions of
//! this module answer for either case, so their callers don't tell the two apart.

use crate::config::{config, get_all_enabled_signing_algorithms_supported, get_preferred_signing_algorithm};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use identity_kit::jose::JwsAlgorithm;
use std::sync::{Arc, LazyLock, RwLock};
use thiserror::Error;

/// Tells the time. Policies resolve the entry of a Schedule in force from it, so tests pass their own.
pub type Clock = Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>;

/// The clock of the system.
#[must_use]
pub fn system_clock() -> Clock {
    Arc::new(Utc::now)
}

/// Signs everything that is not a credential of a template when policies decide: authorization requests, access
/// tokens, status list tokens and domain linkage credentials. Their protocols need compact JWS, and their signatures
/// are short-lived or must stay readable by today's verifiers.
pub const PROTOCOL_SIGNING_ALGORITHM: JwsAlgorithm = JwsAlgorithm::ES256;

/// The algorithms a policy can name, in the order a Schedule entry lists them: a subset of
/// [`CREDENTIAL_SIGNING_ALGORITHMS`](crate::signing_algorithms::CREDENTIAL_SIGNING_ALGORITHMS). The JOSE name and the
/// `AKP` key of ML-DSA-65 are those of RFC 9964.
pub const POLICY_ALGORITHMS: [JwsAlgorithm; 3] = [JwsAlgorithm::ES256, JwsAlgorithm::EdDSA, JwsAlgorithm::MlDsa65];

/// The algorithms of the first entry of the Default Signature Policy, which names the issuer key configured for
/// each.
pub const DEFAULT_SIGNATURE_POLICY_SEED: [JwsAlgorithm; 1] = [JwsAlgorithm::ES256];

/// The algorithms of the first entry of the Default Verification Policy.
pub const DEFAULT_VERIFICATION_POLICY_SEED: [JwsAlgorithm; 2] = [JwsAlgorithm::ES256, JwsAlgorithm::EdDSA];

/// The algorithms `did:key` and `did:jwk` documents are created for when policies decide.
pub const ISSUER_DOCUMENT_ALGORITHMS: [jsonwebtoken::Algorithm; 2] =
    [jsonwebtoken::Algorithm::ES256, jsonwebtoken::Algorithm::EdDSA];

/// The policies could not be read, so nothing is signed or accepted on their behalf.
#[derive(Debug, Error)]
#[error("The policies can't be read: {0}")]
pub struct PoliciesUnavailable(pub String);

/// How the key of a credential signature signs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SigningKeyMethod {
    /// As the issuer key configured for its algorithm.
    Configured,
    /// As this verification method of the issuer's DID document, which only this key signs for.
    Published(String),
    /// Not at all, for this reason. Nothing signs in its place.
    Unusable(String),
}

/// A key a credential is signed with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialSigningKey {
    /// The key as a Signature Policy names it. `None` when no policy decides.
    pub key_id: Option<String>,
    pub algorithm: JwsAlgorithm,
    pub method: SigningKeyMethod,
}

impl CredentialSigningKey {
    /// The issuer key configured for `algorithm`.
    #[must_use]
    pub fn configured(algorithm: JwsAlgorithm) -> Self {
        Self {
            key_id: None,
            algorithm,
            method: SigningKeyMethod::Configured,
        }
    }
}

/// The policies of this instance, resolved for the current time.
#[async_trait]
pub trait AlgorithmPolicies: Send + Sync {
    /// The keys credentials of `template_id` are signed with now: one, or two of different algorithms for Dual
    /// Signing. Without a template, those of the Default Signature Policy. Unless told otherwise, the issuer keys
    /// configured for [`credential_signing_algorithms`](Self::credential_signing_algorithms).
    ///
    /// # Errors
    ///
    /// Fails when the policies can't be read.
    async fn credential_signing_keys(
        &self,
        template_id: Option<&str>,
    ) -> Result<Vec<CredentialSigningKey>, PoliciesUnavailable> {
        Ok(self
            .credential_signing_algorithms(template_id)
            .await?
            .into_iter()
            .map(CredentialSigningKey::configured)
            .collect())
    }

    /// The algorithms credentials of `template_id` are signed with now: one, or two for Dual Signing. Without a
    /// template, those of the Default Signature Policy.
    ///
    /// # Errors
    ///
    /// Fails when the policies can't be read.
    async fn credential_signing_algorithms(
        &self,
        template_id: Option<&str>,
    ) -> Result<Vec<JwsAlgorithm>, PoliciesUnavailable>;

    /// The algorithms accepted now for the issuer's signature of a credential and the holder's signature of a
    /// presentation.
    ///
    /// # Errors
    ///
    /// Fails when the policies can't be read.
    async fn accepted_algorithms(&self) -> Result<Vec<JwsAlgorithm>, PoliciesUnavailable>;
}

static POLICIES: LazyLock<RwLock<Option<Arc<dyn AlgorithmPolicies>>>> = LazyLock::new(|| RwLock::new(None));

/// Makes `policies` the ones this process signs and verifies by, when the `kms` feature flag is enabled.
pub fn install_algorithm_policies(policies: Arc<dyn AlgorithmPolicies>) {
    *POLICIES.write().expect("policies lock poisoned") = Some(policies);
}

/// Forgets the installed policies.
pub fn remove_algorithm_policies() {
    *POLICIES.write().expect("policies lock poisoned") = None;
}

fn installed() -> Option<Arc<dyn AlgorithmPolicies>> {
    POLICIES.read().expect("policies lock poisoned").clone()
}

/// Whether policies decide instead of `signing_algorithms_supported`: the `kms` feature flag is enabled.
#[must_use]
pub fn policies_decide() -> bool {
    config().feature.kms
}

/// Why the algorithms a credential is signed with are unknown.
#[derive(Debug, Error)]
pub enum CredentialSigningAlgorithmsError {
    #[error(transparent)]
    Unavailable(#[from] PoliciesUnavailable),
    /// The configured preferred signing algorithm is one `UniCore` can't sign credentials with, such as HS256.
    #[error("The preferred signing algorithm {0:?} can't sign credentials")]
    UnsupportedPreferred(jsonwebtoken::Algorithm),
}

/// The algorithms credentials of `template_id` are signed with now.
///
/// When policies decide, those of the Signature Policy entry in force for the template; before any policy is
/// installed, [`DEFAULT_SIGNATURE_POLICY_SEED`]. Otherwise the configured preferred signing algorithm.
///
/// # Errors
///
/// Fails when the policies can't be read, or the preferred signing algorithm can't sign credentials.
pub async fn credential_signing_algorithms(
    template_id: Option<&str>,
) -> Result<Vec<JwsAlgorithm>, CredentialSigningAlgorithmsError> {
    if !policies_decide() {
        let preferred = get_preferred_signing_algorithm();
        let algorithm = JwsAlgorithm::try_from(preferred)
            .map_err(|_| CredentialSigningAlgorithmsError::UnsupportedPreferred(preferred))?;
        return Ok(vec![algorithm]);
    }

    match installed() {
        Some(policies) => Ok(policies.credential_signing_algorithms(template_id).await?),
        None => Ok(DEFAULT_SIGNATURE_POLICY_SEED.to_vec()),
    }
}

/// The keys credentials of `template_id` are signed with now.
///
/// When policies decide, those of the Signature Policy entry in force for the template; before any policy is
/// installed, the issuer keys configured for [`DEFAULT_SIGNATURE_POLICY_SEED`]. Otherwise the issuer key configured
/// for the preferred signing algorithm.
///
/// # Errors
///
/// Fails when the policies can't be read, or the preferred signing algorithm can't sign credentials.
pub async fn credential_signing_keys(
    template_id: Option<&str>,
) -> Result<Vec<CredentialSigningKey>, CredentialSigningAlgorithmsError> {
    match installed().filter(|_| policies_decide()) {
        Some(policies) => Ok(policies.credential_signing_keys(template_id).await?),
        None => Ok(credential_signing_algorithms(template_id)
            .await?
            .into_iter()
            .map(CredentialSigningKey::configured)
            .collect()),
    }
}

/// The algorithms accepted now when verifying the issuer's signature of a credential or the holder's signature of a
/// presentation. `None` when no policy restricts them: the `kms` feature flag is disabled.
///
/// # Errors
///
/// Fails when the policies can't be read.
pub async fn accepted_algorithms() -> Result<Option<Vec<JwsAlgorithm>>, PoliciesUnavailable> {
    if !policies_decide() {
        return Ok(None);
    }

    match installed() {
        Some(policies) => Ok(Some(policies.accepted_algorithms().await?)),
        None => Ok(Some(DEFAULT_VERIFICATION_POLICY_SEED.to_vec())),
    }
}

/// The algorithms advertised to wallets and issuers as accepted, as the OpenID libraries name them: the accepted
/// algorithms those libraries know when policies decide, otherwise the enabled signing algorithms.
///
/// # Errors
///
/// Fails when the policies can't be read.
pub async fn advertised_algorithms() -> Result<Vec<jsonwebtoken::Algorithm>, PoliciesUnavailable> {
    match accepted_algorithms().await? {
        Some(accepted) => Ok(accepted
            .into_iter()
            .filter_map(|algorithm| jsonwebtoken::Algorithm::try_from(algorithm).ok())
            .collect()),
        None => Ok(get_all_enabled_signing_algorithms_supported()),
    }
}

/// The algorithm that signs everything that is not a credential of a template: [`PROTOCOL_SIGNING_ALGORITHM`] when
/// policies decide, otherwise the configured preferred signing algorithm.
#[must_use]
pub fn protocol_signing_algorithm() -> jsonwebtoken::Algorithm {
    if policies_decide() {
        jsonwebtoken::Algorithm::try_from(PROTOCOL_SIGNING_ALGORITHM).expect("ES256 is a `jsonwebtoken` algorithm")
    } else {
        get_preferred_signing_algorithm()
    }
}

/// The algorithms `did:key` and `did:jwk` documents are created for, and whose configured issuer keys become
/// verification methods: [`ISSUER_DOCUMENT_ALGORITHMS`] when policies decide, otherwise the enabled signing
/// algorithms.
#[must_use]
pub fn issuer_document_algorithms() -> Vec<jsonwebtoken::Algorithm> {
    if policies_decide() {
        ISSUER_DOCUMENT_ALGORITHMS.to_vec()
    } else {
        get_all_enabled_signing_algorithms_supported()
    }
}

/// Fixed policies for tests of the code that signs and verifies.
#[cfg(feature = "test_utils")]
pub mod test_utils {
    use super::{
        async_trait, install_algorithm_policies, remove_algorithm_policies, AlgorithmPolicies, Arc,
        CredentialSigningKey, JwsAlgorithm, PoliciesUnavailable,
    };
    use crate::config::set_config;
    use std::collections::HashMap;
    use std::future::Future;

    /// Policies that don't change: what signs per template, what signs for every other template, and what is
    /// accepted. With `unavailable`, they can't be read.
    #[derive(Debug, Clone, Default)]
    pub struct FixedPolicies {
        pub by_template: HashMap<String, Vec<JwsAlgorithm>>,
        /// The keys that sign per template, where they aren't the configured issuer keys of its algorithms.
        pub keys_by_template: HashMap<String, Vec<CredentialSigningKey>>,
        pub default: Vec<JwsAlgorithm>,
        pub accepted: Vec<JwsAlgorithm>,
        pub unavailable: bool,
    }

    impl FixedPolicies {
        /// Policies that sign every credential with `default` and accept `accepted`.
        #[must_use]
        pub fn new(default: &[JwsAlgorithm], accepted: &[JwsAlgorithm]) -> Self {
            Self {
                default: default.to_vec(),
                accepted: accepted.to_vec(),
                ..Self::default()
            }
        }

        /// These policies, with the credentials of `template_id` signed with `algorithms`.
        #[must_use]
        pub fn with_template(mut self, template_id: &str, algorithms: &[JwsAlgorithm]) -> Self {
            self.by_template.insert(template_id.to_string(), algorithms.to_vec());
            self
        }

        /// These policies, with the credentials of `template_id` signed with `keys`.
        #[must_use]
        pub fn with_template_keys(mut self, template_id: &str, keys: &[CredentialSigningKey]) -> Self {
            let algorithms: Vec<JwsAlgorithm> = keys.iter().map(|key| key.algorithm).collect();
            self.keys_by_template.insert(template_id.to_string(), keys.to_vec());
            self.with_template(template_id, &algorithms)
        }

        fn checked(&self) -> Result<(), PoliciesUnavailable> {
            if self.unavailable {
                return Err(PoliciesUnavailable("the policies are not seeded".to_string()));
            }
            Ok(())
        }
    }

    #[async_trait]
    impl AlgorithmPolicies for FixedPolicies {
        async fn credential_signing_keys(
            &self,
            template_id: Option<&str>,
        ) -> Result<Vec<CredentialSigningKey>, PoliciesUnavailable> {
            if let Some(keys) = template_id.and_then(|template_id| self.keys_by_template.get(template_id)) {
                self.checked()?;
                return Ok(keys.clone());
            }
            Ok(self
                .credential_signing_algorithms(template_id)
                .await?
                .into_iter()
                .map(CredentialSigningKey::configured)
                .collect())
        }

        async fn credential_signing_algorithms(
            &self,
            template_id: Option<&str>,
        ) -> Result<Vec<JwsAlgorithm>, PoliciesUnavailable> {
            self.checked()?;
            Ok(template_id
                .and_then(|template_id| self.by_template.get(template_id))
                .unwrap_or(&self.default)
                .clone())
        }

        async fn accepted_algorithms(&self) -> Result<Vec<JwsAlgorithm>, PoliciesUnavailable> {
            self.checked()?;
            Ok(self.accepted.clone())
        }
    }

    /// Runs `test` with the `kms` feature flag enabled and `policies` installed, then restores the flag and removes
    /// the policies. Both are global: mark the test `#[serial_test::serial]`.
    pub async fn with_policies<F: Future>(policies: FixedPolicies, test: F) -> F::Output {
        let before = std::mem::replace(&mut set_config().feature.kms, true);
        install_algorithm_policies(Arc::new(policies));

        let output = test.await;

        remove_algorithm_policies();
        set_config().feature.kms = before;
        output
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::set_config;
    use serial_test::serial;

    struct Fixed;

    #[async_trait]
    impl AlgorithmPolicies for Fixed {
        async fn credential_signing_algorithms(
            &self,
            template_id: Option<&str>,
        ) -> Result<Vec<JwsAlgorithm>, PoliciesUnavailable> {
            Ok(match template_id {
                Some("dual") => vec![JwsAlgorithm::ES256, JwsAlgorithm::MlDsa65],
                _ => vec![JwsAlgorithm::ES256],
            })
        }

        async fn accepted_algorithms(&self) -> Result<Vec<JwsAlgorithm>, PoliciesUnavailable> {
            Ok(vec![JwsAlgorithm::ES256, JwsAlgorithm::MlDsa65])
        }
    }

    /// Runs `test` with the `kms` feature flag set to `enabled` and `policies` installed, and restores both.
    async fn with_policies<F: std::future::Future<Output = ()>>(
        enabled: bool,
        policies: Option<Arc<dyn AlgorithmPolicies>>,
        test: F,
    ) {
        let before = std::mem::replace(&mut set_config().feature.kms, enabled);
        match policies {
            Some(policies) => install_algorithm_policies(policies),
            None => remove_algorithm_policies(),
        }

        test.await;

        remove_algorithm_policies();
        set_config().feature.kms = before;
    }

    #[tokio::test]
    #[serial]
    async fn the_configuration_decides_without_the_feature_flag() {
        with_policies(false, Some(Arc::new(Fixed)), async {
            let preferred = JwsAlgorithm::try_from(get_preferred_signing_algorithm()).unwrap();

            assert_eq!(credential_signing_algorithms(Some("dual")).await.unwrap(), [preferred]);
            assert!(accepted_algorithms().await.unwrap().is_none());
            assert_eq!(
                advertised_algorithms().await.unwrap(),
                get_all_enabled_signing_algorithms_supported()
            );
            assert_eq!(protocol_signing_algorithm(), get_preferred_signing_algorithm());
            assert_eq!(
                issuer_document_algorithms(),
                get_all_enabled_signing_algorithms_supported()
            );
        })
        .await;
    }

    #[tokio::test]
    #[serial]
    async fn the_policies_decide_with_the_feature_flag() {
        with_policies(true, Some(Arc::new(Fixed)), async {
            assert_eq!(
                credential_signing_algorithms(Some("dual")).await.unwrap(),
                [JwsAlgorithm::ES256, JwsAlgorithm::MlDsa65]
            );
            assert_eq!(
                credential_signing_algorithms(None).await.unwrap(),
                [JwsAlgorithm::ES256]
            );
            assert_eq!(
                accepted_algorithms().await.unwrap().unwrap(),
                [JwsAlgorithm::ES256, JwsAlgorithm::MlDsa65]
            );
            // ML-DSA has no name in the OpenID libraries, so it is accepted but not advertised.
            assert_eq!(advertised_algorithms().await.unwrap(), [jsonwebtoken::Algorithm::ES256]);
            assert_eq!(protocol_signing_algorithm(), jsonwebtoken::Algorithm::ES256);
            assert_eq!(issuer_document_algorithms(), ISSUER_DOCUMENT_ALGORITHMS);
        })
        .await;
    }

    #[tokio::test]
    #[serial]
    async fn the_seeds_decide_before_policies_are_installed() {
        with_policies(true, None, async {
            assert_eq!(
                credential_signing_algorithms(Some("template")).await.unwrap(),
                DEFAULT_SIGNATURE_POLICY_SEED
            );
            assert_eq!(
                accepted_algorithms().await.unwrap().unwrap(),
                DEFAULT_VERIFICATION_POLICY_SEED
            );
        })
        .await;
    }
}
