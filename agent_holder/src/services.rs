use agent_secret_manager::{service::Service, subject::Subject};
use agent_shared::algorithm_policies::{advertised_algorithms, policies_decide, PoliciesUnavailable};
use agent_shared::config::{
    get_all_enabled_did_methods, get_all_enabled_signing_algorithms_supported, get_preferred_did_method,
};
use oid4vc_core::SubjectSyntaxType;
use oid4vci::Wallet;
use std::sync::Arc;

/// Holder services. This struct is used to sign credentials and validate credential requests.
pub struct HolderServices {
    pub holder: Arc<Subject>,
    pub wallet: Wallet,
}

impl HolderServices {
    /// The wallet with the algorithms it signs key proofs with now: while policies decide, the algorithms of the
    /// entry of the Default Verification Policy in force, instead of the enabled signing algorithms the wallet was
    /// created with.
    ///
    /// # Errors
    ///
    /// Fails when the policies can't be read.
    pub async fn wallet_now(&self) -> Result<Wallet, PoliciesUnavailable> {
        let proof_signing_alg_values_supported = if policies_decide() {
            advertised_algorithms().await?
        } else {
            self.wallet.proof_signing_alg_values_supported.clone()
        };

        Ok(Wallet {
            subject: self.wallet.subject.clone(),
            supported_subject_syntax_types: self.wallet.supported_subject_syntax_types.clone(),
            client: self.wallet.client.clone(),
            proof_signing_alg_values_supported,
        })
    }
}

#[async_trait::async_trait]
impl Service for HolderServices {
    fn new(holder: Arc<Subject>) -> Self {
        let signing_algorithms_supported = get_all_enabled_signing_algorithms_supported();

        let mut enabled_did_methods = get_all_enabled_did_methods();
        let preferred_did_method = get_preferred_did_method();
        enabled_did_methods.sort_by(|a, b| {
            if *a == preferred_did_method {
                std::cmp::Ordering::Less
            } else if *b == preferred_did_method {
                std::cmp::Ordering::Greater
            } else {
                std::cmp::Ordering::Equal
            }
        });

        let supported_subject_syntax_types: Vec<SubjectSyntaxType> =
            enabled_did_methods.into_iter().map(Into::into).collect();

        let wallet = Wallet::new(
            holder.clone(),
            supported_subject_syntax_types,
            signing_algorithms_supported,
        )
        // TODO: make `Wallet::new` return `Wallet` instead of `Result<Self, _>`
        .expect("Failed to create wallet");

        Self { holder, wallet }
    }

    /// Holder services whose wallet reaches the issuers of tests, which run on 127.0.0.1 over plain `http`: the
    /// default client of the wallet refuses both.
    #[cfg(feature = "test_utils")]
    async fn default() -> Arc<Self> {
        let Self { holder, wallet } = Self::new(Arc::new(Subject::test_subject().await));
        Arc::new(Self {
            holder,
            wallet: wallet.with_http_client(reqwest_0_13::Client::new()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_shared::policy_verification::test_utils::{PoliciesGuard, UnavailablePolicies};
    use identity_kit::jose::JwsAlgorithm;
    use jsonwebtoken::Algorithm;

    #[tokio::test]
    #[serial_test::serial]
    async fn wallet_signs_key_proofs_with_the_algorithms_of_the_entry_in_force() {
        let services = HolderServices::default().await;
        let enabled = services.wallet.proof_signing_alg_values_supported.clone();
        assert_eq!(
            services.wallet_now().await.unwrap().proof_signing_alg_values_supported,
            enabled
        );

        {
            let _policies =
                PoliciesGuard::accepting(&[JwsAlgorithm::MlDsa65, JwsAlgorithm::EdDSA, JwsAlgorithm::ES256]);
            assert_eq!(
                services.wallet_now().await.unwrap().proof_signing_alg_values_supported,
                [Algorithm::EdDSA, Algorithm::ES256]
            );
        }
        {
            let _policies = PoliciesGuard::accepting(&[JwsAlgorithm::ES256]);
            assert_eq!(
                services.wallet_now().await.unwrap().proof_signing_alg_values_supported,
                [Algorithm::ES256]
            );
        }

        assert_eq!(
            services.wallet_now().await.unwrap().proof_signing_alg_values_supported,
            enabled
        );
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn wallet_fails_when_the_policies_cannot_be_read() {
        let services = HolderServices::default().await;
        let _policies = PoliciesGuard::install(Arc::new(UnavailablePolicies));

        let error = services.wallet_now().await.unwrap_err();

        assert_eq!(
            error.to_string(),
            "The policies can't be read: the store is unreachable"
        );
    }
}
