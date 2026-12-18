//! The Credential Issuer Metadata as it is advertised at the moment it is read.

use agent_shared::algorithm_policies::{
    advertised_algorithms, credential_signing_algorithms, policies_decide, PoliciesUnavailable,
};
use oid4vci::credential_issuer::credential_configurations_supported::AlgIdentifier;
use oid4vci::credential_issuer::credential_issuer_metadata::CredentialIssuerMetadata;
use oid4vci::proof::{KeyProofMetadata, ProofType};
use std::collections::HashMap;

/// `metadata` with the algorithms in force now, when policies decide them; otherwise `metadata` as it is stored.
///
/// The stored metadata holds the algorithms of the configuration. When policies decide, each credential
/// configuration advertises the algorithms its credentials are signed with now, those of the Signature Policy entry
/// in force for its template, and never the ones of an upcoming entry. A credential configuration is identified by
/// its template; one without a template follows the Default Signature Policy. Proofs of possession are accepted in
/// the algorithms the Default Verification Policy accepts now.
///
/// # Errors
///
/// Fails when the policies can't be read: nothing is advertised on a guess.
pub async fn advertised_now(
    mut metadata: CredentialIssuerMetadata,
) -> Result<CredentialIssuerMetadata, PoliciesUnavailable> {
    if !policies_decide() {
        return Ok(metadata);
    }

    let proof_signing_alg_values_supported: Vec<AlgIdentifier> = advertised_algorithms()
        .await?
        .into_iter()
        .filter_map(|algorithm| {
            serde_json::to_value(algorithm)
                .ok()
                .and_then(|name| name.as_str().map(|name| AlgIdentifier::String(name.to_string())))
        })
        .collect();

    for (credential_configuration_id, credential_configuration) in &mut metadata.credential_configurations_supported {
        credential_configuration.credential_signing_alg_values_supported =
            credential_signing_algorithms(Some(credential_configuration_id))
                .await
                .map_err(|error| PoliciesUnavailable(error.to_string()))?
                .into_iter()
                .map(|algorithm| AlgIdentifier::String(algorithm.to_string()))
                .collect();
        credential_configuration.proof_types_supported = HashMap::from_iter([(
            ProofType::Jwt,
            KeyProofMetadata {
                proof_signing_alg_values_supported: proof_signing_alg_values_supported.clone(),
            },
        )]);
    }

    Ok(metadata)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credential::aggregate::test_utils::{
        DC_SD_JWT_CREDENTIAL_CONFIGURATION, VC2_SD_JWT_CREDENTIAL_CONFIGURATION,
    };
    use agent_shared::algorithm_policies::test_utils::{with_policies, FixedPolicies};
    use identity_kit::jose::JwsAlgorithm::{EdDSA, MlDsa65, ES256};

    fn metadata() -> CredentialIssuerMetadata {
        CredentialIssuerMetadata {
            credential_configurations_supported: HashMap::from_iter([
                ("diploma".to_string(), VC2_SD_JWT_CREDENTIAL_CONFIGURATION.clone()),
                ("badge".to_string(), DC_SD_JWT_CREDENTIAL_CONFIGURATION.clone()),
            ]),
            ..CredentialIssuerMetadata::default()
        }
    }

    fn names(algorithms: &[AlgIdentifier]) -> Vec<String> {
        algorithms
            .iter()
            .map(|algorithm| match algorithm {
                AlgIdentifier::String(name) => name.clone(),
                other => panic!("unexpected algorithm identifier {other:?}"),
            })
            .collect()
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn the_stored_metadata_is_advertised_without_policies() {
        assert_eq!(advertised_now(metadata()).await.unwrap(), metadata());
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn each_configuration_advertises_the_algorithms_in_force_for_its_template() {
        let policies =
            FixedPolicies::new(&[ES256], &[ES256, EdDSA, MlDsa65]).with_template("diploma", &[ES256, MlDsa65]);

        let advertised = with_policies(policies, advertised_now(metadata())).await.unwrap();

        let diploma = &advertised.credential_configurations_supported["diploma"];
        let badge = &advertised.credential_configurations_supported["badge"];
        assert_eq!(
            names(&diploma.credential_signing_alg_values_supported),
            ["ES256", "ML-DSA-65"]
        );
        assert_eq!(names(&badge.credential_signing_alg_values_supported), ["ES256"]);
        // Proofs of possession: the accepted algorithms the OpenID libraries know.
        assert_eq!(
            names(&diploma.proof_types_supported[&ProofType::Jwt].proof_signing_alg_values_supported),
            ["ES256", "EdDSA"]
        );
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn nothing_is_advertised_when_the_policies_cannot_be_read() {
        let policies = FixedPolicies {
            unavailable: true,
            ..FixedPolicies::default()
        };

        assert!(with_policies(policies, advertised_now(metadata())).await.is_err());
    }
}
