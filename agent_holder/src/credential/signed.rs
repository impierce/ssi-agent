use agent_shared::{
    algorithm_policies::{accepted_algorithms, PoliciesUnavailable},
    policy_verification::PolicyVerification,
    sd_jwt_json::SdJwtJson,
};
use identity_kit::{
    jose::{DefaultVerifier, JwsVerifier},
    sd_jwt_vc::{SdJwt, SdJwtCredentialV2, SdJwtCredentialValidator, SdJwtValidationOptions},
    vc::{
        validation::{KeyResolver, StatusPolicy},
        Jwt,
    },
};
use serde::{Deserialize, Serialize};
use std::{fmt, str::FromStr};
use thiserror::Error;

/// A credential in the compact serialization an issuer sent it in: a JWT or an SD-JWT.
// It serializes as that string, so events that stored a credential as a plain string read
// unchanged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(untagged)]
pub enum SignedCredential {
    Jwt(Jwt),
    SdJwt(SdJwt),
}

#[derive(Error, Debug)]
#[error("Credential is neither a JWT nor an SD-JWT")]
pub struct UnsupportedCredentialFormat;

impl FromStr for SignedCredential {
    type Err = UnsupportedCredentialFormat;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if let Ok(jwt) = s.parse() {
            return Ok(Self::Jwt(jwt));
        }
        s.parse().map(Self::SdJwt).map_err(|_| UnsupportedCredentialFormat)
    }
}

impl fmt::Display for SignedCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Jwt(jwt) => jwt.fmt(f),
            Self::SdJwt(sd_jwt) => sd_jwt.fmt(f),
        }
    }
}

impl From<Jwt> for SignedCredential {
    fn from(jwt: Jwt) -> Self {
        Self::Jwt(jwt)
    }
}

/// Why an SD-JWT credential is not one the holder keeps.
#[derive(Error, Debug)]
pub enum SdJwtCredentialError {
    /// Not a VCDM 2.0 credential secured with SD-JWT (`vc+sd-jwt`), e.g. an SD-JWT VC (`dc+sd-jwt`).
    #[error("not a `vc+sd-jwt` credential: {0}")]
    UnsupportedFormat(String),
    /// The issuer signature or the validity period does not hold.
    #[error("{0}")]
    Invalid(String),
    /// The Default Verification Policy can't be read, so no signature can be held to it.
    #[error(transparent)]
    PoliciesUnavailable(#[from] PoliciesUnavailable),
}

/// Verifies `sd_jwt` as a VCDM 2.0 credential secured with SD-JWT (`vc+sd-jwt`): the signature of the issuer it
/// names and its validity period, with the disclosures it carries applied. Status is not checked here.
///
/// While the Default Verification Policy decides, the issuer signature must be in an algorithm it accepts now.
pub async fn verify_sd_jwt_credential(
    sd_jwt: &SdJwt,
    resolver: &(impl KeyResolver + ?Sized),
) -> Result<SdJwtCredentialV2, SdJwtCredentialError> {
    match accepted_algorithms().await? {
        Some(accepted) => verify_by_policy(PolicyVerification::new(accepted), &sd_jwt.to_string(), resolver).await,
        None => validate(vc_sd_jwt(sd_jwt.clone())?, resolver, DefaultVerifier).await,
    }
}

/// Verifies `credential` as [`verify_sd_jwt_credential`] does, in the serialization an issuer sent it in: compact,
/// or JWS General JSON Serialization, which carries one issuer signature per algorithm.
///
/// A credential in JSON serialization is only read while the Default Verification Policy decides: its signatures
/// in an algorithm the policy does not accept are ignored, the others must all verify, and there must be one.
pub async fn verify_serialized_sd_jwt_credential(
    credential: &str,
    resolver: &(impl KeyResolver + ?Sized),
) -> Result<SdJwtCredentialV2, SdJwtCredentialError> {
    if !SdJwtJson::is_json(credential) {
        return verify_sd_jwt_credential(&parse_sd_jwt(credential)?, resolver).await;
    }
    match accepted_algorithms().await? {
        Some(accepted) => verify_by_policy(PolicyVerification::new(accepted), credential, resolver).await,
        None => Err(SdJwtCredentialError::UnsupportedFormat(
            "JWS JSON serialization".to_string(),
        )),
    }
}

/// Evaluates the issuer signatures of `credential` with `verification`, then runs the remaining checks on its
/// compact form with the first signature.
async fn verify_by_policy(
    mut verification: PolicyVerification,
    credential: &str,
    resolver: &(impl KeyResolver + ?Sized),
) -> Result<SdJwtCredentialV2, SdJwtCredentialError> {
    // The format is checked first, as without policies: a credential of another format is not an invalid one.
    let first = if SdJwtJson::is_json(credential) {
        SdJwtJson::parse(credential)
            .ok()
            .and_then(|credential| credential.compact(0))
            .ok_or_else(|| SdJwtCredentialError::UnsupportedFormat("not an SD-JWT".to_string()))?
    } else {
        credential.to_string()
    };
    vc_sd_jwt(parse_sd_jwt(&first)?)?;

    let evaluated = verification
        .evaluate_str(credential, resolver)
        .await
        .map_err(|error| SdJwtCredentialError::Invalid(error.to_string()))?;

    validate(
        vc_sd_jwt(parse_sd_jwt(&evaluated.compact)?)?,
        verification.resolver(resolver),
        verification.verifier(),
    )
    .await
}

fn parse_sd_jwt(compact: &str) -> Result<SdJwt, SdJwtCredentialError> {
    compact
        .parse()
        .map_err(|_| SdJwtCredentialError::UnsupportedFormat("not an SD-JWT".to_string()))
}

fn vc_sd_jwt(sd_jwt: SdJwt) -> Result<SdJwtCredentialV2, SdJwtCredentialError> {
    SdJwtCredentialV2::from_sd_jwt(sd_jwt).map_err(|error| SdJwtCredentialError::UnsupportedFormat(error.to_string()))
}

async fn validate(
    credential: SdJwtCredentialV2,
    resolver: impl KeyResolver,
    verifier: impl JwsVerifier,
) -> Result<SdJwtCredentialV2, SdJwtCredentialError> {
    let options = SdJwtValidationOptions::new().with_status(StatusPolicy::SkipAll);
    SdJwtCredentialValidator::new(resolver, verifier)
        .validate_credential_v2(credential, &options)
        .await
        .map(|validated| validated.credential)
        .map_err(|error| SdJwtCredentialError::Invalid(error.to_string()))
}

/// An SD-JWT without disclosures, whose signature is not checked anywhere it is used.
#[cfg(test)]
pub(crate) const SD_JWT: &str = concat!(
    "eyJhbGciOiJFUzI1NiIsInR5cCI6ImRjK3NkLWp3dCJ9.",
    "eyJfc2QiOltdLCJfc2RfYWxnIjoic2hhLTI1NiIsImlzcyI6Imh0dHBzOi8vaXNzdWVyLmV4YW1wbGUiLCJ2Y3QiOiJodHRwczovL3ZjdC5leGFtcGxlIn0.",
    "c2lnbmF0dXJl~"
);

/// A `vc+sd-jwt` credential issued by the `did:key` of `holder` about itself, valid until `valid_until`, with its
/// `name` selectively disclosable and disclosed.
#[cfg(test)]
pub(crate) async fn issue_vc_sd_jwt(
    holder: &agent_secret_manager::subject::Subject,
    valid_until: chrono::DateTime<chrono::Utc>,
) -> SdJwt {
    use identity_kit::{
        did::Did,
        sd_jwt_vc::SdJwtCredentialV2Builder,
        vc::{CredentialV2, Subject, Timestamp},
    };
    use oid4vc_core::{Sign as _, Subject as _};

    let algorithm = jsonwebtoken::Algorithm::EdDSA;
    let did: Did = holder.identifier("did:key", algorithm).await.unwrap().parse().unwrap();
    let kid = holder.key_id("did:key", algorithm).await.unwrap();
    let credential = CredentialV2::new(did.clone(), Subject::new(did).with_property("name", "Example LLC"))
        .with_type("OrganizationCredential")
        .with_valid_from("2024-01-01T00:00:00Z".parse().unwrap())
        .with_valid_until(Timestamp::try_from(std::time::SystemTime::from(valid_until)).unwrap());
    SdJwtCredentialV2Builder::new(credential)
        .with_kid(kid)
        .conceal(["credentialSubject", "name"])
        .sign(
            &holder
                .issuer_signer(identity_kit::jose::JwsAlgorithm::EdDSA)
                .await
                .unwrap(),
        )
        .await
        .unwrap()
        .into_sd_jwt()
}

/// A `vc+sd-jwt` credential issued by `issuer` about itself, signed with `algorithm`, with its `name` selectively
/// disclosable and disclosed.
#[cfg(test)]
pub(crate) async fn issue_vc_sd_jwt_as(
    issuer: &agent_shared::policy_verification::test_utils::TestIssuer,
    algorithm: identity_kit::jose::JwsAlgorithm,
) -> SdJwt {
    use identity_kit::{
        sd_jwt_vc::SdJwtCredentialV2Builder,
        vc::{CredentialV2, Subject},
    };

    let credential = CredentialV2::new(
        issuer.did.clone(),
        Subject::new(issuer.did.clone()).with_property("name", "Example LLC"),
    )
    .with_type("OrganizationCredential")
    .with_valid_from("2024-01-01T00:00:00Z".parse().unwrap());
    SdJwtCredentialV2Builder::new(credential)
        .conceal(["credentialSubject", "name"])
        .sign(issuer.signer(algorithm))
        .await
        .unwrap()
        .into_sd_jwt()
}

/// `sd_jwt` with the signature of its issuer-signed JWT replaced.
#[cfg(test)]
pub(crate) fn with_forged_signature(sd_jwt: &SdJwt) -> SdJwt {
    let serialized = sd_jwt.to_string();
    let (jwt, disclosures) = serialized.split_once('~').unwrap();
    let (signed, _signature) = jwt.rsplit_once('.').unwrap();
    format!("{signed}.c2lnbmF0dXJl~{disclosures}").parse().unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_issuance::credential::aggregate::test_utils::JWT_VC_JSON_OBV3_JWT;

    #[test]
    fn reads_and_writes_a_jwt_as_its_string() {
        let credential: SignedCredential = serde_json::from_value(serde_json::json!(JWT_VC_JSON_OBV3_JWT)).unwrap();

        assert!(matches!(credential, SignedCredential::Jwt(_)));
        assert_eq!(serde_json::to_value(&credential).unwrap(), JWT_VC_JSON_OBV3_JWT);
        assert_eq!(JWT_VC_JSON_OBV3_JWT.parse::<SignedCredential>().unwrap(), credential);
    }

    #[test]
    fn reads_and_writes_an_sd_jwt_as_its_string() {
        let credential: SignedCredential = serde_json::from_value(serde_json::json!(SD_JWT)).unwrap();

        assert!(matches!(credential, SignedCredential::SdJwt(_)));
        assert_eq!(serde_json::to_value(&credential).unwrap(), SD_JWT);
        assert_eq!(SD_JWT.parse::<SignedCredential>().unwrap(), credential);
    }

    #[test]
    fn refuses_other_strings() {
        assert!("not a credential".parse::<SignedCredential>().is_err());
        assert!(serde_json::from_value::<SignedCredential>(serde_json::json!("not a credential")).is_err());
    }

    mod by_policy {
        use super::*;
        use agent_shared::policy_verification::test_utils::{
            with_tampered_signature, PoliciesGuard, TestIssuer, UnavailablePolicies,
        };
        use identity_kit::jose::JwsAlgorithm;
        use std::sync::Arc;

        const ES256: JwsAlgorithm = JwsAlgorithm::ES256;
        const EDDSA: JwsAlgorithm = JwsAlgorithm::EdDSA;
        const ML_DSA_65: JwsAlgorithm = JwsAlgorithm::MlDsa65;
        const ISSUER: &str = "did:web:issuer.example";

        fn name(credential: &SdJwtCredentialV2) -> serde_json::Value {
            serde_json::to_value(credential.credential()).unwrap()["credentialSubject"]["name"].clone()
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn verifies_a_credential_in_an_accepted_algorithm() {
            let _policies = PoliciesGuard::accepting(&[ES256, EDDSA]);
            let issuer = TestIssuer::new(ISSUER, &[EDDSA]).await;
            let sd_jwt = issue_vc_sd_jwt_as(&issuer, EDDSA).await;

            let verified = verify_sd_jwt_credential(&sd_jwt, &issuer.resolver()).await.unwrap();

            assert_eq!(name(&verified), "Example LLC");
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn refuses_a_credential_in_an_algorithm_that_is_not_accepted() {
            let issuer = TestIssuer::new(ISSUER, &[EDDSA]).await;
            let sd_jwt = issue_vc_sd_jwt_as(&issuer, EDDSA).await;
            verify_sd_jwt_credential(&sd_jwt, &issuer.resolver())
                .await
                .expect("verifies without policies");

            let _policies = PoliciesGuard::accepting(&[ES256, ML_DSA_65]);
            let error = verify_sd_jwt_credential(&sd_jwt, &issuer.resolver()).await.unwrap_err();

            let SdJwtCredentialError::Invalid(reason) = error else {
                panic!("invalid, not {error:?}");
            };
            assert_eq!(
                reason,
                "No signature of the credential is in an accepted algorithm: it is signed with EdDSA, accepted are \
                 ES256, ML-DSA-65"
            );
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn refuses_a_forged_credential_in_an_accepted_algorithm() {
            let _policies = PoliciesGuard::accepting(&[ES256, EDDSA]);
            let issuer = TestIssuer::new(ISSUER, &[EDDSA]).await;
            let sd_jwt = with_forged_signature(&issue_vc_sd_jwt_as(&issuer, EDDSA).await);

            let error = verify_sd_jwt_credential(&sd_jwt, &issuer.resolver()).await.unwrap_err();

            assert!(matches!(error, SdJwtCredentialError::Invalid(_)), "{error:?}");
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn verifies_a_dual_signed_credential_in_json_serialization() {
            let issuer = TestIssuer::new(ISSUER, &[ES256, ML_DSA_65]).await;
            let compact = issue_vc_sd_jwt_as(&issuer, ES256).await.to_string();
            let dual = issuer.sign_with(&compact, &[ES256, ML_DSA_65]).await.to_string();

            for accepted in [vec![ES256, ML_DSA_65], vec![ES256], vec![ML_DSA_65]] {
                let _policies = PoliciesGuard::accepting(&accepted);

                let verified = verify_serialized_sd_jwt_credential(&dual, &issuer.resolver())
                    .await
                    .unwrap_or_else(|error| panic!("{accepted:?}: {error}"));

                assert_eq!(name(&verified), "Example LLC", "{accepted:?}");
            }
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn ignores_a_signature_in_an_algorithm_that_is_not_accepted() {
            let _policies = PoliciesGuard::accepting(&[ML_DSA_65]);
            let issuer = TestIssuer::new(ISSUER, &[ES256, ML_DSA_65]).await;
            let compact = issue_vc_sd_jwt_as(&issuer, ES256).await.to_string();
            let dual = issuer.sign_with(&compact, &[ES256, ML_DSA_65]).await;

            verify_serialized_sd_jwt_credential(&with_tampered_signature(&dual, 0).to_string(), &issuer.resolver())
                .await
                .expect("the ES256 signature is ignored");

            let error =
                verify_serialized_sd_jwt_credential(&with_tampered_signature(&dual, 1).to_string(), &issuer.resolver())
                    .await
                    .unwrap_err();
            let SdJwtCredentialError::Invalid(reason) = error else {
                panic!("invalid, not {error:?}");
            };
            assert!(
                reason.starts_with("Signature 1, in algorithm ML-DSA-65, does not verify"),
                "{reason}"
            );
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn refuses_a_dual_signed_credential_without_an_accepted_signature() {
            let _policies = PoliciesGuard::accepting(&[EDDSA]);
            let issuer = TestIssuer::new(ISSUER, &[ES256, ML_DSA_65]).await;
            let compact = issue_vc_sd_jwt_as(&issuer, ES256).await.to_string();
            let dual = issuer.sign_with(&compact, &[ES256, ML_DSA_65]).await.to_string();

            let error = verify_serialized_sd_jwt_credential(&dual, &issuer.resolver())
                .await
                .unwrap_err();

            assert!(matches!(error, SdJwtCredentialError::Invalid(_)), "{error:?}");
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn reads_json_serialization_only_when_policies_decide() {
            let issuer = TestIssuer::new(ISSUER, &[ES256, ML_DSA_65]).await;
            let compact = issue_vc_sd_jwt_as(&issuer, ES256).await.to_string();
            let dual = issuer.sign_with(&compact, &[ES256, ML_DSA_65]).await.to_string();

            let error = verify_serialized_sd_jwt_credential(&dual, &issuer.resolver())
                .await
                .unwrap_err();
            assert!(matches!(error, SdJwtCredentialError::UnsupportedFormat(_)), "{error:?}");

            let verified = verify_serialized_sd_jwt_credential(&compact, &issuer.resolver())
                .await
                .expect("a compact credential verifies without policies");
            assert_eq!(name(&verified), "Example LLC");
        }

        /// An SD-JWT VC (`dc+sd-jwt`) is another format, not an invalid credential, also when policies decide.
        #[tokio::test]
        #[serial_test::serial]
        async fn keeps_refusing_other_formats_as_unsupported() {
            let _policies = PoliciesGuard::accepting(&[ES256]);
            let issuer = TestIssuer::new(ISSUER, &[ES256]).await;

            let error = verify_serialized_sd_jwt_credential(SD_JWT, &issuer.resolver())
                .await
                .unwrap_err();
            assert!(matches!(error, SdJwtCredentialError::UnsupportedFormat(_)), "{error:?}");

            let error = verify_serialized_sd_jwt_credential("{}", &issuer.resolver())
                .await
                .unwrap_err();
            assert!(matches!(error, SdJwtCredentialError::UnsupportedFormat(_)), "{error:?}");
        }

        #[tokio::test]
        #[serial_test::serial]
        async fn fails_when_the_policies_cannot_be_read() {
            let _policies = PoliciesGuard::install(Arc::new(UnavailablePolicies));
            let issuer = TestIssuer::new(ISSUER, &[ES256]).await;
            let sd_jwt = issue_vc_sd_jwt_as(&issuer, ES256).await;

            let error = verify_sd_jwt_credential(&sd_jwt, &issuer.resolver()).await.unwrap_err();

            assert!(
                matches!(error, SdJwtCredentialError::PoliciesUnavailable(_)),
                "{error:?}"
            );
        }
    }
}
