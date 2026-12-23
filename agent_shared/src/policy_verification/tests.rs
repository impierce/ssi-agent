use super::test_utils::{with_key_binding, with_tampered_signature, TestIssuer};
use super::*;
use identity_kit::{
    keys::KeySigner,
    resolver::DocumentKeyResolver,
    sd_jwt_vc::{
        KeyBindingOptions, SdJwt, SdJwtCredentialValidator, SdJwtValidationError, SdJwtValidationOptions,
        SdJwtVcBuilder, ValidatedSdJwtVc,
    },
    vc::{validation::StatusPolicy, Timestamp},
};
use serde_json::json;

const ES256: JwsAlgorithm = JwsAlgorithm::ES256;
const ML_DSA_65: JwsAlgorithm = JwsAlgorithm::MlDsa65;
const ISSUER: &str = "did:web:issuer.example";
const VERIFIER: &str = "did:web:verifier.example";
const NONCE: &str = "nonce";

async fn issuer() -> TestIssuer {
    TestIssuer::new(ISSUER, &[ES256, JwsAlgorithm::EdDSA, ML_DSA_65]).await
}

/// A compact SD-JWT VC of `issuer` with a selectively disclosable `name`, signed with `algorithm`.
async fn credential(issuer: &TestIssuer, algorithm: JwsAlgorithm) -> String {
    SdJwtVcBuilder::new("https://credentials.example/organization")
        .with_issuer(ISSUER)
        .with_issued_at(Timestamp::now())
        .with_claim("name", "Example LLC")
        .conceal(["name"])
        .sign(issuer.signer(algorithm))
        .await
        .unwrap()
        .to_string()
}

/// A compact SD-JWT VC of `issuer`, signed with `algorithm` and bound to the key of `holder`.
async fn bound_credential(
    issuer: &TestIssuer,
    algorithm: JwsAlgorithm,
    holder: &KeySigner<std::sync::Arc<identity_kit::keys::InMemoryKeyStore>>,
) -> String {
    SdJwtVcBuilder::new("https://credentials.example/organization")
        .with_issuer(ISSUER)
        .with_issued_at(Timestamp::now())
        .with_holder_key(holder.public_jwk())
        .with_claim("name", "Example LLC")
        .conceal(["name"])
        .sign(issuer.signer(algorithm))
        .await
        .unwrap()
        .to_string()
}

/// Runs the remaining checks of the library on an evaluated credential, as the verifier and the holder do.
async fn remaining_checks(
    verification: &PolicyVerification,
    resolver: DocumentKeyResolver,
    evaluated: &EvaluatedCredential,
    key_binding: bool,
) -> Result<ValidatedSdJwtVc, SdJwtValidationError> {
    let mut options = SdJwtValidationOptions::new().with_status(StatusPolicy::SkipAll);
    if key_binding {
        options = options.with_key_binding(KeyBindingOptions::new(VERIFIER, NONCE));
    }
    SdJwtCredentialValidator::new(verification.resolver(resolver), verification.verifier())
        .validate(&SdJwt::parse(&evaluated.compact).unwrap(), &options)
        .await
}

fn statuses(signatures: &[SignatureResult]) -> Vec<(&str, SignatureStatus)> {
    signatures
        .iter()
        .map(|signature| (signature.algorithm.as_str(), signature.status))
        .collect()
}

#[tokio::test]
async fn verifies_both_signatures_when_both_algorithms_are_accepted() {
    let issuer = issuer().await;
    let dual = issuer
        .sign_with(&credential(&issuer, ES256).await, &[ES256, ML_DSA_65])
        .await;
    let mut verification = PolicyVerification::new(vec![ES256, ML_DSA_65]);

    let evaluated = verification.evaluate(&dual, &issuer.resolver()).await.unwrap();

    assert_eq!(
        evaluated.signatures,
        [
            SignatureResult {
                algorithm: "ES256".to_owned(),
                kid: format!("{ISSUER}#es256"),
                status: SignatureStatus::Verified,
                reason: None,
            },
            SignatureResult {
                algorithm: "ML-DSA-65".to_owned(),
                kid: format!("{ISSUER}#ml-dsa-65"),
                status: SignatureStatus::Verified,
                reason: None,
            },
        ]
    );
    assert_eq!(evaluated.compact, dual.compact(0).unwrap());
    remaining_checks(&verification, issuer.resolver(), &evaluated, false)
        .await
        .unwrap();
}

#[tokio::test]
async fn evaluates_the_json_serialization_as_a_string() {
    let issuer = issuer().await;
    let dual = issuer
        .sign_with(&credential(&issuer, ES256).await, &[ES256, ML_DSA_65])
        .await;
    let mut verification = PolicyVerification::new(vec![ES256, ML_DSA_65]);

    let evaluated = verification
        .evaluate_str(&dual.to_string(), &issuer.resolver())
        .await
        .unwrap();

    assert_eq!(
        statuses(&evaluated.signatures),
        [
            ("ES256", SignatureStatus::Verified),
            ("ML-DSA-65", SignatureStatus::Verified)
        ]
    );
    assert_eq!(evaluated.compact, dual.compact(0).unwrap());
}

#[tokio::test]
async fn ignores_a_signature_in_an_algorithm_that_is_not_accepted() {
    let issuer = issuer().await;
    let dual = issuer
        .sign_with(&credential(&issuer, ML_DSA_65).await, &[ML_DSA_65, ES256])
        .await;
    let mut verification = PolicyVerification::new(vec![ML_DSA_65]);

    let evaluated = verification.evaluate(&dual, &issuer.resolver()).await.unwrap();

    assert_eq!(
        evaluated.signatures,
        [
            SignatureResult {
                algorithm: "ML-DSA-65".to_owned(),
                kid: format!("{ISSUER}#ml-dsa-65"),
                status: SignatureStatus::Verified,
                reason: None,
            },
            SignatureResult {
                algorithm: "ES256".to_owned(),
                kid: format!("{ISSUER}#es256"),
                status: SignatureStatus::Ignored,
                reason: Some("The Default Verification Policy does not accept this algorithm".to_owned()),
            },
        ]
    );
    remaining_checks(&verification, issuer.resolver(), &evaluated, false)
        .await
        .unwrap();
}

#[tokio::test]
async fn does_not_verify_an_ignored_signature() {
    let issuer = issuer().await;
    let dual = issuer
        .sign_with(&credential(&issuer, ML_DSA_65).await, &[ML_DSA_65, ES256])
        .await;
    let tampered = with_tampered_signature(&dual, 1);
    let mut verification = PolicyVerification::new(vec![ML_DSA_65]);

    let evaluated = verification.evaluate(&tampered, &issuer.resolver()).await.unwrap();

    assert_eq!(
        statuses(&evaluated.signatures),
        [
            ("ML-DSA-65", SignatureStatus::Verified),
            ("ES256", SignatureStatus::Ignored)
        ]
    );
    // The same signature is not ignored once its algorithm is accepted.
    let error = PolicyVerification::new(vec![ES256, ML_DSA_65])
        .evaluate(&tampered, &issuer.resolver())
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        SignatureEvaluationError::SignatureFailed { index: 1, .. }
    ));
}

#[tokio::test]
async fn accepts_an_ignored_signature_that_comes_first() {
    let issuer = issuer().await;
    let holder = TestIssuer::new("did:web:holder.example", &[ML_DSA_65]).await;
    let dual = issuer
        .sign_with(
            &bound_credential(&issuer, ES256, holder.signer(ML_DSA_65)).await,
            &[ES256, ML_DSA_65],
        )
        .await;

    for issued in [dual.clone(), with_tampered_signature(&dual, 0)] {
        let credential = with_key_binding(&issued, VERIFIER, NONCE, holder.signer(ML_DSA_65)).await;
        let mut verification = PolicyVerification::new(vec![ML_DSA_65]);

        let evaluated = verification.evaluate(&credential, &issuer.resolver()).await.unwrap();

        assert_eq!(
            statuses(&evaluated.signatures),
            [
                ("ES256", SignatureStatus::Ignored),
                ("ML-DSA-65", SignatureStatus::Verified)
            ]
        );
        // The Key Binding JWT covers the compact form of the first signature, so the library gets that one.
        assert_eq!(evaluated.compact, credential.compact(0).unwrap());
        let validated = remaining_checks(&verification, issuer.resolver(), &evaluated, true)
            .await
            .unwrap();
        assert_eq!(validated.credential.payload()["name"], "Example LLC");
        assert!(validated.key_binding.is_some());
    }
}

#[tokio::test]
async fn does_not_resolve_the_key_of_an_ignored_signature() {
    let issuer = issuer().await;
    let dual = issuer
        .sign_with(&credential(&issuer, ES256).await, &[ES256, ML_DSA_65])
        .await;
    // The DID document of the issuer no longer lists the ES256 key.
    let mut document = serde_json::to_value(issuer.document()).unwrap();
    for member in ["verificationMethod", "assertionMethod", "authentication"] {
        document[member].as_array_mut().unwrap().retain(|method| {
            let id = method.get("id").unwrap_or(method);
            id != &json!(issuer.kid(ES256))
        });
    }
    let resolver = DocumentKeyResolver::new(serde_json::from_value(document).unwrap());
    let mut verification = PolicyVerification::new(vec![ML_DSA_65]);

    let evaluated = verification.evaluate(&dual, &resolver).await.unwrap();

    remaining_checks(&verification, resolver.clone(), &evaluated, false)
        .await
        .unwrap();
    // The key is missed once its algorithm is accepted.
    let error = PolicyVerification::new(vec![ES256, ML_DSA_65])
        .evaluate(&dual, &resolver)
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        SignatureEvaluationError::SignatureFailed { index: 0, .. }
    ));
}

#[tokio::test]
async fn rejects_a_tampered_signature_in_an_accepted_algorithm() {
    let issuer = issuer().await;
    let dual = issuer
        .sign_with(&credential(&issuer, ES256).await, &[ES256, ML_DSA_65])
        .await;
    let tampered = with_tampered_signature(&dual, 1);

    for accepted in [vec![ES256, ML_DSA_65], vec![ML_DSA_65]] {
        let es256 = if accepted.contains(&ES256) {
            SignatureStatus::Verified
        } else {
            SignatureStatus::Ignored
        };

        let error = PolicyVerification::new(accepted)
            .evaluate(&tampered, &issuer.resolver())
            .await
            .unwrap_err();

        assert!(matches!(
            &error,
            SignatureEvaluationError::SignatureFailed { index: 1, algorithm, .. } if algorithm == "ML-DSA-65"
        ));
        let signatures = error.signatures().unwrap();
        assert_eq!(
            statuses(signatures),
            [("ES256", es256), ("ML-DSA-65", SignatureStatus::Failed)]
        );
        assert_eq!(signatures[1].reason.as_deref(), Some("signature verification failed"));
    }
}

#[tokio::test]
async fn rejects_a_signature_over_another_payload() {
    let issuer = issuer().await;
    let dual = issuer
        .sign_with(&credential(&issuer, ES256).await, &[ES256, ML_DSA_65])
        .await;
    let other = issuer
        .sign_with(&credential(&issuer, ES256).await, &[ES256, ML_DSA_65])
        .await;
    let mut mixed = dual.clone();
    mixed.signatures[1] = other.signatures[1].clone();

    let error = PolicyVerification::new(vec![ES256, ML_DSA_65])
        .evaluate(&mixed, &issuer.resolver())
        .await
        .unwrap_err();

    assert!(matches!(
        error,
        SignatureEvaluationError::SignatureFailed { index: 1, .. }
    ));
}

#[tokio::test]
async fn rejects_a_signature_whose_kid_is_of_another_did() {
    let issuer = issuer().await;
    let other = TestIssuer::new("did:web:other.example", &[ES256, ML_DSA_65]).await;
    let compact = credential(&issuer, ES256).await;
    let resolver = issuer.resolver().with(other.document());

    for (second, signer) in [(ML_DSA_65, &other), (ES256, &other)] {
        let first = if second == ES256 { ML_DSA_65 } else { ES256 };
        let dual = SdJwtJson::from_compact(&[
            &issuer.sign_again(&compact, first).await,
            &signer.sign_again(&compact, second).await,
        ])
        .unwrap();

        for accepted in [vec![ES256, ML_DSA_65], vec![ML_DSA_65]] {
            let error = PolicyVerification::new(accepted)
                .evaluate(&dual, &resolver)
                .await
                .unwrap_err();

            assert!(
                matches!(
                    &error,
                    SignatureEvaluationError::KidNotOfIssuer { index: 1, issuer, .. } if issuer == ISSUER
                ),
                "{error}"
            );
        }
    }
}

#[tokio::test]
async fn rejects_a_credential_of_an_issuer_other_than_the_one_its_keys_are_of() {
    let issuer = issuer().await;
    let other = TestIssuer::new("did:web:other.example", &[ES256]).await;
    // The payload names `issuer`, the key is of `other`.
    let compact = other.sign_again(&credential(&issuer, ES256).await, ES256).await;

    let error = PolicyVerification::new(vec![ES256])
        .evaluate_str(&compact, &issuer.resolver().with(other.document()))
        .await
        .unwrap_err();

    assert!(matches!(
        error,
        SignatureEvaluationError::KidNotOfIssuer { index: 0, .. }
    ));
}

#[tokio::test]
async fn rejects_a_credential_without_a_signature_in_an_accepted_algorithm() {
    let issuer = issuer().await;
    let dual = issuer
        .sign_with(&credential(&issuer, ES256).await, &[ES256, ML_DSA_65])
        .await;

    let error = PolicyVerification::new(vec![JwsAlgorithm::EdDSA])
        .evaluate(&dual, &issuer.resolver())
        .await
        .unwrap_err();

    assert_eq!(
        error.to_string(),
        "No signature of the credential is in an accepted algorithm: it is signed with ES256, ML-DSA-65, accepted \
         are EdDSA"
    );
    assert_eq!(
        statuses(error.signatures().unwrap()),
        [
            ("ES256", SignatureStatus::Ignored),
            ("ML-DSA-65", SignatureStatus::Ignored)
        ]
    );
}

#[tokio::test]
async fn rejects_a_compact_credential_in_an_algorithm_that_is_not_accepted() {
    let issuer = issuer().await;
    let compact = credential(&issuer, ES256).await;

    let error = PolicyVerification::new(vec![ML_DSA_65])
        .evaluate_str(&compact, &issuer.resolver())
        .await
        .unwrap_err();

    assert_eq!(
        error.to_string(),
        "No signature of the credential is in an accepted algorithm: it is signed with ES256, accepted are ML-DSA-65"
    );
}

#[tokio::test]
async fn evaluates_a_compact_credential_as_one_signature() {
    let issuer = issuer().await;
    let compact = credential(&issuer, ML_DSA_65).await;
    let mut verification = PolicyVerification::new(vec![ES256, ML_DSA_65]);

    let evaluated = verification.evaluate_str(&compact, &issuer.resolver()).await.unwrap();

    assert_eq!(
        statuses(&evaluated.signatures),
        [("ML-DSA-65", SignatureStatus::Verified)]
    );
    assert_eq!(evaluated.compact, compact);
    remaining_checks(&verification, issuer.resolver(), &evaluated, false)
        .await
        .unwrap();
}

/// `sd_jwt` with the protected header of signature `index` changed by `change`. The signature no longer verifies.
fn with_header(sd_jwt: &SdJwtJson, index: usize, change: impl FnOnce(&mut Map<String, Value>)) -> SdJwtJson {
    let mut changed = sd_jwt.clone();
    let protected = &mut changed.signatures[index].protected;
    let mut header: Map<String, Value> = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(&*protected).unwrap()).unwrap();
    change(&mut header);
    *protected = URL_SAFE_NO_PAD.encode(Value::Object(header).to_string());
    changed
}

#[tokio::test]
async fn rejects_a_signature_without_kid() {
    let issuer = issuer().await;
    let dual = issuer
        .sign_with(&credential(&issuer, ES256).await, &[ES256, ML_DSA_65])
        .await;

    for index in [0, 1] {
        let without_kid = with_header(&dual, index, |header| {
            header.remove("kid");
        });

        // Also when the signature is one the evaluation ignores.
        for accepted in [vec![ES256, ML_DSA_65], vec![ES256], vec![ML_DSA_65]] {
            let error = PolicyVerification::new(accepted)
                .evaluate(&without_kid, &issuer.resolver())
                .await
                .unwrap_err();

            assert!(
                matches!(error, SignatureEvaluationError::MissingKid { index: found } if found == index),
                "{error}"
            );
        }
    }
}

#[tokio::test]
async fn accepts_a_kid_relative_to_the_issuer_and_refuses_did_parameters() {
    let issuer = issuer().await;
    let dual = issuer
        .sign_with(&credential(&issuer, ML_DSA_65).await, &[ML_DSA_65, ES256])
        .await;
    let relative = with_header(&dual, 1, |header| {
        header.insert("kid".to_owned(), json!("#es256"));
    });
    let versioned = with_header(&dual, 1, |header| {
        header.insert("kid".to_owned(), json!(format!("{ISSUER}?versionId=1#es256")));
    });

    let evaluated = PolicyVerification::new(vec![ML_DSA_65])
        .evaluate(&relative, &issuer.resolver())
        .await
        .unwrap();
    let error = PolicyVerification::new(vec![ML_DSA_65])
        .evaluate(&versioned, &issuer.resolver())
        .await
        .unwrap_err();

    assert_eq!(evaluated.signatures[1].kid, "#es256");
    assert_eq!(evaluated.signatures[1].status, SignatureStatus::Ignored);
    assert!(matches!(
        error,
        SignatureEvaluationError::KidNotOfIssuer { index: 1, .. }
    ));
}

#[tokio::test]
async fn names_an_ignored_algorithm_it_does_not_know() {
    let issuer = issuer().await;
    let dual = issuer
        .sign_with(&credential(&issuer, ML_DSA_65).await, &[ML_DSA_65, ES256])
        .await;
    let unknown = with_header(&dual, 1, |header| {
        header.insert("alg".to_owned(), json!("XYZ1"));
    });

    let evaluated = PolicyVerification::new(vec![ES256, ML_DSA_65])
        .evaluate(&unknown, &issuer.resolver())
        .await
        .unwrap();

    assert_eq!(
        statuses(&evaluated.signatures),
        [
            ("ML-DSA-65", SignatureStatus::Verified),
            ("XYZ1", SignatureStatus::Ignored)
        ]
    );
}

#[tokio::test]
async fn rejects_an_ignored_first_signature_the_library_cannot_read() {
    let issuer = issuer().await;
    let dual = issuer
        .sign_with(&credential(&issuer, ES256).await, &[ES256, ML_DSA_65])
        .await;
    let unknown = with_header(&dual, 0, |header| {
        header.insert("alg".to_owned(), json!("XYZ1"));
    });

    let error = PolicyVerification::new(vec![ES256, ML_DSA_65])
        .evaluate(&unknown, &issuer.resolver())
        .await
        .unwrap_err();

    assert_eq!(
        error.to_string(),
        "The first signature of the credential, which is ignored, can't be read: unsupported JWS algorithm \"XYZ1\""
    );
}

#[tokio::test]
async fn rejects_an_ignored_first_signature_whose_header_says_something_else() {
    let issuer = issuer().await;
    let dual = issuer
        .sign_with(&credential(&issuer, ES256).await, &[ES256, ML_DSA_65])
        .await;
    let other_typ = with_header(&dual, 0, |header| {
        header.insert("typ".to_owned(), json!("vc+sd-jwt"));
    });

    let error = PolicyVerification::new(vec![ML_DSA_65])
        .evaluate(&other_typ, &issuer.resolver())
        .await
        .unwrap_err();

    assert!(matches!(error, SignatureEvaluationError::FirstHeaderDiffers));
}

#[tokio::test]
async fn rejects_more_signatures_than_it_evaluates() {
    let issuer = issuer().await;
    let algorithms = vec![ES256; MAX_SIGNATURES + 1];
    let many = issuer.sign_with(&credential(&issuer, ES256).await, &algorithms).await;

    let error = PolicyVerification::new(vec![ES256])
        .evaluate(&many, &issuer.resolver())
        .await
        .unwrap_err();

    assert!(matches!(
        error,
        SignatureEvaluationError::TooManySignatures { found } if found == MAX_SIGNATURES + 1
    ));
}

#[tokio::test]
async fn rejects_a_credential_without_an_issuer_that_is_a_did() {
    let issuer = issuer().await;
    let compact = SdJwtVcBuilder::new("https://credentials.example/organization")
        .with_issuer("https://issuer.example")
        .sign(issuer.signer(ES256))
        .await
        .unwrap()
        .to_string();

    let error = PolicyVerification::new(vec![ES256])
        .evaluate_str(&compact, &issuer.resolver())
        .await
        .unwrap_err();

    assert!(matches!(error, SignatureEvaluationError::InvalidIssuer(_)));
}

#[tokio::test]
async fn refuses_a_key_binding_in_an_algorithm_that_is_not_accepted() {
    let issuer = issuer().await;
    let holder = TestIssuer::new("did:web:holder.example", &[ES256]).await;
    let issued = issuer
        .sign_with(
            &bound_credential(&issuer, ML_DSA_65, holder.signer(ES256)).await,
            &[ML_DSA_65],
        )
        .await;
    let compact = with_key_binding(&issued, VERIFIER, NONCE, holder.signer(ES256))
        .await
        .compact(0)
        .unwrap();
    let mut verification = PolicyVerification::new(vec![ML_DSA_65]);
    let evaluated = verification.evaluate_str(&compact, &issuer.resolver()).await.unwrap();

    let error = remaining_checks(&verification, issuer.resolver(), &evaluated, true)
        .await
        .unwrap_err();

    assert!(
        error.to_string().contains("algorithm ES256 is not supported"),
        "{error}"
    );
    // The same presentation holds once ES256 is accepted.
    let mut verification = PolicyVerification::new(vec![ES256, ML_DSA_65]);
    let evaluated = verification.evaluate_str(&compact, &issuer.resolver()).await.unwrap();
    remaining_checks(&verification, issuer.resolver(), &evaluated, true)
        .await
        .unwrap();
}

#[tokio::test]
async fn answers_for_the_ignored_first_signature_only() {
    let issuer = issuer().await;
    let dual = issuer
        .sign_with(&credential(&issuer, ES256).await, &[ES256, ML_DSA_65])
        .await;
    let mut verification = PolicyVerification::new(vec![ML_DSA_65]);
    verification.evaluate(&dual, &issuer.resolver()).await.unwrap();
    let verifier = verification.verifier();
    let first = CompactJws::decode(&dual.compact_jwt(0).unwrap()).unwrap();
    let key = issuer.signer(ES256).public_jwk();

    // The first signature of the evaluated credential, as the library asks for it.
    verifier
        .verify(ES256, first.signing_input(), first.signature(), key)
        .unwrap();
    // Any other signature in that algorithm is refused, also a valid one, and one over the same signing input.
    let other = CompactJws::decode(credential(&issuer, ES256).await.split('~').next().unwrap()).unwrap();
    for (signing_input, signature) in [
        (other.signing_input(), other.signature()),
        (first.signing_input(), other.signature()),
    ] {
        assert_eq!(
            verifier.verify(ES256, signing_input, signature, key),
            Err(VerificationError::UnsupportedAlgorithm(ES256))
        );
    }
}

#[tokio::test]
async fn evaluates_the_json_serialization_as_an_object() {
    let issuer = issuer().await;
    let dual = issuer
        .sign_with(&credential(&issuer, ES256).await, &[ES256, ML_DSA_65])
        .await;
    let mut verification = PolicyVerification::new(vec![ES256, ML_DSA_65]);

    let from_object = verification
        .evaluate_value(&dual.to_value(), &issuer.resolver())
        .await
        .unwrap();
    let from_string = verification
        .evaluate_value(&json!(dual.to_string()), &issuer.resolver())
        .await
        .unwrap();
    let from_compact = verification
        .evaluate_value(&json!(dual.compact(1).unwrap()), &issuer.resolver())
        .await
        .unwrap();
    let error = verification
        .evaluate_value(&json!(["not an SD-JWT"]), &issuer.resolver())
        .await
        .unwrap_err();

    assert_eq!(from_object, from_string);
    assert_eq!(from_object.signatures.len(), 2);
    assert_eq!(
        statuses(&from_compact.signatures),
        [("ML-DSA-65", SignatureStatus::Verified)]
    );
    assert!(matches!(error, SignatureEvaluationError::NotAnSdJwt(_)));
}

#[tokio::test]
async fn checks_the_algorithm_of_a_token_another_library_verifies() {
    let issuer = issuer().await;
    let es256 = credential(&issuer, ES256).await;
    let eddsa = credential(&issuer, JwsAlgorithm::EdDSA).await;
    let (es256, eddsa) = (es256.split('~').next().unwrap(), eddsa.split('~').next().unwrap());
    let verification = PolicyVerification::new(vec![ES256, ML_DSA_65]);

    assert_eq!(verification.check_algorithm(es256), Ok(()));
    assert_eq!(
        verification.check_algorithm(eddsa).unwrap_err().to_string(),
        "The token is signed with EdDSA, which is not an accepted algorithm: accepted are ES256, ML-DSA-65"
    );
    assert!(matches!(
        verification.check_algorithm("not a token"),
        Err(TokenAlgorithmError::InvalidHeader(_))
    ));
}

#[test]
fn writes_a_signature_result_with_its_status_in_lowercase() {
    let verified = SignatureResult {
        algorithm: "ML-DSA-65".to_owned(),
        kid: format!("{ISSUER}#ml-dsa-65"),
        status: SignatureStatus::Verified,
        reason: None,
    };
    let ignored = SignatureResult {
        algorithm: "ES256".to_owned(),
        kid: format!("{ISSUER}#es256"),
        status: SignatureStatus::Ignored,
        reason: Some("The Default Verification Policy does not accept this algorithm".to_owned()),
    };

    assert_eq!(
        serde_json::to_value([verified, ignored]).unwrap(),
        json!([
            { "algorithm": "ML-DSA-65", "kid": "did:web:issuer.example#ml-dsa-65", "status": "verified" },
            {
                "algorithm": "ES256",
                "kid": "did:web:issuer.example#es256",
                "status": "ignored",
                "reason": "The Default Verification Policy does not accept this algorithm"
            },
        ])
    );
}
