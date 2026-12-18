//! Authorization requests and their responses when policies decide.

use super::{
    aggregate::{
        tests::{authorization_response, oid4vp_authorization_request, siopv2_authorization_request, RESPONSE_URI},
        AuthorizationRequest,
    },
    command::AuthorizationRequestCommand,
    event::AuthorizationRequestEvent,
    policy::CredentialSignatures,
};
use crate::{
    generic_oid4vc::{GenericAuthorizationRequest, GenericAuthorizationResponse, OID4VPAuthorizationRequest},
    services::VerificationServices,
};
use agent_secret_manager::{service::Service as _, subject::Subject};
use agent_shared::{
    config::{get_preferred_signing_algorithm, set_config, SupportedDidMethod},
    policy_verification::{
        test_utils::{
            resolver_with_documents, with_key_binding, with_tampered_signature, PoliciesGuard, TestIssuer,
            UnavailablePolicies,
        },
        SignatureResult, SignatureStatus,
    },
    sd_jwt_json::SdJwtJson,
};
use cqrs_es::{test::TestFramework, View as _};
use identity_kit::{
    jose::JwsAlgorithm,
    sd_jwt_vc::{SdJwtCredentialV2Builder, SdJwtVcBuilder},
    vc::{CredentialV2, Timestamp},
};
use jsonwebtoken::Algorithm;
use oid4vc_core::{
    claim_path_pointer::{ClaimPathElement, ClaimPathPointer},
    scope::Scope,
    types::string_or_object::StringOrObject,
    Subject as _,
};
use oid4vc_manager::ProviderManager;
use oid4vp::{
    authorization_request::ClientId,
    dcql::dcql_query::{ClaimQuery, CredentialQuery, CredentialQueryId, DcqlQuery, Format, MetaTypes},
    token::vp_token::{Presentations, VpToken},
};
use serde_json::{json, Value};
use std::{str::FromStr, sync::Arc};

type AuthorizationRequestTestFramework = TestFramework<AuthorizationRequest>;

const ES256: JwsAlgorithm = JwsAlgorithm::ES256;
const EDDSA: JwsAlgorithm = JwsAlgorithm::EdDSA;
const ML_DSA_65: JwsAlgorithm = JwsAlgorithm::MlDsa65;
const ISSUER: &str = "did:web:issuer.example";
const VCT: &str = "https://credentials.example/organization";
const QUERY: &str = "organization";

/// The verification services of a verifier that resolves the keys of `issuer` as well.
async fn services(issuer: &TestIssuer) -> Arc<VerificationServices> {
    let mut verifier = Subject::test_subject().await;
    verifier.key_resolver = resolver_with_documents(&[issuer.document()]);
    Arc::new(VerificationServices::new(Arc::new(verifier)))
}

/// An authorization request for one credential in `format`, with its `name`.
fn sd_jwt_authorization_request(
    services: &VerificationServices,
    format: Format,
    require_cryptographic_holder_binding: Option<bool>,
) -> OID4VPAuthorizationRequest {
    let (meta, path) = match format {
        Format::DcSdJwt => (
            MetaTypes::SdJwtMeta {
                vct_values: vec![VCT.to_string()],
            },
            vec!["name"],
        ),
        _ => (
            MetaTypes::W3CFormatMeta {
                type_values: vec![vec!["VerifiableCredential".to_string()]],
            },
            vec!["credentialSubject", "name"],
        ),
    };
    let dcql_query = DcqlQuery {
        credentials: vec![CredentialQuery {
            id: CredentialQueryId::try_new(QUERY).unwrap(),
            format,
            multiple: None,
            meta,
            trusted_authorities: None,
            require_cryptographic_holder_binding,
            claims: Some(vec![ClaimQuery {
                id: None,
                path: ClaimPathPointer::try_new(
                    path.into_iter()
                        .map(|element| ClaimPathElement::String(element.to_string()))
                        .collect(),
                )
                .unwrap(),
                values: None,
            }]),
            claim_sets: None,
        }],
        credential_sets: None,
    };

    OID4VPAuthorizationRequest::builder()
        .dcql_query(dcql_query)
        .client_id(ClientId::from_str("decentralized_identifier:did:web:verifier.example").unwrap())
        .scope(Scope::openid())
        .response_uri(RESPONSE_URI.clone())
        .response_mode("direct_post".to_string())
        .client_metadata(services.oid4vp_client_metadata.clone())
        .nonce("nonce".to_string())
        .state("state".to_string())
        .build()
        .unwrap()
}

/// The response to `authorization_request` that presents `presentation`.
async fn response_presenting(
    authorization_request: &OID4VPAuthorizationRequest,
    presentation: StringOrObject,
) -> GenericAuthorizationResponse {
    let vp_token = VpToken::builder()
        .add_presentations(
            CredentialQueryId::try_new(QUERY).unwrap(),
            Presentations::try_new(vec![presentation]).unwrap(),
        )
        .build()
        .unwrap();

    GenericAuthorizationResponse::OID4VP(
        ProviderManager::new(
            Arc::new(Subject::test_subject().await),
            vec!["did:key"],
            vec![Algorithm::ES256],
        )
        .unwrap()
        .generate_response(authorization_request, vp_token)
        .await
        .unwrap(),
    )
}

/// What verifying `authorization_response` to `authorization_request` gives.
async fn verify(
    services: Arc<VerificationServices>,
    authorization_request: GenericAuthorizationRequest,
    authorization_response: GenericAuthorizationResponse,
) -> Result<Vec<AuthorizationRequestEvent>, String> {
    AuthorizationRequestTestFramework::with(services)
        .given(vec![AuthorizationRequestEvent::AuthorizationRequestCreated {
            authorization_request: Box::new(authorization_request),
        }])
        .when_async(AuthorizationRequestCommand::VerifyAuthorizationResponse { authorization_response })
        .await
        .inspect_result()
        .map_err(|error| error.to_string())
}

/// A compact `dc+sd-jwt` of `issuer`, signed with `algorithm` and bound to the key `holder` signs with.
async fn dc_sd_jwt(
    issuer: &TestIssuer,
    algorithm: JwsAlgorithm,
    holder: &TestIssuer,
    holder_algorithm: JwsAlgorithm,
) -> String {
    SdJwtVcBuilder::new(VCT)
        .with_issuer(ISSUER)
        .with_issued_at(Timestamp::now())
        .with_holder_key(holder.signer(holder_algorithm).public_jwk())
        .with_claim("name", "Example LLC")
        .conceal(["name"])
        .sign(issuer.signer(algorithm))
        .await
        .unwrap()
        .to_string()
}

/// `sd_jwt` as its holder presents it in response to `authorization_request`, with a Key Binding JWT in
/// `algorithm`.
async fn presented(
    sd_jwt: &SdJwtJson,
    authorization_request: &OID4VPAuthorizationRequest,
    holder: &TestIssuer,
    algorithm: JwsAlgorithm,
) -> SdJwtJson {
    with_key_binding(
        sd_jwt,
        &authorization_request.body.client_id,
        "nonce",
        holder.signer(algorithm),
    )
    .await
}

fn object(sd_jwt: &SdJwtJson) -> StringOrObject {
    StringOrObject::Object(sd_jwt.to_value().as_object().unwrap().clone())
}

fn signature(algorithm: &str, status: SignatureStatus) -> SignatureResult {
    SignatureResult {
        algorithm: algorithm.to_string(),
        kid: format!("{ISSUER}#{}", algorithm.to_lowercase()),
        status,
        reason: (status == SignatureStatus::Ignored)
            .then(|| "The Default Verification Policy does not accept this algorithm".to_string()),
    }
}

/// The name disclosed in the verified response `events`, and what was decided about the signatures of its
/// credential.
fn verified(events: &[AuthorizationRequestEvent]) -> (Value, Vec<SignatureResult>) {
    let [AuthorizationRequestEvent::OID4VPAuthorizationResponseVerified {
        vp_token,
        credential_signatures: Some(credential_signatures),
        validated: true,
        ..
    }] = events
    else {
        panic!("expected a verified response with signatures, found {events:?}");
    };
    let credential = &serde_json::to_value(vp_token).unwrap()[QUERY][0];
    let name = credential
        .get("name")
        .unwrap_or(&credential["credentialSubject"]["name"])
        .clone();

    assert_eq!(credential_signatures.len(), 1);
    assert_eq!(credential_signatures[QUERY].len(), 1);
    (name, credential_signatures[QUERY][0].clone())
}

#[tokio::test]
#[serial_test::serial]
async fn verifies_a_dual_signed_credential_presented_as_a_json_object() {
    let _policies = PoliciesGuard::accepting(&[ES256, ML_DSA_65]);
    let issuer = TestIssuer::new(ISSUER, &[ES256, ML_DSA_65]).await;
    let holder = TestIssuer::new("did:web:holder.example", &[ES256]).await;
    let services = services(&issuer).await;
    let authorization_request = sd_jwt_authorization_request(&services, Format::DcSdJwt, None);
    let dual = issuer
        .sign_with(&dc_sd_jwt(&issuer, ES256, &holder, ES256).await, &[ES256, ML_DSA_65])
        .await;
    let presentation = presented(&dual, &authorization_request, &holder, ES256).await;

    let events = verify(
        services,
        GenericAuthorizationRequest::OID4VP(Box::new(authorization_request.clone())),
        response_presenting(&authorization_request, object(&presentation)).await,
    )
    .await
    .unwrap();

    let (name, signatures) = verified(&events);
    assert_eq!(name, "Example LLC");
    assert_eq!(
        signatures,
        [
            signature("ES256", SignatureStatus::Verified),
            signature("ML-DSA-65", SignatureStatus::Verified)
        ]
    );
}

#[tokio::test]
#[serial_test::serial]
async fn verifies_a_dual_signed_credential_whose_first_signature_is_ignored() {
    let _policies = PoliciesGuard::accepting(&[ML_DSA_65]);
    let issuer = TestIssuer::new(ISSUER, &[ES256, ML_DSA_65]).await;
    let holder = TestIssuer::new("did:web:holder.example", &[ML_DSA_65]).await;
    let services = services(&issuer).await;
    let authorization_request = sd_jwt_authorization_request(&services, Format::DcSdJwt, None);
    let dual = issuer
        .sign_with(
            &dc_sd_jwt(&issuer, ES256, &holder, ML_DSA_65).await,
            &[ES256, ML_DSA_65],
        )
        .await;

    // As a JSON object and as its string, and also when the ignored signature does not verify.
    for (issued, as_string) in [
        (dual.clone(), false),
        (dual.clone(), true),
        (with_tampered_signature(&dual, 0), true),
    ] {
        let presentation = presented(&issued, &authorization_request, &holder, ML_DSA_65).await;
        let presentation = if as_string {
            StringOrObject::String(presentation.to_string())
        } else {
            object(&presentation)
        };

        let events = verify(
            services.clone(),
            GenericAuthorizationRequest::OID4VP(Box::new(authorization_request.clone())),
            response_presenting(&authorization_request, presentation).await,
        )
        .await
        .unwrap();

        let (name, signatures) = verified(&events);
        assert_eq!(name, "Example LLC");
        assert_eq!(
            signatures,
            [
                signature("ES256", SignatureStatus::Ignored),
                signature("ML-DSA-65", SignatureStatus::Verified)
            ]
        );
    }
}

#[tokio::test]
#[serial_test::serial]
async fn rejects_a_dual_signed_credential_whose_accepted_signature_does_not_verify() {
    let _policies = PoliciesGuard::accepting(&[ML_DSA_65]);
    let issuer = TestIssuer::new(ISSUER, &[ES256, ML_DSA_65]).await;
    let holder = TestIssuer::new("did:web:holder.example", &[ML_DSA_65]).await;
    let services = services(&issuer).await;
    let authorization_request = sd_jwt_authorization_request(&services, Format::DcSdJwt, None);
    let dual = issuer
        .sign_with(
            &dc_sd_jwt(&issuer, ES256, &holder, ML_DSA_65).await,
            &[ES256, ML_DSA_65],
        )
        .await;
    let presentation = presented(
        &with_tampered_signature(&dual, 1),
        &authorization_request,
        &holder,
        ML_DSA_65,
    )
    .await;

    let error = verify(
        services,
        GenericAuthorizationRequest::OID4VP(Box::new(authorization_request.clone())),
        response_presenting(&authorization_request, object(&presentation)).await,
    )
    .await
    .unwrap_err();

    assert_eq!(
        error,
        "Invalid OID4VP Authorization Response: Signature 1, in algorithm ML-DSA-65, does not verify: signature \
         verification failed"
    );
}

#[tokio::test]
#[serial_test::serial]
async fn rejects_a_compact_credential_in_an_algorithm_that_is_not_accepted() {
    let issuer = TestIssuer::new(ISSUER, &[ES256, ML_DSA_65]).await;
    let holder = TestIssuer::new("did:web:holder.example", &[ML_DSA_65]).await;
    let services = services(&issuer).await;
    let authorization_request = sd_jwt_authorization_request(&services, Format::DcSdJwt, None);
    let compact = issuer
        .sign_with(&dc_sd_jwt(&issuer, ES256, &holder, ML_DSA_65).await, &[ES256])
        .await;
    let presentation = presented(&compact, &authorization_request, &holder, ML_DSA_65)
        .await
        .compact(0)
        .unwrap();
    let verify_presentation = || async {
        verify(
            services.clone(),
            GenericAuthorizationRequest::OID4VP(Box::new(authorization_request.clone())),
            response_presenting(&authorization_request, StringOrObject::String(presentation.clone())).await,
        )
        .await
    };

    {
        let _policies = PoliciesGuard::accepting(&[ML_DSA_65]);
        assert_eq!(
            verify_presentation().await.unwrap_err(),
            "Invalid OID4VP Authorization Response: No signature of the credential is in an accepted algorithm: it \
             is signed with ES256, accepted are ML-DSA-65"
        );
    }
    {
        let _policies = PoliciesGuard::accepting(&[ES256, ML_DSA_65]);
        let (_, signatures) = verified(&verify_presentation().await.unwrap());
        assert_eq!(signatures, [signature("ES256", SignatureStatus::Verified)]);
    }
}

#[tokio::test]
#[serial_test::serial]
async fn rejects_a_key_binding_in_an_algorithm_that_is_not_accepted() {
    let _policies = PoliciesGuard::accepting(&[ML_DSA_65]);
    let issuer = TestIssuer::new(ISSUER, &[ES256, ML_DSA_65]).await;
    let holder = TestIssuer::new("did:web:holder.example", &[ES256]).await;
    let services = services(&issuer).await;
    let authorization_request = sd_jwt_authorization_request(&services, Format::DcSdJwt, None);
    let dual = issuer
        .sign_with(&dc_sd_jwt(&issuer, ES256, &holder, ES256).await, &[ES256, ML_DSA_65])
        .await;
    let presentation = presented(&dual, &authorization_request, &holder, ES256).await;

    let error = verify(
        services,
        GenericAuthorizationRequest::OID4VP(Box::new(authorization_request.clone())),
        response_presenting(&authorization_request, object(&presentation)).await,
    )
    .await
    .unwrap_err();

    assert!(
        error.starts_with("Invalid OID4VP Authorization Response: ")
            && error.ends_with("algorithm ES256 is not supported by this verifier"),
        "{error}"
    );
}

#[tokio::test]
#[serial_test::serial]
async fn verifies_a_dual_signed_vc_sd_jwt_presented_without_holder_binding() {
    let _policies = PoliciesGuard::accepting(&[ML_DSA_65]);
    let issuer = TestIssuer::new(ISSUER, &[ES256, ML_DSA_65]).await;
    let services = services(&issuer).await;
    let authorization_request = sd_jwt_authorization_request(&services, Format::VcSdJwt, Some(false));
    let credential = CredentialV2::new(
        issuer.did.clone(),
        identity_kit::vc::Subject::new(issuer.did.clone()).with_property("name", "Example LLC"),
    )
    .with_type("OrganizationCredential")
    .with_valid_from("2024-01-01T00:00:00Z".parse().unwrap());
    let compact = SdJwtCredentialV2Builder::new(credential)
        .conceal(["credentialSubject", "name"])
        .sign(issuer.signer(ES256))
        .await
        .unwrap()
        .into_sd_jwt()
        .to_string();
    let dual = issuer.sign_with(&compact, &[ES256, ML_DSA_65]).await;

    let events = verify(
        services,
        GenericAuthorizationRequest::OID4VP(Box::new(authorization_request.clone())),
        response_presenting(&authorization_request, object(&dual)).await,
    )
    .await
    .unwrap();

    let (name, signatures) = verified(&events);
    assert_eq!(name, "Example LLC");
    assert_eq!(
        signatures,
        [
            signature("ES256", SignatureStatus::Ignored),
            signature("ML-DSA-65", SignatureStatus::Verified)
        ]
    );
}

#[tokio::test]
#[serial_test::serial]
async fn does_not_read_a_json_serialized_credential_where_the_holder_signs_a_presentation() {
    let _policies = PoliciesGuard::accepting(&[ES256, ML_DSA_65]);
    let issuer = TestIssuer::new(ISSUER, &[ES256, ML_DSA_65]).await;
    let holder = TestIssuer::new("did:web:holder.example", &[ES256]).await;
    let services = services(&issuer).await;
    // A `vc+sd-jwt` with holder binding is enveloped in a presentation the holder signs.
    let authorization_request = sd_jwt_authorization_request(&services, Format::VcSdJwt, None);
    let dual = issuer
        .sign_with(&dc_sd_jwt(&issuer, ES256, &holder, ES256).await, &[ES256, ML_DSA_65])
        .await;

    let error = verify(
        services,
        GenericAuthorizationRequest::OID4VP(Box::new(authorization_request.clone())),
        response_presenting(&authorization_request, object(&dual)).await,
    )
    .await
    .unwrap_err();

    assert_eq!(
        error,
        "Invalid OID4VP Authorization Response: Invalid presentation format: expected string"
    );
}

#[tokio::test]
#[serial_test::serial]
async fn holds_a_presentation_signed_by_the_holder_to_the_accepted_algorithms() {
    // The credential and the presentation of the response are signed with EdDSA.
    let services = VerificationServices::default().await;
    let authorization_request = GenericAuthorizationRequest::OID4VP(Box::new(
        oid4vp_authorization_request("did:key", services.oid4vp_client_metadata.clone()).await,
    ));
    let authorization_response = authorization_response("did:key", &authorization_request, "nonce").await;

    {
        let _policies = PoliciesGuard::accepting(&[ES256, ML_DSA_65]);
        let error = verify(
            services.clone(),
            authorization_request.clone(),
            authorization_response.clone(),
        )
        .await
        .unwrap_err();
        assert!(
            error.ends_with("algorithm EdDSA is not supported by this verifier"),
            "{error}"
        );
    }
    {
        let _policies = PoliciesGuard::accepting(&[ES256, EDDSA]);
        let events = verify(services, authorization_request, authorization_response)
            .await
            .unwrap();
        // The credential is not an SD-JWT, so no signatures are listed for it.
        assert!(matches!(
            events.as_slice(),
            [AuthorizationRequestEvent::OID4VPAuthorizationResponseVerified {
                credential_signatures: Some(credential_signatures),
                validated: true,
                ..
            }] if credential_signatures.is_empty()
        ));
    }
}

#[tokio::test]
#[serial_test::serial]
async fn holds_an_id_token_to_the_accepted_algorithms() {
    // The ID token of the response is signed with ES256.
    let services = VerificationServices::default().await;
    let authorization_request = GenericAuthorizationRequest::SIOPv2(Box::new(
        siopv2_authorization_request("did:key", services.siopv2_client_metadata.clone()).await,
    ));
    let authorization_response = authorization_response("did:key", &authorization_request, "nonce").await;

    {
        let _policies = PoliciesGuard::accepting(&[EDDSA, ML_DSA_65]);
        let error = verify(
            services.clone(),
            authorization_request.clone(),
            authorization_response.clone(),
        )
        .await
        .unwrap_err();
        assert_eq!(
            error,
            "Invalid SIOPv2 Authorization Response: The token is signed with ES256, which is not an accepted \
             algorithm: accepted are EdDSA, ML-DSA-65"
        );
    }
    {
        let _policies = PoliciesGuard::accepting(&[ES256]);
        let events = verify(services, authorization_request, authorization_response)
            .await
            .unwrap();
        assert!(matches!(
            events.as_slice(),
            [AuthorizationRequestEvent::SIOPv2AuthorizationResponseVerified { validated: true, .. }]
        ));
    }
}

/// The authorization request the verifier creates, for an ID token or for `dcql_query`.
async fn created(
    services: Arc<VerificationServices>,
    dcql_query: Option<DcqlQuery>,
) -> Result<GenericAuthorizationRequest, String> {
    let events = AuthorizationRequestTestFramework::with(services)
        .given_no_previous_events()
        .when_async(AuthorizationRequestCommand::CreateAuthorizationRequest {
            state: "state".to_string(),
            nonce: "nonce".to_string(),
            dcql_query,
            alternative_response_mode: None,
        })
        .await
        .inspect_result()
        .map_err(|error| error.to_string())?;

    match events.into_iter().next() {
        Some(AuthorizationRequestEvent::AuthorizationRequestCreated { authorization_request }) => {
            Ok(*authorization_request)
        }
        other => panic!("expected a created authorization request, found {other:?}"),
    }
}

fn client_metadata(authorization_request: &GenericAuthorizationRequest) -> Value {
    serde_json::to_value(authorization_request).unwrap()["client_metadata"].clone()
}

#[tokio::test]
#[serial_test::serial]
async fn advertises_the_accepted_algorithms() {
    let services = VerificationServices::default().await;
    let dcql_query = sd_jwt_authorization_request(&services, Format::DcSdJwt, None)
        .body
        .extension
        .dcql_query
        .clone();

    {
        // ML-DSA-65 has no name in the metadata of the OpenID libraries, so it is accepted without being advertised.
        let _policies = PoliciesGuard::accepting(&[ES256, ML_DSA_65]);

        let siopv2 = client_metadata(&created(services.clone(), None).await.unwrap());
        let oid4vp = client_metadata(&created(services.clone(), Some(dcql_query.clone())).await.unwrap());

        assert_eq!(siopv2["id_token_signed_response_alg"], "ES256");
        assert_eq!(siopv2["id_token_signing_alg_values_supported"], json!(["ES256"]));
        assert_eq!(
            oid4vp["vp_formats_supported"],
            json!({
                "jwt_vc_json": { "alg_values": ["ES256"] },
                "dc+sd-jwt": { "sd-jwt_alg_values": ["ES256"], "kb-jwt_alg_values": ["ES256"] },
                "vc+sd-jwt": { "sd-jwt_alg_values": ["ES256"], "kb-jwt_alg_values": ["ES256"] },
            })
        );
    }
    {
        // The entry in force when the request is created decides, not the one at startup.
        let _policies = PoliciesGuard::accepting(&[EDDSA, ES256]);

        let siopv2 = client_metadata(&created(services.clone(), None).await.unwrap());
        let oid4vp = client_metadata(&created(services.clone(), Some(dcql_query.clone())).await.unwrap());

        assert_eq!(siopv2["id_token_signed_response_alg"], "EdDSA");
        assert_eq!(
            siopv2["id_token_signing_alg_values_supported"],
            json!(["EdDSA", "ES256"])
        );
        assert_eq!(
            oid4vp["vp_formats_supported"]["dc+sd-jwt"],
            json!({ "sd-jwt_alg_values": ["EdDSA", "ES256"], "kb-jwt_alg_values": ["EdDSA", "ES256"] })
        );
    }
    {
        // Without an algorithm the metadata can name, the formats name none.
        let _policies = PoliciesGuard::accepting(&[ML_DSA_65]);

        let siopv2 = client_metadata(&created(services.clone(), None).await.unwrap());
        let oid4vp = client_metadata(&created(services, Some(dcql_query)).await.unwrap());

        assert_eq!(siopv2.get("id_token_signed_response_alg"), None);
        assert_eq!(siopv2["id_token_signing_alg_values_supported"], json!([]));
        assert_eq!(
            oid4vp["vp_formats_supported"],
            json!({ "jwt_vc_json": {}, "dc+sd-jwt": {}, "vc+sd-jwt": {} })
        );
    }
}

#[tokio::test]
#[serial_test::serial]
async fn signs_request_objects_with_es256_whatever_the_configuration_prefers() {
    set_config().set_preferred_did_method(SupportedDidMethod::Key);
    // ES256 is not enabled in the configuration, which prefers EdDSA.
    assert_eq!(get_preferred_signing_algorithm(), Algorithm::EdDSA);
    let es256_before = std::mem::replace(
        &mut set_config()
            .signing_algorithms_supported
            .get_mut(&Algorithm::ES256)
            .unwrap()
            .enabled,
        false,
    );
    let services = VerificationServices::default().await;
    let es256_did = services.verifier.identifier("did:key", Algorithm::ES256).await.unwrap();

    let (client_id, signed) = {
        let _policies = PoliciesGuard::accepting(&[ES256, EDDSA]);
        let authorization_request = created(services.clone(), None).await;
        let client_id = authorization_request
            .as_ref()
            .map(GenericAuthorizationRequest::client_id)
            .map_err(Clone::clone);
        let signed = match authorization_request {
            Ok(authorization_request) => AuthorizationRequestTestFramework::with(services.clone())
                .given(vec![AuthorizationRequestEvent::AuthorizationRequestCreated {
                    authorization_request: Box::new(authorization_request),
                }])
                .when_async(AuthorizationRequestCommand::SignAuthorizationRequestObject)
                .await
                .inspect_result()
                .map_err(|error| error.to_string()),
            Err(error) => Err(error),
        };
        (client_id, signed)
    };
    // Without policies, the request object is signed with the first enabled algorithm, as before.
    let signed_by_configuration = AuthorizationRequestTestFramework::with(services.clone())
        .given(vec![AuthorizationRequestEvent::AuthorizationRequestCreated {
            authorization_request: Box::new(GenericAuthorizationRequest::SIOPv2(Box::new(
                siopv2_authorization_request("did:key", services.siopv2_client_metadata.clone()).await,
            ))),
        }])
        .when_async(AuthorizationRequestCommand::SignAuthorizationRequestObject)
        .await
        .inspect_result();
    set_config()
        .signing_algorithms_supported
        .get_mut(&Algorithm::ES256)
        .unwrap()
        .enabled = es256_before;

    let header = |events: Vec<AuthorizationRequestEvent>| match events.as_slice() {
        [AuthorizationRequestEvent::AuthorizationRequestObjectSigned {
            signed_authorization_request_object,
        }] => jsonwebtoken::decode_header(signed_authorization_request_object).unwrap(),
        other => panic!("expected a signed request object, found {other:?}"),
    };
    assert_eq!(client_id.unwrap(), es256_did);
    let signed = header(signed.unwrap());
    assert_eq!(signed.alg, Algorithm::ES256);
    assert!(signed.kid.unwrap().starts_with(&es256_did));
    assert_eq!(header(signed_by_configuration.unwrap()).alg, Algorithm::EdDSA);
}

#[tokio::test]
#[serial_test::serial]
async fn fails_when_the_policies_cannot_be_read() {
    let _policies = PoliciesGuard::install(Arc::new(UnavailablePolicies));
    let services = VerificationServices::default().await;
    let authorization_request = GenericAuthorizationRequest::OID4VP(Box::new(
        oid4vp_authorization_request("did:key", services.oid4vp_client_metadata.clone()).await,
    ));
    let authorization_response = authorization_response("did:key", &authorization_request, "nonce").await;

    let created = created(services.clone(), None).await;
    let verified = verify(services, authorization_request, authorization_response).await;

    assert_eq!(
        created.unwrap_err(),
        "The policies can't be read: the store is unreachable"
    );
    assert_eq!(
        verified.unwrap_err(),
        "The policies can't be read: the store is unreachable"
    );
}

#[test]
fn keeps_the_signatures_of_a_verified_response_out_of_results_without_policies() {
    let vp_token = serde_json::from_value(json!({ QUERY: [{ "name": "Example LLC" }] })).unwrap();
    let without = AuthorizationRequestEvent::OID4VPAuthorizationResponseVerified {
        vp_token,
        credential_signatures: None,
        state: None,
        validated: true,
    };
    let serialized = serde_json::to_value(&without).unwrap();

    // An event without signatures is written as before, and an event written before is read.
    assert_eq!(
        serialized,
        json!({ "OID4VPAuthorizationResponseVerified": {
            "vp_token": { QUERY: [{ "name": "Example LLC" }] },
            "state": null,
            "validated": true
        } })
    );
    assert_eq!(
        serde_json::from_value::<AuthorizationRequestEvent>(serialized).unwrap(),
        without
    );
    assert_eq!(
        serde_json::to_value(AuthorizationRequest::default())
            .unwrap()
            .get("credential_signatures"),
        None
    );
}

#[test]
fn shows_the_signatures_of_a_verified_response_in_the_view() {
    let credential_signatures = CredentialSignatures::from([(
        QUERY.to_string(),
        vec![vec![
            signature("ES256", SignatureStatus::Ignored),
            signature("ML-DSA-65", SignatureStatus::Verified),
        ]],
    )]);
    let event = AuthorizationRequestEvent::OID4VPAuthorizationResponseVerified {
        vp_token: serde_json::from_value(json!({ QUERY: [{ "name": "Example LLC" }] })).unwrap(),
        credential_signatures: Some(credential_signatures),
        state: None,
        validated: true,
    };
    let mut view = AuthorizationRequest::default();

    view.update(&cqrs_es::EventEnvelope {
        aggregate_id: "state".to_string(),
        sequence: 1,
        payload: event,
        metadata: Default::default(),
    });

    assert_eq!(
        serde_json::to_value(&view).unwrap()["credential_signatures"],
        json!({ QUERY: [[
            {
                "algorithm": "ES256",
                "kid": "did:web:issuer.example#es256",
                "status": "ignored",
                "reason": "The Default Verification Policy does not accept this algorithm"
            },
            { "algorithm": "ML-DSA-65", "kid": "did:web:issuer.example#ml-dsa-65", "status": "verified" }
        ]] })
    );
}
