//! What the Default Verification Policy changes about an authorization request and the verification of its response,
//! when policies decide (the `kms` feature flag).

use crate::services::VerificationServices;
use agent_shared::policy_verification::{PolicyVerification, SignatureResult};
use jsonwebtoken::Algorithm;
use oid4vc_core::{client_metadata::ClientMetadataResource, types::string_or_object::StringOrObject};
use oid4vp::{
    authorization_request::AlgValues,
    dcql::dcql_query::{CredentialQuery, DcqlQuery, Format},
    token::{
        vp_token::{Presentations, VpToken},
        vp_token_validator::{DecodedVpToken, VpTokenValidator},
    },
};
use serde_json::{json, Value};
use std::collections::BTreeMap;

/// What the Default Verification Policy decided about the issuer's signatures of each presented credential that is an
/// SD-JWT: per credential query ID, one list of signatures per presentation, in the order of the VP token.
pub type CredentialSignatures = BTreeMap<String, Vec<Vec<SignatureResult>>>;

/// Makes the SIOPv2 client metadata advertise `advertised` as the algorithms of ID tokens.
pub(crate) fn advertise_id_token_algorithms(
    client_metadata: &mut ClientMetadataResource<siopv2::authorization_request::ClientMetadataParameters>,
    advertised: &[Algorithm],
) {
    if let ClientMetadataResource::ClientMetadata { extension, other, .. } = client_metadata {
        extension.id_token_signed_response_alg = advertised.first().copied();
        other.insert("id_token_signing_alg_values_supported".to_string(), json!(advertised));
    }
}

/// Makes the OID4VP client metadata advertise `advertised` as the algorithms of every JWT and SD-JWT format it lists.
///
/// The metadata can't name an empty list, so without an advertised algorithm the formats name none.
pub(crate) fn advertise_vp_format_algorithms(
    client_metadata: &mut ClientMetadataResource<oid4vp::authorization_request::ClientMetadataParameters>,
    advertised: &[Algorithm],
) {
    let ClientMetadataResource::ClientMetadata { extension, .. } = client_metadata else {
        return;
    };
    let algorithms = AlgValues::try_new(advertised.to_vec()).ok();
    let formats = &mut extension.vp_formats_supported;

    if let Some(format) = &mut formats.jwt_vc_json {
        format.alg_values.clone_from(&algorithms);
    }
    if let Some(format) = &mut formats.jwt_vp_json {
        format.alg_values.clone_from(&algorithms);
    }
    if let Some(format) = &mut formats.dc_sd_jwt {
        format.sd_jwt_alg_values.clone_from(&algorithms);
        format.kb_jwt_alg_values.clone_from(&algorithms);
    }
    if let Some(format) = &mut formats.vc_sd_jwt {
        format.sd_jwt_alg_values.clone_from(&algorithms);
        format.kb_jwt_alg_values.clone_from(&algorithms);
    }
}

/// Whether each presentation for `credential_query` is an SD-JWT, or SD-JWT+KB, itself: a `dc+sd-jwt`, or a
/// `vc+sd-jwt` presented without holder binding. With holder binding, a `vc+sd-jwt` is enveloped in a presentation
/// signed by the holder.
fn presents_sd_jwt(credential_query: &CredentialQuery) -> bool {
    match credential_query.format {
        Format::DcSdJwt => true,
        Format::VcSdJwt => !credential_query.require_cryptographic_holder_binding.unwrap_or(true),
        _ => false,
    }
}

/// Validates `vp_token` by the Default Verification Policy.
///
/// Each presentation that is an SD-JWT, in compact serialization or in JWS General JSON Serialization, is evaluated
/// first: `verification` decides about its issuer's signatures. The library then validates the VP token with every
/// such presentation in the compact form of its first signature, and with the verifier of `verification`, which
/// refuses signatures in algorithms that are not accepted.
pub(crate) async fn validate_vp_token(
    mut verification: PolicyVerification,
    services: &VerificationServices,
    dcql_query: &DcqlQuery,
    vp_token: &VpToken,
    client_id: &str,
    nonce: &str,
) -> anyhow::Result<(DecodedVpToken, CredentialSignatures)> {
    let mut credential_signatures = CredentialSignatures::new();
    let mut evaluated_vp_token = VpToken::builder();

    for (credential_query_id, presentations) in vp_token.presentations() {
        let presents_sd_jwt = dcql_query
            .credentials
            .iter()
            .find(|credential_query| credential_query.id == *credential_query_id)
            .is_some_and(presents_sd_jwt);
        if !presents_sd_jwt {
            evaluated_vp_token =
                evaluated_vp_token.add_presentations(credential_query_id.clone(), presentations.clone());
            continue;
        }

        let mut compact = Vec::new();
        let mut signatures = Vec::new();
        for presentation in presentations.iter() {
            let presentation = match presentation {
                StringOrObject::String(presentation) => Value::String(presentation.clone()),
                StringOrObject::Object(presentation) => Value::Object(presentation.clone()),
            };
            let evaluated = verification
                .evaluate_value(&presentation, services.verifier.as_ref())
                .await?;
            compact.push(StringOrObject::String(evaluated.compact));
            signatures.push(evaluated.signatures);
        }
        credential_signatures.insert(credential_query_id.to_string(), signatures);
        evaluated_vp_token =
            evaluated_vp_token.add_presentations(credential_query_id.clone(), Presentations::try_new(compact)?);
    }

    let decoded_vp_token = VpTokenValidator::with_verifier(
        verification.resolver(services.verifier.clone()),
        verification.verifier(),
        services.credential_status_checker.clone(),
    )
    .validate_vp_token(dcql_query, &evaluated_vp_token.build()?, client_id, nonce)
    .await?;

    Ok((decoded_vp_token, credential_signatures))
}
