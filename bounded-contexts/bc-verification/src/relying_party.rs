//! The relying party of the instance over its services: builds, signs and verifies as `agent_verification` did inside
//! its aggregate.

use crate::generic_oid4vc::{
    GenericAuthorizationRequest, OID4VPAuthorizationRequest, OID4VPAuthorizationResponse, SIOPv2AuthorizationRequest,
    SIOPv2AuthorizationResponse,
};
use crate::ports::{BuiltRequest, RelyingParty};
use crate::services::VerificationServices;
use agent_shared::config::{config, get_preferred_signing_algorithm};
use async_trait::async_trait;
use oid4vc_core::client_metadata::ClientMetadataResource;
use oid4vc_core::{authorization_request::ByReference, scope::Scope, Subject as _};
use oid4vp::authorization_request::ClientId;
use oid4vp::dcql::dcql_query::DcqlQuery;
use oid4vp::token::vp_token_validator::{DecodedVpToken, VpTokenValidator};
use std::str::FromStr as _;
use std::sync::Arc;

/// The relying party of the instance: the subject of the secret manager with the values of the configuration.
pub struct ServicesRelyingParty(pub Arc<VerificationServices>);

/// Sets the name, logo and description of the first `display` entry of the configuration in `metadata`.
// TODO: remove this once the Identity Bounded Context is the single source of truth for display data.
// This is a temporary workaround to ensure the credential issuer metadata has the correct display information.
fn with_display<E>(mut metadata: ClientMetadataResource<E>) -> ClientMetadataResource<E> {
    if let ClientMetadataResource::ClientMetadata {
        ref mut client_name,
        ref mut logo_uri,
        ref mut other,
        ..
    } = metadata
    {
        let display = config().display.first().cloned();
        *client_name = Some(display.as_ref().map(|d| d.name.clone()).unwrap_or_default());
        *logo_uri = display
            .as_ref()
            .and_then(|d| d.logo.as_ref().and_then(|l| l.uri.clone()));
        if let Some(description) = display.and_then(|d| d.description) {
            other.insert("description".to_string(), description.into());
        }
    }
    metadata
}

#[async_trait]
impl RelyingParty for ServicesRelyingParty {
    async fn build_request(
        &self,
        state: &str,
        nonce: &str,
        dcql_query: Option<DcqlQuery>,
        alternative_response_mode: Option<String>,
    ) -> Result<BuiltRequest, String> {
        let services = &self.0;
        let default_subject_syntax_type = services.relying_party.default_subject_syntax_type().to_string();
        let verifier_did = services
            .verifier
            .identifier(&default_subject_syntax_type, get_preferred_signing_algorithm())
            .await
            .map_err(|error| error.to_string())?;

        let mut request_uri = config().request_uri.clone();
        if let Ok(mut path_segments) = request_uri.path_segments_mut() {
            path_segments.pop_if_empty();
            path_segments.push(state);
        }
        let redirect_uri = config().redirect_uri.clone();

        let (authorization_request, client_id) = if let Some(dcql_query) = dcql_query {
            let client_id = format!("decentralized_identifier:{verifier_did}");
            let request = OID4VPAuthorizationRequest::builder()
                .dcql_query(dcql_query)
                .client_id(ClientId::from_str(&client_id)?)
                .scope(Scope::openid())
                .response_uri(redirect_uri)
                .response_mode(alternative_response_mode.unwrap_or_else(|| "direct_post".to_string()))
                .client_metadata(with_display(services.oid4vp_client_metadata.clone()))
                .state(state.to_string())
                .nonce(nonce.to_string())
                .build()
                .map_err(|error| error.to_string())?;
            (GenericAuthorizationRequest::OID4VP(Box::new(request)), client_id)
        } else {
            let request = SIOPv2AuthorizationRequest::builder()
                .client_id(verifier_did.clone())
                .scope(Scope::openid())
                .redirect_uri(redirect_uri)
                .response_mode("direct_post".to_string())
                .client_metadata(with_display(services.siopv2_client_metadata.clone()))
                .state(state.to_string())
                .nonce(nonce.to_string())
                .build()
                .map_err(|error| error.to_string())?;
            (GenericAuthorizationRequest::SIOPv2(Box::new(request)), verifier_did)
        };

        let form_url_encoded_authorization_request = oid4vc_core::authorization_request::AuthorizationRequest {
            custom_url_scheme: "openid".to_string(),
            body: ByReference { client_id, request_uri },
        }
        .to_string();

        Ok(BuiltRequest {
            authorization_request,
            form_url_encoded_authorization_request,
        })
    }

    async fn sign_request_object(&self, request: &GenericAuthorizationRequest) -> Result<String, String> {
        let relying_party = &self.0.relying_party;
        // TODO(oid4vc): This functionality should be moved to the `oid4vc-manager` crate.
        let signed = match request {
            GenericAuthorizationRequest::SIOPv2(request) => relying_party.encode(request.as_ref()).await,
            GenericAuthorizationRequest::OID4VP(request) => relying_party.encode(request.as_ref()).await,
        };
        signed.map_err(|error| error.to_string())
    }

    async fn verify_siopv2_response(
        &self,
        request: &SIOPv2AuthorizationRequest,
        response: &SIOPv2AuthorizationResponse,
    ) -> Result<(), String> {
        #[allow(deprecated, reason = "the signature check of `SIOPv2` responses, as before")]
        let id_token = self
            .0
            .relying_party
            .validate_response(response)
            .await
            .map_err(|error| error.to_string())?;

        // Signature alone is not enough: bind the ID token to this request and this verifier, and refuse an expired
        // one, so an old or foreign ID token cannot be replayed against a pending request whose `state` is known.
        if id_token.nonce.as_deref() != Some(request.body.extension.nonce.as_str()) {
            return Err("The ID token `nonce` does not match the authorization request.".to_string());
        }
        if id_token.rfc7519_claims.aud.as_deref() != Some(request.body.client_id.as_str()) {
            return Err("The ID token `aud` does not match this verifier.".to_string());
        }
        match id_token.rfc7519_claims.exp {
            Some(exp) if exp > chrono::Utc::now().timestamp() => Ok(()),
            _ => Err("The ID token is expired or carries no `exp`.".to_string()),
        }
    }

    async fn verify_oid4vp_response(
        &self,
        request: &OID4VPAuthorizationRequest,
        response: &OID4VPAuthorizationResponse,
    ) -> Result<DecodedVpToken, String> {
        let services = &self.0;
        VpTokenValidator::new(services.verifier.clone(), services.credential_status_checker.clone())
            .validate_vp_token(
                &request.body.extension.dcql_query,
                &response.extension.vp_token,
                &request.body.client_id,
                &request.body.extension.nonce,
            )
            .await
            .map_err(|error| error.to_string())
    }
}

/// Ported from the aggregate tests of `agent_verification`: requests built and signed by a verifier on `did:key` and
/// `did:jwk`, and the verification of responses of holders on `did:key` and `did:jwk`, which the scenarios of the model
/// run on `did:key` only. The instance is the test subject, on the DID method each test gives it; the tests change no
/// configuration.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::generic_oid4vc::GenericAuthorizationResponse;
    use crate::test_utils::{dcql_query, Wallet};
    use agent_secret_manager::subject::Subject;
    use agent_shared::config::SupportedDidMethod;
    use serde_json::json;

    const VERIFIER_DID_METHODS: [SupportedDidMethod; 2] = [SupportedDidMethod::Key, SupportedDidMethod::Jwk];

    async fn relying_party(did_method: SupportedDidMethod) -> ServicesRelyingParty {
        ServicesRelyingParty(Arc::new(VerificationServices::for_did_method(
            &Arc::new(Subject::test_subject().await),
            did_method,
        )))
    }

    /// The client ID of each kind of request, the request by reference, and the `kid` of the signed request object, as
    /// `agent_verification` built and signed them for a verifier on each DID method (its golden values).
    #[tokio::test]
    async fn builds_and_signs_requests_of_a_verifier_on_did_key_and_did_jwk() {
        const DID_KEY: &str = "did:key:z6MkgE84NCMpMeAx9jK9cf5W4G8gcZ9xuwJvG1e7wNk8KCgt";
        const DID_JWK: &str = "did:jwk:eyJhbGciOiJFZERTQSIsImNydiI6IkVkMjU1MTkiLCJraWQiOiJiUUtRUnphb3A3Q2dFdnFWcThVbGdMR3NkRi1SLWhuTEZrS0ZacVcyVk4wIiwia3R5IjoiT0tQIiwieCI6Ikdsbks5ZVBzODAyWHhBZ2xST1F6b0d1cm05UXB2MElGUEViZE1DSUxOX1UifQ";
        const KID_DID_KEY: &str = "did:key:zDnaeRwT4g6AZCHzxvNL7DLjqTaT88am4XR6TUGrKr6DXj6Tz#zDnaeRwT4g6AZCHzxvNL7DLjqTaT88am4XR6TUGrKr6DXj6Tz";
        const KID_DID_JWK: &str = "did:jwk:eyJhbGciOiJFUzI1NiIsImNydiI6IlAtMjU2Iiwia2lkIjoib09ZMmRNVlU3R0s1YWwxcTdFQXh1b1lsb3hNUWx2NVpOWk9hdGlVWFFIZyIsImt0eSI6IkVDIiwieCI6IkZtazEzZ08yU0dMYnVYZUwyNHFKUEhDTm5jbkk2bEJ1NlpRTDJFVlp2NEUiLCJ5IjoiZnoyS3ZNaHVmelVwTWVMOS1LMnJlOWZ3QTNtemcxYnBmYmNlSVFTdWloWSJ9#0";
        let request_uri = "request_uri=https%3A%2F%2Fmy-domain.example.org%2Frequest%2Fstate";

        for (did_method, did, kid) in [
            (SupportedDidMethod::Key, DID_KEY, KID_DID_KEY),
            (SupportedDidMethod::Jwk, DID_JWK, KID_DID_JWK),
        ] {
            let relying_party = relying_party(did_method).await;
            let encoded_did = did.replace(':', "%3A");
            for (dcql_query, client_id, by_reference) in [
                (
                    None,
                    did.to_string(),
                    format!("openid://?client_id={encoded_did}&{request_uri}"),
                ),
                (
                    Some(dcql_query(&["example-credential"])),
                    format!("decentralized_identifier:{did}"),
                    format!("openid://?client_id=decentralized_identifier%3A{encoded_did}&{request_uri}"),
                ),
            ] {
                let built = relying_party
                    .build_request("state", "nonce", dcql_query, None)
                    .await
                    .unwrap();
                assert_eq!(built.authorization_request.client_id(), client_id, "{did_method}");
                assert_eq!(
                    built.form_url_encoded_authorization_request, by_reference,
                    "{did_method}"
                );

                let signed = relying_party
                    .sign_request_object(&built.authorization_request)
                    .await
                    .unwrap();
                let header = jsonwebtoken::decode_header(&signed).unwrap();
                assert_eq!(header.kid.as_deref(), Some(kid), "{did_method}");
                assert_eq!(header.typ.as_deref(), Some("oauth-authz-req+jwt"), "{did_method}");
            }
        }
    }

    #[tokio::test]
    async fn verifies_siopv2_responses_of_did_key_and_did_jwk_holders() {
        // TODO: add `did:web`, check for other tests as well. Probably should be moved to E2E test.
        for verifier_did_method in VERIFIER_DID_METHODS {
            let relying_party = relying_party(verifier_did_method).await;
            for did_method in ["did:key", "did:jwk"] {
                let built = relying_party.build_request("state", "nonce", None, None).await.unwrap();
                let siopv2_request = built
                    .authorization_request
                    .as_siopv2_authorization_request()
                    .expect("built a SIOPv2 request");
                let client_id = built.authorization_request.client_id();
                let id_token = Wallet::with_did_method(did_method)
                    .await
                    .id_token(&client_id, "nonce")
                    .await;
                let GenericAuthorizationResponse::SIOPv2(response) =
                    serde_json::from_value(json!({ "id_token": id_token, "state": "state" })).unwrap()
                else {
                    panic!("no SIOPv2 response");
                };
                relying_party
                    .verify_siopv2_response(siopv2_request, &response)
                    .await
                    .unwrap_or_else(|error| panic!("{verifier_did_method}, {did_method}: {error}"));
            }
        }
    }

    /// The decoded VP token holds the claims of the credential with its dates; a presentation for another nonce is
    /// refused with the detail of the token validator.
    #[tokio::test]
    async fn verifies_oid4vp_responses_of_did_key_and_did_jwk_holders_and_refuses_another_nonce() {
        // TODO: add `did:web`, check for other tests as well. Probably should be moved to E2E test.
        for verifier_did_method in VERIFIER_DID_METHODS {
            let relying_party = relying_party(verifier_did_method).await;
            for did_method in ["did:key", "did:jwk"] {
                let case = format!("{verifier_did_method}, {did_method}");
                let wallet = Wallet::with_did_method(did_method).await;
                let built = relying_party
                    .build_request("state", "nonce", Some(dcql_query(&["example-credential"])), None)
                    .await
                    .unwrap();
                let GenericAuthorizationRequest::OID4VP(request) = built.authorization_request else {
                    panic!("no OpenID4VP request");
                };
                let response = |vp_token: serde_json::Value| -> OID4VPAuthorizationResponse {
                    serde_json::from_value(json!({ "vp_token": vp_token, "state": "state" })).unwrap()
                };

                let verified = relying_party
                    .verify_oid4vp_response(
                        &request,
                        &response(wallet.vp_token("nonce", &request.body.client_id).await),
                    )
                    .await
                    .unwrap_or_else(|error| panic!("{case}: {error}"));
                assert_eq!(
                    serde_json::to_value(verified).unwrap(),
                    json!({ "example-credential": [{
                        "@context": ["https://www.w3.org/2018/credentials/v1"],
                        "type": ["VerifiableCredential", "ExampleCredential"],
                        "issuanceDate": "2026-01-01T00:00:00Z",
                        "issuer": wallet.issuer_did().await,
                        "credentialSubject": { "id": wallet.holder_did().await, "example_claim": "example-value" },
                        "expirationDate": "2100-01-01T00:00:00Z",
                    }] }),
                    "{case}"
                );

                let refused = relying_party
                    .verify_oid4vp_response(
                        &request,
                        &response(wallet.vp_token("mismatched-nonce", &request.body.client_id).await),
                    )
                    .await
                    .unwrap_err();
                assert_eq!(
                    refused,
                    "Presentation validation error: presentation: nonce Some(\"mismatched-nonce\") is not \"nonce\"",
                    "{case}"
                );
            }
        }
    }
}
