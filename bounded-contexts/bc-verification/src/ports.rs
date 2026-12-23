//! What the verification context asks outside: the instance as relying party, which builds requests with its DID and
//! the configuration, signs request objects with its keys, and verifies the ID tokens and VP tokens of wallets, which
//! resolves their keys and fetches the status lists of presented credentials.

use crate::generic_oid4vc::{
    GenericAuthorizationRequest, OID4VPAuthorizationRequest, OID4VPAuthorizationResponse, SIOPv2AuthorizationRequest,
    SIOPv2AuthorizationResponse,
};
use async_trait::async_trait;
use oid4vp::dcql::dcql_query::DcqlQuery;
use oid4vp::token::vp_token_validator::DecodedVpToken;

/// A request as the relying party built it, before it is created.
#[derive(Clone, Debug, PartialEq)]
pub struct BuiltRequest {
    pub authorization_request: GenericAuthorizationRequest,
    /// The request by reference: `openid://?client_id=<client ID>&request_uri=<request URI>`.
    pub form_url_encoded_authorization_request: String,
}

/// The instance as relying party. Each failure is a message, which may carry values of a response and is not logged
/// but as a sensitive value.
#[async_trait]
pub trait RelyingParty: Send + Sync {
    /// The request named `state` with `nonce`: an `OpenID4VP` request with `dcql_query` and `alternative_response_mode`
    /// instead of `direct_post`, or without a query a `SIOPv2` request, with its request by reference, with the DID of
    /// the instance and the values of the configuration.
    async fn build_request(
        &self,
        state: &str,
        nonce: &str,
        dcql_query: Option<DcqlQuery>,
        alternative_response_mode: Option<String>,
    ) -> Result<BuiltRequest, String>;

    /// The request object of `request`, a JWT signed by the instance.
    async fn sign_request_object(&self, request: &GenericAuthorizationRequest) -> Result<String, String>;

    /// Whether the ID token of `response` verifies against `request`: signature, `nonce`, `aud` and `exp`.
    async fn verify_siopv2_response(
        &self,
        request: &SIOPv2AuthorizationRequest,
        response: &SIOPv2AuthorizationResponse,
    ) -> Result<(), String>;

    /// The decoded VP token of `response`, if it answers `request`.
    async fn verify_oid4vp_response(
        &self,
        request: &OID4VPAuthorizationRequest,
        response: &OID4VPAuthorizationResponse,
    ) -> Result<DecodedVpToken, String>;
}
