use async_trait::async_trait;
use bc_authorization::ports::{OpenId4VpPresentationService, PresentationRequestError};
use bc_verification::access::Access;
use bc_verification::error::AuthorizationRequestError;
use bc_verification::facade::{Verification, VerificationError};
use bc_verification::generic_oid4vc::GenericAuthorizationResponse;
use eventsourcingdb::StoreFailure;
use oid4vp::dcql::dcql_query::{ClaimQuery, CredentialQuery, CredentialQueryId, DcqlQuery, Format, MetaTypes};
use std::sync::Arc;

/// This adapter bridges `bc-verification` functionality which is needed in `bc-authorization` during the interactive authorization flow, specifically for handling openID4VP presentation requests and responses.
pub struct VerificationAuthorizationAdapter {
    verification: Arc<Verification>,
    /// The DCQL query of the requests, `None` for that of [`eduid_dcql_query`].
    dcql_query: Option<DcqlQuery>,
}

impl VerificationAuthorizationAdapter {
    #[must_use]
    pub fn new(verification: Arc<Verification>) -> Self {
        Self {
            verification,
            dcql_query: None,
        }
    }

    /// The adapter with `dcql_query` instead of the query of the eduID credentials, for tests that present credentials
    /// the wallet of the tests holds.
    #[cfg(feature = "test_utils")]
    #[must_use]
    pub fn with_dcql_query(verification: Arc<Verification>, dcql_query: DcqlQuery) -> Self {
        Self {
            verification,
            dcql_query: Some(dcql_query),
        }
    }
}

/// The DCQL query of the requests of interactive authorizations: the eduID and Entitlement credentials.
fn eduid_dcql_query() -> anyhow::Result<DcqlQuery> {
    // TODO: Make claims and credential formats configurable by the client, rather than hardcoded.
    // Currently only applicable when `enable_interactive_authorization_flow` is true. When false,
    // the authorization server defaults to the Authorization Code flow.
    // The hardcoded claims below are set to request the EduID and Entitlement credentials.
    let eduid_claims: Vec<ClaimQuery> = serde_json::from_value(serde_json::json!([
        {"path": ["name"]},
        {"path": ["given_name"]},
        {"path": ["family_name"]},
        {"path": ["email"]},
        {"path": ["eduperson_scoped_affiliation"]},
        {"path": ["eduperson_assurance"]},
        {"path": ["is_student"]},
        {"path": ["is_faculty"]},
        {"path": ["is_member"]},
        {"path": ["is_staff"]},
        {"path": ["is_alum"]},
        {"path": ["is_affiliate"]},
        {"path": ["is_employee"]},
        {"path": ["is_library-walk-in"]}
    ]))?;

    let entitlement_claims: Vec<ClaimQuery> = serde_json::from_value(serde_json::json!([
        {"path": ["entitlement"]},
    ]))?;

    Ok(DcqlQuery {
        credentials: vec![
            CredentialQuery {
                id: CredentialQueryId::try_new("eduID").unwrap(),
                format: Format::DcSdJwt,
                multiple: None,
                meta: MetaTypes::SdJwtMeta {
                    vct_values: vec!["https://issuer.pilots.eduid.nl/vct/eduid".to_string()],
                },
                trusted_authorities: None,
                require_cryptographic_holder_binding: None,
                claims: Some(eduid_claims),
                claim_sets: None,
            },
            CredentialQuery {
                id: CredentialQueryId::try_new("Entitlement").unwrap(),
                format: Format::DcSdJwt,
                multiple: None,
                meta: MetaTypes::SdJwtMeta {
                    vct_values: vec!["https://issuer.pilots.eduid.nl/vct/entitlement".to_string()],
                },
                trusted_authorities: None,
                require_cryptographic_holder_binding: None,
                claims: Some(entitlement_claims),
                claim_sets: None,
            },
        ],
        credential_sets: None,
    })
}

#[async_trait]
impl OpenId4VpPresentationService for VerificationAuthorizationAdapter {
    async fn create_openid4vp_presentation_request(
        &self,
        state: String,
    ) -> Result<serde_json::Value, PresentationRequestError> {
        let dcql_query = match &self.dcql_query {
            Some(dcql_query) => dcql_query.clone(),
            None => eduid_dcql_query().map_err(PresentationRequestError::Other)?,
        };

        // The verification context generates the nonce, creates the request as `Caller::Internal`, and answers with it as
        // written.
        let mut authorization_request = self
            .verification
            .create_openid4vp_request(&Access::internal(), &state, dcql_query)
            .await
            .map_err(|error| match error {
                VerificationError::Refused(AuthorizationRequestError::TooLarge) => PresentationRequestError::TooLarge,
                VerificationError::Store(StoreFailure::Conflict) => PresentationRequestError::Conflict,
                other => PresentationRequestError::Other(other.into()),
            })?;

        // Normal OID4VP flows would use "direct_post" response mode, which this value is by default, but since this is an interactive authorization flow the "iae_post" response mode must be used. Spec: https://openid.github.io/OpenID4VCI/openid-4-verifiable-credential-issuance-1_1-wg-draft.html#section-6.2.1.1
        authorization_request.body.extension.response_mode = "iae_post".to_string();

        Ok(serde_json::json!(authorization_request))
    }

    async fn verify_openid4vp_response(&self, response: serde_json::Value) -> anyhow::Result<()> {
        let authorization_response: GenericAuthorizationResponse = serde_json::from_value(response)?;

        if authorization_response.state().is_none() {
            return Err(anyhow::anyhow!("Authorization response is missing `state` parameter"));
        }
        let GenericAuthorizationResponse::OID4VP(authorization_response) = authorization_response else {
            return Err(anyhow::anyhow!("Authorization response is no OpenID4VP response"));
        };

        // TODO: perhaps this is a good place to invalidate the `state` parameter after it's used, to prevent replay attacks? See comment under `submit_openid4vp_response` in `bounded-contexts/bc-authorization/src/request.rs` as well.

        self.verification
            .verify_openid4vp_response(&Access::internal(), authorization_response)
            .await?;

        Ok(())
    }
}
