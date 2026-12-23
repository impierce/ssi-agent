//! The access tokens the credential and notification endpoints take, which the authorization context issues: checked
//! as `agent_issuance` checks them (`AccessTokenValidationService`), ported unchanged.

use agent_secret_manager::subject::Subject as Issuer;
use agent_shared::config::{config, get_preferred_did_method, get_preferred_signing_algorithm};
use jsonwebtoken::{decode, Validation};
use oid4vc_core::Sign;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Serialize, Deserialize)]
pub struct AccessTokenClaims {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub exp: u64,
    pub iat: u64,
    pub jti: String,
    // TODO: implement `scope`
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    pub client_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer_state: Option<String>,
}

// TODO: define more specific errors for access token validation.
/// Defines the possible errors that can occur during access token validation.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AccessTokenValidationError {
    #[error("Token is malformed or its signature is invalid")]
    InvalidToken,
    #[error("Failed to resolve the public key for the token's `kid`")]
    KidResolutionError,
}

/// Validates a JWT access token.
///
/// This function checks the token's signature, expiration, issuer and audience.
///
/// # Errors
///
/// If the token is not accepted.
pub async fn validate(issuer: &Issuer, access_token: &str) -> Result<AccessTokenClaims, AccessTokenValidationError> {
    let jwt = jsonwebtoken::decode_header(access_token).map_err(|_| AccessTokenValidationError::InvalidToken)?;
    let algorithm = jwt.alg;
    let kid = jwt.kid.as_ref().ok_or(AccessTokenValidationError::InvalidToken)?;

    // Bind the token to this instance's own issuer verification method: a token signed by any other
    // resolvable key (a foreign `did:jwk`/`did:key`/`did:web`) is rejected before its key is resolved.
    let expected_kid = issuer
        .key_id(
            &get_preferred_did_method().to_string(),
            get_preferred_signing_algorithm(),
        )
        .await
        .ok_or(AccessTokenValidationError::KidResolutionError)?;
    if *kid != expected_kid {
        return Err(AccessTokenValidationError::InvalidToken);
    }

    let public_key_jwk = issuer
        .resolve_public_key(kid)
        .await
        .map_err(|_err| AccessTokenValidationError::KidResolutionError)?;

    let decoding_key = public_key_jwk
        .to_decoding_key()
        .map_err(|_err| AccessTokenValidationError::KidResolutionError)?;

    let public_url = config().public_url.to_string();

    // Setup validation rules. The audience and issuer are the URL of this server.
    let mut validation = Validation::new(algorithm);

    // TODO: Could/should this be DIDs?
    // The audience is the public URL of this server.
    validation.set_audience(&[public_url.as_str()]);

    // TODO: allow external Authorization Servers
    // The issuer is the public URL of this server.
    validation.set_issuer(&[public_url.as_str()]);

    // Decode the token. This checks the signature and standard time-based claims (`exp`).
    let token_data = decode::<AccessTokenClaims>(access_token, &decoding_key, &validation)
        .map_err(|_| AccessTokenValidationError::InvalidToken)?;

    Ok(token_data.claims)
}
