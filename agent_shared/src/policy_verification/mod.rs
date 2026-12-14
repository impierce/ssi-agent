//! Verifying by the Default Verification Policy: which signatures of a credential count, and which algorithms the
//! signatures of a presentation may use.
//!
//! [`PolicyVerification`] is made once per verification, with the algorithms accepted at that moment
//! ([`accepted_algorithms`](crate::algorithm_policies::accepted_algorithms)). It does two things:
//!
//! 1. [`evaluate`](PolicyVerification::evaluate) decides about the issuer's signatures of an SD-JWT, of which a
//!    credential in JWS General JSON Serialization ([`SdJwtJson`]) carries several:
//!    - a signature in an algorithm that is not accepted is ignored: it is not verified, and its key is not resolved;
//!    - every signature in an accepted algorithm must verify;
//!    - at least one signature must be in an accepted algorithm;
//!    - the `kid` of every signature, also of an ignored one, must be a DID URL of the issuer of the credential.
//!
//!    A compact SD-JWT is evaluated the same way, as a credential with one signature.
//! 2. [`verifier`](PolicyVerification::verifier) and [`resolver`](PolicyVerification::resolver) are handed to the
//!    library that runs the remaining checks on the compact form of the first signature (claims, Disclosures, key
//!    binding, validity, status). The verifier refuses every signature in an algorithm that is not accepted, so the
//!    Key Binding JWT and a presentation signed by the holder are held to the same algorithms.
//!
//! The `sd_hash` of a Key Binding JWT covers the compact form of the first signature, so that is the form the library
//! gets, also when the first signature is ignored. The library then asks for the key of that signature and for its
//! verification. Both are answered from the evaluation: the verifier checks the first verified signature in its
//! place, over the same payload, and the resolver answers with the key of that signature. The ignored signature
//! itself is never verified, and its key is never resolved.

use crate::sd_jwt_json::{SdJwtJson, SdJwtJsonError};
use async_trait::async_trait;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use identity_kit::{
    did::{Did, DidUrl},
    jose::{CompactJws, DefaultVerifier, Jwk, JwsAlgorithm, JwsVerifier, VerificationError},
    resolver::{KeyReference, KeyResolutionError, KeyResolver, KeyRole},
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::sync::Arc;
use thiserror::Error;
use utoipa::ToSchema;

#[cfg(feature = "test_utils")]
pub mod test_utils;

/// The most signatures a credential may carry. Every signature in an accepted algorithm costs a key resolution and a
/// verification, so their number is bounded.
pub const MAX_SIGNATURES: usize = 8;

/// The protected header parameters in which the signatures of one credential differ.
const SIGNATURE_PARAMETERS: [&str; 2] = ["alg", "kid"];

/// What the evaluation decided about one signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum SignatureStatus {
    /// In an accepted algorithm, and it verifies with the issuer's key.
    Verified,
    /// In an accepted algorithm, and it does not verify. The credential is rejected.
    Failed,
    /// In an algorithm that is not accepted: not verified.
    Ignored,
}

/// One signature of a credential, as the evaluation found it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct SignatureResult {
    /// The algorithm as the protected header names it, also when this instance doesn't know it.
    pub algorithm: String,
    /// The `kid` of the protected header.
    pub kid: String,
    pub status: SignatureStatus,
    /// Why the signature failed or was ignored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Why the signatures of a credential don't make it acceptable.
#[derive(Debug, Error)]
pub enum SignatureEvaluationError {
    #[error("The credential is not an SD-JWT: {0}")]
    NotAnSdJwt(#[from] SdJwtJsonError),
    #[error("The credential carries {found} signatures, more than the {MAX_SIGNATURES} that are evaluated")]
    TooManySignatures { found: usize },
    #[error("The payload of the credential is not the base64url of a JSON object")]
    InvalidPayload,
    #[error("The credential names no issuer that is a DID: {0}")]
    InvalidIssuer(String),
    #[error("The protected header of signature {index} can't be read: {reason}")]
    InvalidProtectedHeader { index: usize, reason: String },
    #[error("The protected header of signature {index} names no algorithm")]
    MissingAlgorithm { index: usize },
    #[error("The protected header of signature {index} has no `kid`")]
    MissingKid { index: usize },
    #[error("The `kid` of signature {index} is not a DID URL of the issuer `{issuer}`: {reason}")]
    KidNotOfIssuer {
        index: usize,
        issuer: String,
        reason: String,
    },
    #[error("Signature {index}, in algorithm {algorithm}, does not verify: {reason}")]
    SignatureFailed {
        index: usize,
        algorithm: String,
        reason: String,
        signatures: Vec<SignatureResult>,
    },
    #[error(
        "No signature of the credential is in an accepted algorithm: it is signed with {found}, accepted are {accepted}"
    )]
    NoAcceptedSignature {
        found: String,
        accepted: String,
        signatures: Vec<SignatureResult>,
    },
    #[error("The first signature of the credential, which is ignored, can't be read: {0}")]
    UnreadableFirstSignature(String),
    #[error(
        "The protected header of the first signature, which is ignored, differs from the header of a verified \
         signature in more than `alg` and `kid`"
    )]
    FirstHeaderDiffers,
}

impl SignatureEvaluationError {
    /// What the evaluation decided about each signature, when it got that far.
    #[must_use]
    pub fn signatures(&self) -> Option<&[SignatureResult]> {
        match self {
            Self::SignatureFailed { signatures, .. } | Self::NoAcceptedSignature { signatures, .. } => Some(signatures),
            _ => None,
        }
    }
}

/// Why a token is not one the Default Verification Policy lets through.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum TokenAlgorithmError {
    #[error("The header of the token can't be read: {0}")]
    InvalidHeader(String),
    #[error("The token is signed with {algorithm}, which is not an accepted algorithm: accepted are {accepted}")]
    NotAccepted { algorithm: String, accepted: String },
}

/// A credential whose signatures make it acceptable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluatedCredential {
    /// The compact SD-JWT, or SD-JWT+KB, of the first signature: the form the remaining checks run on.
    pub compact: String,
    /// What the evaluation decided about each signature, in the order of the credential.
    pub signatures: Vec<SignatureResult>,
}

/// A verified signature, kept to be checked again in the place of an ignored first signature.
#[derive(Debug, Clone)]
struct Vouching {
    algorithm: JwsAlgorithm,
    signing_input: Vec<u8>,
    signature: Vec<u8>,
    key: Jwk,
}

/// An ignored first signature of an evaluated credential, and the verified signature that stands in for it.
#[derive(Debug, Clone)]
struct StandIn {
    first_key: DidUrl,
    first_signing_input: Vec<u8>,
    first_signature: Vec<u8>,
    vouching: Vouching,
}

/// One verification by the Default Verification Policy: the accepted algorithms, and the credentials evaluated so
/// far.
#[derive(Debug, Clone)]
pub struct PolicyVerification {
    accepted: Vec<JwsAlgorithm>,
    stand_ins: Vec<Arc<StandIn>>,
}

impl PolicyVerification {
    /// A verification that accepts the algorithms `accepted`, the entry of the Default Verification Policy in force.
    #[must_use]
    pub fn new(accepted: Vec<JwsAlgorithm>) -> Self {
        Self {
            accepted,
            stand_ins: Vec::new(),
        }
    }

    /// The accepted algorithms.
    #[must_use]
    pub fn accepted(&self) -> &[JwsAlgorithm] {
        &self.accepted
    }

    /// Checks that the compact JWS `token` names an accepted algorithm.
    ///
    /// For a token whose signature is verified by a library that takes no [`JwsVerifier`] and reads the algorithm
    /// with `jsonwebtoken`, such as an ID token. The header is read the same way here.
    ///
    /// # Errors
    ///
    /// When the header of `token` can't be read, or names an algorithm that is not accepted.
    pub fn check_algorithm(&self, token: &str) -> Result<(), TokenAlgorithmError> {
        let algorithm = jsonwebtoken::decode_header(token)
            .map_err(|error| TokenAlgorithmError::InvalidHeader(error.to_string()))?
            .alg;

        match JwsAlgorithm::try_from(algorithm) {
            Ok(algorithm) if self.accepted.contains(&algorithm) => Ok(()),
            _ => Err(TokenAlgorithmError::NotAccepted {
                algorithm: format!("{algorithm:?}"),
                accepted: names(self.accepted.iter().map(|algorithm| algorithm.as_str())),
            }),
        }
    }

    /// Evaluates the signatures of `credential` as it is presented: an SD-JWT or SD-JWT+KB in JWS General JSON
    /// Serialization, as a JSON object or as the string of one, or in compact serialization, as a string. Keys are
    /// resolved with `resolver`.
    ///
    /// # Errors
    ///
    /// When `credential` is not an SD-JWT, or its signatures don't make it acceptable.
    pub async fn evaluate_value<R: KeyResolver + ?Sized>(
        &mut self,
        credential: &Value,
        resolver: &R,
    ) -> Result<EvaluatedCredential, SignatureEvaluationError> {
        match credential {
            Value::String(credential) => self.evaluate_str(credential, resolver).await,
            credential => self.evaluate(&SdJwtJson::from_value(credential)?, resolver).await,
        }
    }

    /// Evaluates the signatures of `credential`, an SD-JWT or SD-JWT+KB in JWS General JSON Serialization or in
    /// compact serialization. Keys are resolved with `resolver`.
    ///
    /// # Errors
    ///
    /// When `credential` is not an SD-JWT, or its signatures don't make it acceptable.
    pub async fn evaluate_str<R: KeyResolver + ?Sized>(
        &mut self,
        credential: &str,
        resolver: &R,
    ) -> Result<EvaluatedCredential, SignatureEvaluationError> {
        if SdJwtJson::is_json(credential) {
            self.evaluate(&SdJwtJson::parse(credential)?, resolver).await
        } else {
            let mut evaluated = self
                .evaluate(&SdJwtJson::from_compact(&[credential])?, resolver)
                .await?;
            // What the holder presented, byte for byte: the `sd_hash` of a Key Binding JWT covers it.
            credential.clone_into(&mut evaluated.compact);
            Ok(evaluated)
        }
    }

    /// Evaluates the signatures of `credential`. Keys are resolved with `resolver`.
    ///
    /// The remaining checks then run on [`EvaluatedCredential::compact`], with [`verifier`](Self::verifier) and
    /// [`resolver`](Self::resolver) of this verification.
    ///
    /// # Errors
    ///
    /// When the signatures of `credential` don't make it acceptable.
    pub async fn evaluate<R: KeyResolver + ?Sized>(
        &mut self,
        credential: &SdJwtJson,
        resolver: &R,
    ) -> Result<EvaluatedCredential, SignatureEvaluationError> {
        let compact = credential
            .compact(0)
            .ok_or(SignatureEvaluationError::NotAnSdJwt(SdJwtJsonError::NoSignature))?;
        if credential.signatures.len() > MAX_SIGNATURES {
            return Err(SignatureEvaluationError::TooManySignatures {
                found: credential.signatures.len(),
            });
        }

        let issuer = issuer(&credential.payload)?;
        let named = credential
            .signatures
            .iter()
            .enumerate()
            .map(|(index, signature)| NamedSignature::read(index, &signature.protected, &issuer))
            .collect::<Result<Vec<_>, _>>()?;

        let now = chrono::Utc::now().timestamp();
        let mut signatures = Vec::with_capacity(named.len());
        let mut vouching: Option<(usize, Vouching)> = None;
        let mut failed: Option<(usize, String)> = None;
        for (index, signature) in named.iter().enumerate() {
            let (status, reason) = match signature.accepted_algorithm(&self.accepted) {
                None => (
                    SignatureStatus::Ignored,
                    Some("The Default Verification Policy does not accept this algorithm".to_owned()),
                ),
                Some(algorithm) => match verify(credential, index, algorithm, &signature.key, resolver, now).await {
                    Ok(verified) => {
                        vouching.get_or_insert((index, verified));
                        (SignatureStatus::Verified, None)
                    }
                    Err(reason) => {
                        failed.get_or_insert((index, reason.clone()));
                        (SignatureStatus::Failed, Some(reason))
                    }
                },
            };
            signatures.push(SignatureResult {
                algorithm: signature.algorithm.clone(),
                kid: signature.kid.clone(),
                status,
                reason,
            });
        }

        if let Some((index, reason)) = failed {
            return Err(SignatureEvaluationError::SignatureFailed {
                index,
                algorithm: named[index].algorithm.clone(),
                reason,
                signatures,
            });
        }
        let Some((vouching_index, vouching)) = vouching else {
            return Err(SignatureEvaluationError::NoAcceptedSignature {
                found: names(named.iter().map(|signature| signature.algorithm.as_str())),
                accepted: names(self.accepted.iter().map(|algorithm| algorithm.as_str())),
                signatures,
            });
        };

        if vouching_index != 0 {
            self.stand_ins.push(Arc::new(stand_in(
                credential,
                &named[0],
                &named[vouching_index],
                vouching,
            )?));
        }

        Ok(EvaluatedCredential { compact, signatures })
    }

    /// Verifies signatures for the library that runs the remaining checks: it refuses an algorithm that is not
    /// accepted, and answers for the ignored first signature of the credentials evaluated so far.
    #[must_use]
    pub fn verifier(&self) -> PolicyVerifier {
        PolicyVerifier {
            accepted: self.accepted.clone(),
            stand_ins: self.stand_ins.clone(),
        }
    }

    /// Resolves keys with `inner` for the library that runs the remaining checks, and answers for the key of the
    /// ignored first signature of the credentials evaluated so far.
    #[must_use]
    pub fn resolver<R: KeyResolver>(&self, inner: R) -> PolicyResolver<R> {
        PolicyResolver {
            inner,
            stand_ins: self.stand_ins.clone(),
        }
    }
}

/// What the protected header of one signature names.
struct NamedSignature {
    algorithm: String,
    kid: String,
    /// The verification method `kid` names.
    key: DidUrl,
    header: Map<String, Value>,
}

impl NamedSignature {
    fn read(index: usize, protected: &str, issuer: &Did) -> Result<Self, SignatureEvaluationError> {
        let invalid = |reason: String| SignatureEvaluationError::InvalidProtectedHeader { index, reason };
        let json = URL_SAFE_NO_PAD
            .decode(protected)
            .map_err(|error| invalid(error.to_string()))?;
        let header: Map<String, Value> = serde_json::from_slice(&json).map_err(|error| invalid(error.to_string()))?;

        let algorithm = header
            .get("alg")
            .and_then(Value::as_str)
            .ok_or(SignatureEvaluationError::MissingAlgorithm { index })?
            .to_owned();
        let kid = header
            .get("kid")
            .and_then(Value::as_str)
            .ok_or(SignatureEvaluationError::MissingKid { index })?
            .to_owned();
        let key = issuer_key(&kid, issuer).map_err(|reason| SignatureEvaluationError::KidNotOfIssuer {
            index,
            issuer: issuer.to_string(),
            reason,
        })?;

        Ok(Self {
            algorithm,
            kid,
            key,
            header,
        })
    }

    /// The algorithm of this signature, when it is one of `accepted`.
    fn accepted_algorithm(&self, accepted: &[JwsAlgorithm]) -> Option<JwsAlgorithm> {
        self.algorithm
            .parse::<JwsAlgorithm>()
            .ok()
            .filter(|algorithm| accepted.contains(algorithm))
    }

    /// The protected header without the parameters in which the signatures of one credential differ.
    fn shared_header(&self) -> Map<String, Value> {
        let mut header = self.header.clone();
        for parameter in SIGNATURE_PARAMETERS {
            header.remove(parameter);
        }
        header
    }
}

/// The issuer of the credential with the base64url `payload`: its `iss`, or else the `issuer` of a credential in the
/// W3C data model.
fn issuer(payload: &str) -> Result<Did, SignatureEvaluationError> {
    let json = URL_SAFE_NO_PAD
        .decode(payload)
        .map_err(|_| SignatureEvaluationError::InvalidPayload)?;
    let claims: Map<String, Value> =
        serde_json::from_slice(&json).map_err(|_| SignatureEvaluationError::InvalidPayload)?;

    let issuer = match (claims.get("iss"), claims.get("issuer")) {
        (Some(iss), _) => iss.as_str(),
        (None, Some(issuer)) => issuer.as_str().or_else(|| issuer.get("id").and_then(Value::as_str)),
        (None, None) => None,
    }
    .ok_or_else(|| SignatureEvaluationError::InvalidIssuer("the payload has no `iss` or `issuer`".to_owned()))?;

    Did::parse(issuer).map_err(|error| SignatureEvaluationError::InvalidIssuer(error.to_string()))
}

/// The verification method of `issuer` that `kid` names: an absolute DID URL of `issuer`, or a fragment of it. A path
/// or a query could select another version of the DID document, so neither is accepted.
fn issuer_key(kid: &str, issuer: &Did) -> Result<DidUrl, String> {
    let key = if kid.starts_with('#') {
        issuer.join(kid).map_err(|error| error.to_string())?
    } else {
        DidUrl::parse(kid).map_err(|error| error.to_string())?
    };

    if key.did() != issuer {
        return Err(format!("it is of `{}`", key.did()));
    }
    if key.path().is_some() || key.query().is_some() {
        return Err("it carries a path or DID parameters".to_owned());
    }
    Ok(key)
}

/// Verifies signature `index` of `credential` with the key of the issuer that `key` names. The reason when it does
/// not verify.
async fn verify<R: KeyResolver + ?Sized>(
    credential: &SdJwtJson,
    index: usize,
    algorithm: JwsAlgorithm,
    key: &DidUrl,
    resolver: &R,
    now: i64,
) -> Result<Vouching, String> {
    let jwt = credential
        .compact_jwt(index)
        .ok_or_else(|| "The credential has no such signature".to_owned())?;
    let jws = CompactJws::decode(&jwt).map_err(|error| error.to_string())?;
    if jws.alg() != algorithm {
        return Err(format!("The protected header names {} as well", jws.alg()));
    }
    let key = resolver
        .resolve_key_at(&KeyReference::DidUrl(key.clone()), KeyRole::Issuer, now)
        .await
        .map_err(|error| error.to_string())?;
    jws.verify(&DefaultVerifier, &key).map_err(|error| error.to_string())?;

    Ok(Vouching {
        algorithm,
        signing_input: jws.signing_input().to_vec(),
        signature: jws.signature().to_vec(),
        key,
    })
}

/// The stand-in for the ignored `first` signature of `credential`, whose signature `vouching` verified.
///
/// The library reads the protected header of the first signature, which no verified signature protects. So it must
/// say what the header of the verified signature says, apart from the algorithm and the key.
fn stand_in(
    credential: &SdJwtJson,
    first: &NamedSignature,
    verified: &NamedSignature,
    vouching: Vouching,
) -> Result<StandIn, SignatureEvaluationError> {
    let jwt = credential
        .compact_jwt(0)
        .ok_or(SignatureEvaluationError::NotAnSdJwt(SdJwtJsonError::NoSignature))?;
    let jws = CompactJws::decode(&jwt)
        .map_err(|error| SignatureEvaluationError::UnreadableFirstSignature(error.to_string()))?;
    if first.shared_header() != verified.shared_header() {
        return Err(SignatureEvaluationError::FirstHeaderDiffers);
    }

    Ok(StandIn {
        first_key: first.key.clone(),
        first_signing_input: jws.signing_input().to_vec(),
        first_signature: jws.signature().to_vec(),
        vouching,
    })
}

fn names<'a>(algorithms: impl Iterator<Item = &'a str>) -> String {
    let names: Vec<&str> = algorithms.collect();
    if names.is_empty() {
        "none".to_owned()
    } else {
        names.join(", ")
    }
}

/// Verifies signatures by the Default Verification Policy, with [`DefaultVerifier`]. See
/// [`PolicyVerification::verifier`].
#[derive(Debug, Clone)]
pub struct PolicyVerifier {
    accepted: Vec<JwsAlgorithm>,
    stand_ins: Vec<Arc<StandIn>>,
}

impl JwsVerifier for PolicyVerifier {
    fn verify(
        &self,
        alg: JwsAlgorithm,
        signing_input: &[u8],
        signature: &[u8],
        key: &Jwk,
    ) -> Result<(), VerificationError> {
        // The ignored first signature of an evaluated credential: the verified signature over the same payload is
        // checked in its place, with its own key.
        let stand_in = self
            .stand_ins
            .iter()
            .find(|stand_in| stand_in.first_signing_input == signing_input && stand_in.first_signature == signature);
        if let Some(stand_in) = stand_in {
            let vouching = &stand_in.vouching;
            return DefaultVerifier.verify(
                vouching.algorithm,
                &vouching.signing_input,
                &vouching.signature,
                &vouching.key,
            );
        }

        if !self.accepted.contains(&alg) {
            return Err(VerificationError::UnsupportedAlgorithm(alg));
        }
        DefaultVerifier.verify(alg, signing_input, signature, key)
    }
}

/// Resolves keys for the library that runs the remaining checks. See [`PolicyVerification::resolver`].
#[derive(Debug, Clone)]
pub struct PolicyResolver<R> {
    inner: R,
    stand_ins: Vec<Arc<StandIn>>,
}

impl<R> PolicyResolver<R> {
    /// The key that stands in for `key`, when `key` is the issuer's key of an ignored first signature.
    fn stand_in(&self, key: &KeyReference, role: KeyRole) -> Option<Jwk> {
        let KeyReference::DidUrl(url) = key else {
            return None;
        };
        if role != KeyRole::Issuer {
            return None;
        }
        self.stand_ins
            .iter()
            .find(|stand_in| stand_in.first_key == *url)
            .map(|stand_in| stand_in.vouching.key.clone())
    }
}

#[async_trait]
impl<R: KeyResolver> KeyResolver for PolicyResolver<R> {
    async fn resolve_key(&self, key: &KeyReference, role: KeyRole) -> Result<Jwk, KeyResolutionError> {
        match self.stand_in(key, role) {
            Some(jwk) => Ok(jwk),
            None => self.inner.resolve_key(key, role).await,
        }
    }

    async fn resolve_key_at(&self, key: &KeyReference, role: KeyRole, now: i64) -> Result<Jwk, KeyResolutionError> {
        match self.stand_in(key, role) {
            Some(jwk) => Ok(jwk),
            None => self.inner.resolve_key_at(key, role, now).await,
        }
    }
}

#[cfg(test)]
mod tests;
