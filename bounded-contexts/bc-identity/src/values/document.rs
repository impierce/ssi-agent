//! The values of DID documents: the document as its read model holds it, its status, and the rules on its
//! verification methods that the deciders and the facade share.

use super::algorithm;
use crate::error::DocumentError;
use agent_shared::config::SupportedDidMethod;
use agent_shared::signing_algorithms::CREDENTIAL_SIGNING_ALGORITHMS;
use identity_kit::did::{Context, Did, DidDocument, DidUrl, MethodType, VerificationMaterial, VerificationMethod};
use identity_kit::jose::{Jwk, JwsAlgorithm};
use indexmap::IndexMap;
use jsonwebtoken::Algorithm;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, utoipa::ToSchema)]
pub enum Status {
    SignAndValidate,
    // TODO: Make a distinction between enabling both signing AND validation and just validation.
    // ValidateOnly,
    #[default]
    Disabled,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, utoipa::ToSchema)]
pub struct Document {
    #[serde(rename = "id")]
    pub document_id: String,
    pub document: Option<DidDocument>,
    pub did_method: Option<SupportedDidMethod>,
    // Applicable only for DID documents whose methods mandate a fixed verification algorithm,
    // such as `did:key` and `did:jwk`.
    #[schema(schema_with = algorithm)]
    pub with_fixed_algorithm: Option<Algorithm>,
    #[schema(inline)]
    pub status: Status,
    /// The verification methods of keys that aren't configured issuer keys, such as KMS keys, in the order they were
    /// added.
    #[serde(default)]
    #[schema(value_type = Vec<String>)]
    pub added_verification_methods: Vec<DidUrl>,
    /// The ID in the Key Management System of the key of each added verification method, where it was recorded.
    #[serde(default)]
    #[schema(value_type = std::collections::HashMap<String, String>)]
    pub added_keys: IndexMap<DidUrl, String>,
    /// The verification method selected to sign with, per algorithm. Without one, an algorithm signs with the
    /// configured issuer key.
    #[serde(default)]
    #[schema(value_type = std::collections::HashMap<String, String>)]
    pub signing_methods: IndexMap<JwsAlgorithm, DidUrl>,
}

/// The algorithm the key of `method` names, when `UniCore` signs with it (see [`CREDENTIAL_SIGNING_ALGORITHMS`]).
#[must_use]
pub fn key_algorithm(method: &VerificationMethod) -> Option<JwsAlgorithm> {
    let algorithm = method.public_key_jwk()?.alg()?.parse().ok()?;
    CREDENTIAL_SIGNING_ALGORITHMS.contains(&algorithm).then_some(algorithm)
}

impl Document {
    /// The verification method `public_key` is added to this document as: named by the key's thumbprint, which also
    /// becomes the key's `kid`.
    ///
    /// # Errors
    ///
    /// Fails when there is no document yet, or the key names no algorithm `UniCore` signs with.
    pub fn added_verification_method(&self, public_key: Jwk) -> Result<VerificationMethod, DocumentError> {
        let did = &self.document.as_ref().ok_or(DocumentError::MissingDocumentError)?.id;
        let thumbprint = public_key
            .thumbprint_sha256()
            .map_err(|err| DocumentError::VerificationMethodBuilderError(err.to_string()))?;
        let method = verification_method(did, SupportedDidMethod::Web, &public_key.with_kid(thumbprint))?;
        if key_algorithm(&method).is_none() {
            return Err(DocumentError::NoKeyAlgorithmError(method.id.to_string()));
        }
        Ok(method)
    }
}

/// A `JsonWebKey2020` verification method for `public_key_jwk`. Its fragment is the method-specific identifier for
/// `did:key`, the fragment `did_method` mandates, if any, or else the key's `kid`.
pub(crate) fn verification_method(
    did: &Did,
    did_method: SupportedDidMethod,
    public_key_jwk: &Jwk,
) -> Result<VerificationMethod, DocumentError> {
    let fragment = (did_method == SupportedDidMethod::Key)
        .then_some(did.method_specific_id())
        .or(did_method.fragment())
        .or(public_key_jwk.kid())
        .ok_or_else(|| {
            DocumentError::VerificationMethodBuilderError("an explicit fragment or JWK kid is required".into())
        })?;
    let id = did
        .join(&format!("#{fragment}"))
        .map_err(|err| DocumentError::VerificationMethodBuilderError(err.to_string()))?;

    Ok(VerificationMethod::new(
        id,
        MethodType::JSON_WEB_KEY_2020,
        did.clone(),
        VerificationMaterial::jwk(public_key_jwk),
    ))
}

// TODO: Can we remove this? It does not seem to be required: https://w3c-ccg.github.io/did-method-web/#key-material-and-document-handling
#[must_use]
pub fn get_context(method_type: &MethodType) -> Context {
    match method_type.as_str() {
        "Ed25519VerificationKey2018" => {
            Context::uris([Context::DID_V1, "https://w3id.org/security/suites/ed25519-2018/v1"])
        }
        "JsonWebKey2020" => Context::uris([Context::DID_V1, "https://w3id.org/security/suites/jws-2020/v1"]),
        _ => unimplemented!("Unsupported method type"),
    }
}
