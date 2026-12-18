//! The algorithms UniCore signs credentials with, as IdentityKit names them.

use identity_kit::jose::JwsAlgorithm;
use utoipa::openapi::{schema::SchemaType, Object, ObjectBuilder, Type};

/// Every algorithm UniCore signs credentials with: the ones of the configured issuer keys, then ML-DSA, whose keys
/// only the Key Management System holds. Templates, DID documents and the Key Management System accept no others.
pub const CREDENTIAL_SIGNING_ALGORITHMS: [JwsAlgorithm; 5] = [
    JwsAlgorithm::ES256,
    JwsAlgorithm::EdDSA,
    JwsAlgorithm::MlDsa44,
    JwsAlgorithm::MlDsa65,
    JwsAlgorithm::MlDsa87,
];

/// The [`CREDENTIAL_SIGNING_ALGORITHMS`] a `jwt_vc_json` credential is signed with: `jsonwebtoken` signs those
/// credentials and has no ML-DSA.
pub const JWT_VC_JSON_SIGNING_ALGORITHMS: [JwsAlgorithm; 2] = [JwsAlgorithm::ES256, JwsAlgorithm::EdDSA];

/// The OpenAPI schema of one of [`CREDENTIAL_SIGNING_ALGORITHMS`]: a string enum of their names, in that order.
pub fn credential_signing_algorithm_schema() -> Object {
    ObjectBuilder::new()
        .schema_type(SchemaType::Type(Type::String))
        .enum_values(Some(CREDENTIAL_SIGNING_ALGORITHMS.map(JwsAlgorithm::as_str)))
        .build()
}
