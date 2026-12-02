//! The values the events and read models of the context hold, and the rules on them that the deciders and the facade
//! share.

pub mod connection;
pub mod document;
pub mod service;

/// The schema of the fixed algorithm of a document, as the HTTP API publishes it.
pub(crate) fn algorithm() -> utoipa::openapi::Object {
    use utoipa::openapi::{schema::SchemaType, ObjectBuilder, Type};

    ObjectBuilder::new()
        .schema_type(SchemaType::Type(Type::String))
        .enum_values(Some(["ES256", "EdDSA"]))
        .build()
}
