use crate::v0::events::openapi::Webhooks;
use utoipa::{
    openapi::{path::Operation, Response},
    Modify, OpenApi,
};

#[derive(OpenApi)]
#[openapi(
    info(title = "UniCore HTTP API", license(name = "Apache 2.0"),),
    external_docs(
        description = "Official UniCore documentation",
        url = "https://docs.impierce.com/unicore"
    ),
    servers(
        (url = "http://localhost:3033", description = "Local development")
    ),
    modifiers(&Webhooks, &RequestBodyRejections),
    nest(
        (path = "/v0", api = crate::v0::configuration::ConfigurationApi),
        (path = "/v0", api = crate::v0::holder::openapi::HolderApi),
        (path = "/v0", api = crate::v0::events::openapi::EventsApi),
        (path = "/v0", api = crate::v0::identity::connections::openapi::ConnectionsApi),
        (path = "/v0", api = crate::v0::identity::openapi::IdentityApi),
        (path = "/v0", api = crate::v0::issuance::openapi::IssuanceApi),
        (path = "/v0", api = crate::v0::templates::openapi::TemplatesApi),
        (path = "/v0", api = crate::v0::library::catalog::openapi::CatalogsApi),
        (path = "/v0", api = crate::v0::kms::openapi::KmsApi),
        (path = "/v0", api = crate::v0::verification::openapi::VerificationApi),
        (path = "/public", api = crate::public::openapi::PublicApi),
    )
)]
pub struct ApiDoc;

/// Documents the rejections of [`JsonBody`](crate::extractors::JsonBody) on every operation that takes a request body,
/// unless the operation describes them itself.
struct RequestBodyRejections;

impl Modify for RequestBodyRejections {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        let operations = openapi.paths.paths.values_mut().flat_map(|path_item| {
            [&mut path_item.post, &mut path_item.put, &mut path_item.patch]
                .into_iter()
                .flatten()
        });

        for operation in operations.filter(|operation: &&mut Operation| operation.request_body.is_some()) {
            for (status, description) in [
                ("400", "Malformed JSON request body"),
                (
                    "413",
                    "Request body larger than `max_request_body_bytes` (2 MiB by default)",
                ),
                (
                    "415",
                    "Missing or unsupported `Content-Type`; the request body must be `application/json`",
                ),
                ("422", "Request body does not match the expected schema"),
            ] {
                operation
                    .responses
                    .responses
                    .entry(status.to_string())
                    .or_insert_with(|| Response::new(description).into());
            }
        }
    }
}

/// The tag that every operation of [`ProtocolApi`] carries after the tag of its standard, since client generators
/// group operations by their first tag.
pub const PROTOCOL_TAG: &str = "Protocol";

/// The standardized protocol endpoints, which are only part of the full OpenAPI document.
#[derive(OpenApi)]
#[openapi(tags(
    (name = PROTOCOL_TAG, description = "Endpoints defined by external standards, used by wallets, verifiers and resolvers."),
    (name = "DID", description = "Resolve the DID documents and domain linkage of this application."),
    (name = "OAuth 2.0", description = "Authorize wallets through the OAuth 2.0 authorization server."),
    (name = "OpenID4VCI", description = "Issue and receive credentials with OpenID for Verifiable Credential Issuance."),
    (name = "OID4VP / SIOPv2", description = "Request and verify presentations with OpenID for Verifiable Presentations and Self-Issued OpenID Provider v2."),
    (name = "Status List", description = "Retrieve credential status lists as defined by OAuth Token Status List."),
    (name = "SD-JWT VC", description = "Retrieve SD-JWT VC type metadata."),
))]
struct ProtocolTags;

pub struct ProtocolApi;

impl OpenApi for ProtocolApi {
    fn openapi() -> utoipa::openapi::OpenApi {
        [
            crate::v0::identity::openapi::IdentityProtocolApi::openapi(),
            crate::v0::issuance::openapi::IssuanceProtocolApi::openapi(),
            crate::v0::authorization::openapi::AuthorizationProtocolApi::openapi(),
            crate::v0::holder::openapi::HolderProtocolApi::openapi(),
            crate::v0::verification::openapi::VerificationProtocolApi::openapi(),
        ]
        .into_iter()
        .fold(ProtocolTags::openapi(), utoipa::openapi::OpenApi::merge_from)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    /// Components are merged by name, so two different schemas registered under one name silently replace each other.
    #[test]
    fn component_names_are_unambiguous() {
        let documents = [
            crate::v0::configuration::ConfigurationApi::openapi(),
            crate::v0::holder::openapi::HolderApi::openapi(),
            crate::v0::events::openapi::EventsApi::openapi(),
            crate::v0::identity::connections::openapi::ConnectionsApi::openapi(),
            crate::v0::identity::openapi::IdentityApi::openapi(),
            crate::v0::issuance::openapi::IssuanceApi::openapi(),
            crate::v0::templates::openapi::TemplatesApi::openapi(),
            crate::v0::library::catalog::openapi::CatalogsApi::openapi(),
            crate::v0::kms::openapi::KmsApi::openapi(),
            crate::v0::verification::openapi::VerificationApi::openapi(),
            crate::public::openapi::PublicApi::openapi(),
            ProtocolApi::openapi(),
        ];

        let mut schemas = BTreeMap::new();
        let mut ambiguous = Vec::new();
        for (name, schema) in documents.into_iter().flat_map(|document| {
            document
                .components
                .map(|components| components.schemas)
                .unwrap_or_default()
        }) {
            let schema = serde_json::to_value(schema).unwrap();
            match schemas.get(&name) {
                Some(existing) if *existing != schema => ambiguous.push(name),
                Some(_) => {}
                None => {
                    schemas.insert(name, schema);
                }
            }
        }

        assert!(ambiguous.is_empty(), "ambiguous component names: {ambiguous:?}");
    }

    /// The operations that write and do not answer a conflict of a write with `503`, and why.
    const WITHOUT_CONFLICT_RESPONSE: [(&str, &str); 6] = [
        ("auth_token", "answers a conflict with `500`"),
        (
            "post_consent",
            "answers a conflict as a consent that is decided already, with `400`",
        ),
        ("openid4vci_nonce", "answers every failure with `500`"),
        (
            "create_credentials_batch",
            "reports a conflict in the row whose write it is",
        ),
        ("verify_credentials_batch", "executes no command"),
        ("test_key_provider_connection", "executes no command"),
    ];

    /// The `GET` operations that execute a command and answer a conflict of its write with `503`.
    const READS_WITH_CONFLICT_RESPONSE: [&str; 1] = ["credential_offer"];

    /// The operations that change an event publisher. Their `503` is also that of an application without the event
    /// publishing context, which their description names.
    const EVENT_PUBLISHER_COMMANDS: [&str; 5] = [
        "activate_event_publisher",
        "create_event_publisher",
        "deactivate_event_publisher",
        "delete_event_publisher",
        "update_event_publisher",
    ];

    /// The operations that describe their `503` in their own words, since their conflict is not, or not only, that of
    /// one write with another.
    const WITH_OWN_CONFLICT_DESCRIPTION: [&str; 11] = [
        "add_key_provider",
        "add_templates_to_catalog",
        "adopt_key",
        "auth_par",
        "create_authorization_request",
        "create_key",
        "delete_key",
        "openid4vci_credential",
        "openid4vci_notification",
        "redirect",
        "remove_key_provider",
    ];

    /// The operations with their method and the description of their `503` response, if they document one, by
    /// operation ID.
    fn operations() -> BTreeMap<String, (&'static str, Option<String>)> {
        [ApiDoc::openapi(), ProtocolApi::openapi()]
            .into_iter()
            .flat_map(|document| document.paths.paths.into_values())
            .flat_map(|path_item| {
                [
                    ("GET", path_item.get),
                    ("POST", path_item.post),
                    ("PUT", path_item.put),
                    ("PATCH", path_item.patch),
                    ("DELETE", path_item.delete),
                ]
            })
            .filter_map(|(method, operation)| {
                let operation = operation?;
                let description_of_503 = match operation.responses.responses.get("503") {
                    Some(utoipa::openapi::RefOr::T(response)) => Some(response.description.clone()),
                    Some(utoipa::openapi::RefOr::Ref(reference)) => Some(reference.ref_location.clone()),
                    None => None,
                };
                Some((operation.operation_id?, (method, description_of_503)))
            })
            .collect()
    }

    #[test]
    fn every_operation_that_executes_a_command_documents_the_conflict_response() {
        let operations = operations();
        let excepted = |operation_id: &str| WITHOUT_CONFLICT_RESPONSE.iter().any(|(id, _)| *id == operation_id);

        let undocumented: Vec<_> = operations
            .iter()
            .filter(|(operation_id, (method, description_of_503))| {
                let writes = *method != "GET" || READS_WITH_CONFLICT_RESPONSE.contains(&operation_id.as_str());
                writes && description_of_503.is_none() && !excepted(operation_id)
            })
            .map(|(operation_id, _)| operation_id)
            .collect();
        assert!(
            undocumented.is_empty(),
            "operations that write without a `503` response, {}: {undocumented:?}",
            undocumented.len()
        );

        for (operation_id, reason) in WITHOUT_CONFLICT_RESPONSE {
            assert_eq!(
                operations
                    .get(operation_id)
                    .map(|(_, description_of_503)| description_of_503.is_some()),
                Some(false),
                "`{operation_id}` {reason}, so it documents no `503`"
            );
        }
        for operation_id in READS_WITH_CONFLICT_RESPONSE {
            assert!(
                operations.contains_key(operation_id),
                "`{operation_id}` is an operation"
            );
        }
    }

    /// A `503` response is described as the conflict of a write in the shared words, unless the operation is listed
    /// with a description of its own.
    #[test]
    fn every_conflict_response_has_the_shared_description_or_a_listed_one_of_its_own() {
        use crate::error::AGGREGATE_CONFLICT_RESPONSE;
        use crate::v0::events::EVENT_PUBLISHER_UNAVAILABLE_RESPONSE;

        for problem_type in ["persistence#aggregate-conflict", "events#event-publishing-unavailable"] {
            assert!(
                EVENT_PUBLISHER_UNAVAILABLE_RESPONSE.contains(problem_type),
                "{problem_type}"
            );
        }

        let operations = operations();
        let described_otherwise: Vec<_> = operations
            .iter()
            .filter_map(|(operation_id, (_, description_of_503))| {
                Some((operation_id.as_str(), description_of_503.as_deref()?))
            })
            .filter(|(operation_id, description)| {
                if EVENT_PUBLISHER_COMMANDS.contains(operation_id) {
                    *description != EVENT_PUBLISHER_UNAVAILABLE_RESPONSE
                } else if WITH_OWN_CONFLICT_DESCRIPTION.contains(operation_id) {
                    description.is_empty() || *description == AGGREGATE_CONFLICT_RESPONSE
                } else {
                    *description != AGGREGATE_CONFLICT_RESPONSE
                }
            })
            .collect();
        assert!(
            described_otherwise.is_empty(),
            "`503` responses with another description than expected, {}: {described_otherwise:#?}",
            described_otherwise.len()
        );

        for operation_id in EVENT_PUBLISHER_COMMANDS.iter().chain(&WITH_OWN_CONFLICT_DESCRIPTION) {
            assert!(
                operations
                    .get(*operation_id)
                    .is_some_and(|(_, description_of_503)| description_of_503.is_some()),
                "`{operation_id}` is an operation that documents `503`"
            );
        }
    }
}
