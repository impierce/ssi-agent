//! Checks the aggregates and views of this crate against the model of the `identity` bounded context under
//! `model/identity`: their command and event names (layer 1), the scenarios of the aggregates' features (layer 2), run
//! with the `cqrs-es` test framework, and those of the read models' features (layer 3), answered by the HTTP API of
//! `agent_api_http`, or, for a query without a route, as the code that asks it reads the views.
//!
//! The model describes this crate as it is, so there are no known differences.

use crate::document::{aggregate::Document, command::DocumentCommand, event::DocumentEvent};
use crate::profile::{aggregate::Profile, command::ProfileCommand, event::ProfileEvent};
use crate::services::IdentityServices;
use agent_shared::conformance::{from_data, CqrsAdapter};
use agent_shared::custom_queries::ListAllQuery;
use agent_shared::generic_query::generic_query;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use cqrs_es::{Aggregate, EventEnvelope, Query as _, View};
use model_conformance::model::Names;
use model_conformance::scenario::from_tagged;
use model_conformance::{
    assert_coverage, assert_inventory, assert_inventory_except, assert_scenario_data, run_features,
    run_read_model_features, Fixtures, Inventory, Message, Model, ReadModelAdapter, ScopedMessage, Tested,
};
use serde::de::DeserializeOwned;
use serde_json::Value;
use shared_kernel::test_utils::in_memory::MemViewRepository;
use std::any::type_name;
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use strum::VariantNames as _;
use tower::ServiceExt as _;

const IDENTITY: &str = "identity";
const PROFILE: &str = "profile";
const DOCUMENT: &str = "document";

/// The aggregates of the `identity` bounded context, by their name in the model. Each has a name inventory test and a
/// scenario test below.
const AGGREGATES: [&str; 2] = [PROFILE, DOCUMENT];

/// The read models of the `identity` bounded context, by their name in the model. Each has a scenario test below.
const READ_MODELS: [&str; 2] = ["profiles", "documents"];

/// The ID of the profile, which its events do not carry.
const PROFILE_ID: &str = "PROFILE-001";

/// The features of the aggregate `document`, by name. Each is run with the services or configuration its name gives.
const DOCUMENT_FEATURES: [&str; 3] = ["document", "document-of-ip-public-url", "document-without-issuer-keys"];

/// The event variants of a document no command publishes, which the model leaves out.
const UNPUBLISHED_DOCUMENT_EVENTS: [&str; 1] = ["DocumentDeleted"];

fn model() -> Model {
    Model::load().unwrap()
}

/// The model with only the feature `feature` among those of aggregates and read models of this bounded context.
fn with_only_feature(feature: &str) -> Model {
    let mut model = model();
    let in_context = |bounded_context: &Option<String>| bounded_context.as_deref() == Some(IDENTITY);
    model
        .features
        .retain(|candidate| !in_context(&candidate.scope.bounded_context) || candidate.name == feature);
    model
        .read_model_features
        .retain(|candidate| !in_context(&candidate.scope.bounded_context) || candidate.name == feature);
    model
}

/// The features run with services or a configuration of their own are all the features of their aggregate, so that
/// every one is run.
#[test]
fn every_feature_of_document_is_run() {
    assert_eq!(
        model()
            .features_of(IDENTITY, DOCUMENT)
            .map(|feature| feature.name.as_str())
            .collect::<BTreeSet<_>>(),
        DOCUMENT_FEATURES.into_iter().collect(),
        "the features of aggregate `{DOCUMENT}`"
    );
}

/// Every aggregate and read model of the model is tested here, and every invariant, command, event and query of the
/// model is exercised by a scenario.
#[test]
fn every_identity_aggregate_and_read_model_is_tested() {
    assert_coverage(
        &model(),
        &Tested {
            bounded_context: IDENTITY,
            aggregates: &AGGREGATES,
            read_models: &READ_MODELS,
        },
    );
}

/// The data of every event and command in the scenarios of the model matches the schema the model gives it.
#[test]
fn scenario_data_match_the_schemas() {
    assert_scenario_data(&model(), IDENTITY);
}

#[test]
fn profile_names_match() {
    assert_inventory(
        &model(),
        &Inventory {
            bounded_context: IDENTITY,
            aggregate: PROFILE,
            aggregate_type: Profile::TYPE,
            aggregate_rust_type: type_name::<Profile>(),
            command_enum: type_name::<ProfileCommand>(),
            command_variants: ProfileCommand::VARIANTS,
            event_enum: type_name::<ProfileEvent>(),
            event_variants: ProfileEvent::VARIANTS,
        },
    );
}

#[test]
fn document_names_match() {
    assert_inventory_except(
        &model(),
        &Inventory {
            bounded_context: IDENTITY,
            aggregate: DOCUMENT,
            aggregate_type: Document::TYPE,
            aggregate_rust_type: type_name::<Document>(),
            command_enum: type_name::<DocumentCommand>(),
            command_variants: DocumentCommand::VARIANTS,
            event_enum: type_name::<DocumentEvent>(),
            event_variants: DocumentEvent::VARIANTS,
        },
        &UNPUBLISHED_DOCUMENT_EVENTS,
    );
}

/// Builds the command `variant` of an enum whose variants are structs, from the data of a scenario, which must have
/// exactly the fields of the variant.
macro_rules! command_of {
    ($variant:expr, $data:expr, $enum:ident { $($name:ident { $($field:ident : $ty:ty),* $(,)? }),* $(,)? }) => {
        match $variant {
            $(stringify!($name) => {
                #[derive(serde::Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Data {
                    $($field: $ty),*
                }
                let Data { $($field),* } = from_data($data)?;
                Ok($enum::$name { $($field),* })
            })*
            other => Err(format!("no command `{other}`")),
        }
    };
}

/// The command `variant` of the profile, from the data of a scenario.
fn profile_command(variant: &str, data: Value) -> Result<ProfileCommand, String> {
    use crate::profile::aggregate::Source;
    use agent_shared::config::Logo;

    command_of!(variant, data, ProfileCommand {
        CreateProfile {
            profile_id: String,
            display_name: Option<String>,
            description: Option<String>,
            logo: Option<Logo>,
            country: Option<String>,
            source: Source,
        },
        UpdateDisplayName { display_name: String, source: Source },
        UpdateDescription { description: Option<String>, source: Source },
        UpdateLogo { logo: Option<Logo>, source: Source },
        UpdateCountry { country: Option<String>, source: Source },
        UpdateSource { source: Source },
    })
}

/// The command `variant` of a document, from the data of a scenario.
fn document_command(variant: &str, data: Value) -> Result<DocumentCommand, String> {
    use crate::document::aggregate::Status;
    use agent_shared::config::SupportedDidMethod;
    use identity_kit::did::{Did, DidUrl, Service};
    use identity_kit::jose::Jwk;
    use jsonwebtoken::Algorithm;
    use url::Url;

    command_of!(variant, data, DocumentCommand {
        CreateDocument { document_id: String, did_method: SupportedDidMethod, with_fixed_algorithm: Option<Algorithm> },
        OverwritePreviousDidWeb { previous_did: Did, public_url: Url },
        UpdateDocumentStatus { status: Status },
        UpdatePublicKeys { public_key_jwks: Vec<Jwk> },
        AddService { service_id: String, service: Box<Service> },
        RemoveService { service_id: String },
        AddPublicKey { public_key: Box<Jwk>, key_id: String },
        RemovePublicKey { verification_method_id: DidUrl },
        SelectSigningKey { verification_method_id: DidUrl },
        DeselectSigningKey { algorithm: Algorithm },
    })
}

/// Runs the scenarios of the document feature `feature` with `services`.
async fn document_behaves_as_modelled(feature: &str, services: Arc<IdentityServices>) {
    let model = with_only_feature(feature);
    let adapter = CqrsAdapter::<Document>::new(&model, IDENTITY, DOCUMENT, services, document_command);

    run_features(&model, IDENTITY, DOCUMENT, &Fixtures::new(), &[], &adapter)
        .await
        .assert_conforms();
}

/// With the test services: the public URL `https://my-domain.example.org/` and the secret manager of the tests.
#[tokio::test]
#[serial_test::serial]
async fn document_behaves_as_modelled_with_the_test_services() {
    document_behaves_as_modelled("document", IdentityServices::default()).await;
}

/// With a public URL whose host is an IP address.
#[tokio::test]
#[serial_test::serial]
async fn document_behaves_as_modelled_with_an_ip_public_url() {
    let services = IdentityServices::default();
    let services = Arc::new(IdentityServices {
        subject: Arc::clone(&services.subject),
        public_url: "https://192.0.2.1/".parse().unwrap(),
        linkage_clock: Arc::clone(&services.linkage_clock),
        cname_resolver: Arc::clone(&services.cname_resolver),
        client: services.client.clone(),
        allow_local_network_outbound: services.allow_local_network_outbound,
        linked_verifiable_presentations: Arc::clone(&services.linked_verifiable_presentations),
    });
    document_behaves_as_modelled("document-of-ip-public-url", services).await;
}

/// With configured issuer key IDs the secret manager of the tests has no key for. The secret manager generates the
/// configured issuer keys it lacks when it is opened, so the services are built before the key IDs change. The
/// configuration is global, so the test runs alone and puts the key IDs back afterwards.
#[tokio::test]
#[serial_test::serial]
async fn document_behaves_as_modelled_without_issuer_keys() {
    use agent_shared::config::set_config;
    use identity_kit::keys::KeyId;

    /// Puts the configured issuer key IDs back when dropped, also when the scenarios fail.
    struct Restore(KeyId, KeyId);

    impl Drop for Restore {
        fn drop(&mut self) {
            let mut configuration = set_config();
            configuration.secret_manager.issuer_es256_key_id = self.0.clone();
            configuration.secret_manager.issuer_eddsa_key_id = self.1.clone();
        }
    }

    let services = IdentityServices::default();
    let _restore = {
        let mut configuration = set_config();
        let secret_manager = &mut configuration.secret_manager;
        let restore = Restore(
            secret_manager.issuer_es256_key_id.clone(),
            secret_manager.issuer_eddsa_key_id.clone(),
        );
        secret_manager.issuer_es256_key_id = KeyId::new("missing-es256-key");
        secret_manager.issuer_eddsa_key_id = KeyId::new("missing-eddsa-key");
        restore
    };
    document_behaves_as_modelled("document-without-issuer-keys", services).await;
}

#[tokio::test]
async fn profile_behaves_as_modelled() {
    let model = model();
    let adapter = CqrsAdapter::<Profile>::new(&model, IDENTITY, PROFILE, IdentityServices::default(), profile_command);

    run_features(&model, IDENTITY, PROFILE, &Fixtures::new(), &[], &adapter)
        .await
        .assert_conforms();
}

/// The views of one aggregate, by ID and of all, fed one event at a time through the queries the application
/// registers for them (`GenericQuery` for the view by ID, `ListAllQuery` for the view of all).
struct Views<A: Aggregate, V: View<A> + Clone, AV: View<A> + Clone> {
    names: Names,
    all_name: &'static str,
    one: Arc<MemViewRepository<V, A>>,
    all: Arc<MemViewRepository<AV, A>>,
    sequences: HashMap<String, usize>,
}

impl<A, V, AV> Views<A, V, AV>
where
    A: Aggregate + 'static,
    A::Event: DeserializeOwned,
    V: View<A> + Clone + 'static,
    AV: View<A> + Clone + 'static,
{
    fn new(aggregate: &str, all_name: &'static str) -> Result<Self, String> {
        Ok(Self {
            names: model().names(IDENTITY, aggregate).map_err(|error| error.0)?,
            all_name,
            one: Arc::default(),
            all: Arc::default(),
            sequences: HashMap::new(),
        })
    }

    /// Feeds `event` as the next event of `aggregate_id`.
    async fn feed(&mut self, aggregate_id: &str, event: Message) -> Result<(), String> {
        let variant = self.names.event_variant(&event.name).map_err(|error| error.0)?;
        let payload: A::Event = from_tagged(variant, event.data)
            .map_err(|error| format!("event `{}` does not deserialize: {error}", event.name))?;
        let sequence = self.sequences.entry(aggregate_id.to_string()).or_default();
        *sequence += 1;
        let envelope = EventEnvelope {
            aggregate_id: aggregate_id.to_string(),
            sequence: *sequence,
            payload,
            metadata: HashMap::new(),
        };
        generic_query(Arc::clone(&self.one))
            .dispatch(aggregate_id, std::slice::from_ref(&envelope))
            .await;
        ListAllQuery::new(Arc::clone(&self.all), self.all_name)
            .dispatch(aggregate_id, &[envelope])
            .await;
        Ok(())
    }
}

/// The value of the string `field` of the data of `event`.
fn field(data: &Value, field: &str, event: &str) -> Result<String, String> {
    data[field]
        .as_str()
        .map(ToString::to_string)
        .ok_or_else(|| format!("event `{event}` has no `{field}`"))
}

/// The value of the string parameter `name` of `query`.
fn parameter(query: &Message, name: &str) -> Result<String, String> {
    query.data[name]
        .as_str()
        .map(ToString::to_string)
        .ok_or_else(|| format!("query `{}` without the parameter `{name}`", query.name))
}

/// Answers the queries of the read models of this bounded context, on the views of this crate fed with the scenario's
/// events. The queries with a route are answered through the HTTP API of `agent_api_http`; an answer `404` is `null`.
///
/// The profile's events carry no ID; they are fed as events of `PROFILE-001`. The events of the other aggregates are
/// fed as events of the ID their data carry.
///
/// The API links this crate itself, not the build of it under test, so the views and events are those of
/// `::agent_identity`.
struct HttpAdapter;

impl ReadModelAdapter for HttpAdapter {
    async fn query(&self, given: Vec<ScopedMessage>, query: Message) -> Result<Value, String> {
        use ::agent_identity::document::{
            aggregate::Document, key_source::NoKeys, keys, views::all_documents::AllDocumentsView,
        };
        use ::agent_identity::profile::aggregate::Profile;

        let services = ::agent_identity::services::IdentityServices::default();
        let mut state =
            ::agent_identity::identity_state(&agent_store::in_memory::InMemory, services, &Default::default()).await;
        let mut profiles = Views::<Profile, Profile, Profile>::new(PROFILE, "all_profiles")?;
        let mut documents = Views::<Document, Document, AllDocumentsView>::new(DOCUMENT, "all_documents")?;

        for ScopedMessage { aggregate, event, .. } in given {
            match aggregate.as_deref() {
                Some(PROFILE) => profiles.feed(PROFILE_ID, event).await?,
                Some(DOCUMENT) => {
                    let document_id = field(&event.data, "document_id", &event.name)?;
                    documents.feed(&document_id, event).await?;
                }
                other => {
                    return Err(format!(
                        "event `{}` of `{other:?}` is no event of this context",
                        event.name
                    ))
                }
            }
        }
        state.query.profile = profiles.one;
        state.query.document = documents.one;
        state.query.all_documents = documents.all;
        let state = Arc::new(state);

        let router = || agent_api_http::v0::identity::router(Arc::clone(&state));
        match query.name.as_str() {
            "get-profile" => get(router(), "/v0/profile").await,
            "get-all-documents" => {
                let filter = match query.data.get("did_method").and_then(Value::as_str) {
                    Some(did_method) => format!("?did_method={did_method}"),
                    None => String::new(),
                };
                get(router(), &format!("/v0/documents{filter}")).await
            }
            "get-document-by-id" => {
                let document_id = parameter(&query, "document_id")?;
                get(router(), &format!("/v0/documents/{document_id}")).await
            }
            "get-did-web-document" => {
                get(
                    agent_api_http::v0::identity::well_known_router(Arc::clone(&state)),
                    "/.well-known/did.json",
                )
                .await
            }
            "get-signing-keys" => {
                keys::load_signing_keys(&state, &NoKeys)
                    .await
                    .map_err(|error| error.to_string())?;
                let router = agent_api_http::v0::identity::document_keys_router((Arc::clone(&state), Arc::new(NoKeys)));
                get(router, "/v0/get-signing-keys").await
            }
            "get-verification-method-of-key" => {
                let method = keys::verification_method_of_key(&state, &parameter(&query, "key_id")?)
                    .await
                    .map_err(|error| error.to_string())?;
                serde_json::to_value(method).map_err(|error| error.to_string())
            }
            other => Err(format!("no query `{other}`")),
        }
    }
}

/// The answer of `router` to `GET path`; `404` is `null`.
async fn get(router: axum::Router, path: &str) -> Result<Value, String> {
    let response = router
        .oneshot(
            Request::get(path)
                .body(Body::empty())
                .map_err(|error| error.to_string())?,
        )
        .await
        .map_err(|error| error.to_string())?;
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .map_err(|error| error.to_string())?;
    match status {
        StatusCode::OK => serde_json::from_slice(&body).map_err(|error| error.to_string()),
        StatusCode::NOT_FOUND => Ok(Value::Null),
        other => Err(format!(
            "`GET {path}` answered {other}: {}",
            String::from_utf8_lossy(&body)
        )),
    }
}

async fn read_model_answers_as_modelled(read_model: &str, fixtures: &Fixtures) {
    run_read_model_features(&model(), IDENTITY, read_model, fixtures, &[], &HttpAdapter)
        .await
        .assert_conforms();
}

#[tokio::test]
async fn profiles_answer_as_modelled() {
    read_model_answers_as_modelled("profiles", &Fixtures::new()).await;
}

#[tokio::test]
#[serial_test::serial]
async fn documents_answer_as_modelled() {
    read_model_answers_as_modelled("documents", &Fixtures::new()).await;
}
