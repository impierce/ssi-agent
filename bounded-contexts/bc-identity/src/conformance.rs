//! Runs the scenarios of the model of the `identity` bounded context under `model/identity` against the deciders of
//! this crate, with the given-when-then support of `ArchitectureKit`, and those of its read models against the
//! projections and queries of this crate, answered in the shape of the HTTP API of `agent_identity`.
//!
//! The model describes this crate, so no scenario is listed as a known difference here.

use crate::connection::{
    accept_connection_changes, add_connection, remove_connection, sync_connection, AddConnection, Connection,
    ConnectionEvent, Fetched, SyncConnection,
};
use crate::document::{
    add_public_key, add_service, create_document, deselect_signing_key, overwrite_previous_did_web, remove_public_key,
    remove_service, select_signing_key, update_document_status, update_public_keys, AddPublicKey, AddService,
    DeselectSigningKey, DocumentEvent, OverwritePreviousDidWeb, RemovePublicKey, RemoveService, SelectSigningKey,
    UpdateDocumentStatus, UpdatePublicKeys,
};
use crate::event_types;
use crate::profile::{
    create_profile, update_country, update_description, update_display_name, update_logo, update_source, ProfileEvent,
};
use crate::projections::{Connections, Documents, Profiles, Services};
use crate::queries;
use crate::responses::{ConnectionDto, ProfileDto};
use crate::service::{
    add_linked_domains, add_linked_verifiable_presentations, remove_linked_domains,
    remove_linked_verifiable_presentations, renew_linked_domains_credentials, ServiceEvent,
};
use crate::subjects::{CONNECTIONS, DOCUMENTS, PROFILE, SERVICES};
use crate::Id;
use agent_identity::services::IdentityServices;
use agent_identity::test_fakes::fake_issuers;
use architecturekit::testing::{given, project, stored_events_at};
use architecturekit::{Command, Decider, Events, ExecuteError, State};
use eventsourcingdb::EventSize;
use model_conformance::scenario::error_variant;
use model_conformance::scenario_data::{scenario_data, validate, DataOf};
use model_conformance::{
    check_scenario_data, run_features, run_read_model_features, Fixtures, Message, Model, Outcome, ReadModelAdapter,
    ScenarioAdapter, ScopedMessage, Tested,
};
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeSet, HashMap};
use std::fmt::Debug;
use std::sync::Arc;

pub(crate) const IDENTITY: &str = "identity";
/// The annotation of an event of the model with its `CloudEvents` type in `EventSourcingDB`.
const CLOUDEVENTS_TYPE: &str = "cloudevents.type";
pub(crate) const PROFILE_AGGREGATE: &str = "profile";
/// The aggregates this crate implements so far.
pub(crate) const CONNECTION_AGGREGATE: &str = "connection";
pub(crate) const DOCUMENT_AGGREGATE: &str = "document";
pub(crate) const SERVICE_AGGREGATE: &str = "service";
const AGGREGATES: [&str; 4] = [
    PROFILE_AGGREGATE,
    CONNECTION_AGGREGATE,
    DOCUMENT_AGGREGATE,
    SERVICE_AGGREGATE,
];
const READ_MODELS: [&str; 4] = ["profiles", "connections", "documents", "services"];
/// The features of the aggregate `document`, by name. Each is run with the services its name gives.
const DOCUMENT_FEATURES: [&str; 3] = ["document", "document-of-ip-public-url", "document-without-issuer-keys"];
/// The ID of the document of an aggregate scenario, which the given events carry; the commands but
/// `create-document` name none.
const DOCUMENT_OF_SCENARIOS: &str = "document-1";

/// The commands this crate decides, by aggregate, as the model names them.
const DOCUMENT_COMMANDS: [&str; 10] = [
    "create-document",
    "update-public-keys",
    "overwrite-previous-did-web",
    "update-document-status",
    "add-service",
    "remove-service",
    "add-public-key",
    "remove-public-key",
    "select-signing-key",
    "deselect-signing-key",
];
const SERVICE_COMMANDS: [&str; 5] = [
    "add-linked-domains",
    "renew-linked-domains-credentials",
    "remove-linked-domains",
    "add-linked-verifiable-presentations",
    "remove-linked-verifiable-presentations",
];
const CONNECTION_COMMANDS: [&str; 4] = [
    "add-connection",
    "sync-connection",
    "accept-connection-changes",
    "remove-connection",
];
const PROFILE_COMMANDS: [&str; 6] = [
    "create-profile",
    "update-display-name",
    "update-description",
    "update-logo",
    "update-country",
    "update-source",
];

/// The time of every event of a read-model scenario, which no query of this context shows.
fn time_of_event() -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::UNIX_EPOCH
}

pub(crate) fn model() -> Model {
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

/// The size limit of the events of a store with the source of the database tests.
pub(crate) fn size() -> EventSize {
    EventSize::new("https://unicore.test")
}

/// The typed events of `aggregate` for the `given` events of a scenario, named as the model names them.
pub(crate) fn typed_events<E: Events>(aggregate: &str, messages: Vec<Message>) -> Result<Vec<E>, String> {
    messages
        .into_iter()
        .map(|message| {
            let event_type = event_types::of(aggregate, &message.name);
            E::from_data(&event_type, message.data)
                .ok_or_else(|| format!("no event type `{event_type}`"))?
                .map_err(|error| format!("event `{}` does not deserialize: {error}", message.name))
        })
        .collect()
}

/// An event as the model names it, with the data the store writes, after checking that data against the schema
/// `EventSourcingDB` would check it against.
pub(crate) fn message<E: Events>(event: &E) -> Result<Message, String> {
    let event_type = event.event_type();
    let (_, name) = event_types::name_of(event_type).ok_or_else(|| format!("`{event_type}` is no identity type"))?;
    let data = event.to_data().map_err(|error| error.to_string())?;
    let schema = E::schemas()
        .into_iter()
        .find(|schema| schema.event_type() == event_type)
        .ok_or_else(|| format!("no schema for `{event_type}`"))?;
    validate(schema.schema(), &data, &format!("the data of `{event_type}`"))?;
    Ok(Message {
        name: name.to_string(),
        data,
    })
}

/// Decides on `command` given `history`, as executing it would, and returns what the code did.
pub(crate) async fn decide<C, S, E>(
    decider: &Decider<C, S, E>,
    history: Vec<S::Event>,
    command: C,
) -> Result<Outcome, String>
where
    C: Command,
    S: State,
    E: Debug,
{
    let decision = given(decider, history).when(command).await;
    match decision.result() {
        Ok(events) => events
            .iter()
            .map(message)
            .collect::<Result<_, _>>()
            .map(Outcome::Events),
        Err(ExecuteError::Decider(error)) => Ok(Outcome::Rejected {
            error: error_variant(error),
        }),
        Err(failure) => Err(format!("the kit refused the command: {failure:?}")),
    }
}

pub(crate) fn data<T: serde::de::DeserializeOwned>(data: Value) -> Result<T, String> {
    serde_json::from_value(data).map_err(|error| format!("the command does not deserialize: {error}"))
}

/// Runs the scenarios of the profile.
struct ProfileAdapter;

impl ScenarioAdapter for ProfileAdapter {
    async fn run(&self, history: Vec<Message>, when: Message) -> Result<Outcome, String> {
        let Message { name, data: when } = when;
        let history = typed_events::<ProfileEvent>(PROFILE_AGGREGATE, history)?;
        match name.as_str() {
            "create-profile" => decide(&create_profile(size()), history, data(when)?).await,
            "update-display-name" => decide(&update_display_name(size()), history, data(when)?).await,
            "update-description" => decide(&update_description(size()), history, data(when)?).await,
            "update-logo" => decide(&update_logo(size()), history, data(when)?).await,
            "update-country" => decide(&update_country(size()), history, data(when)?).await,
            "update-source" => decide(&update_source(size()), history, data(when)?).await,
            other => Err(format!("no command `{other}` of `profile`")),
        }
    }
}

/// Runs the scenarios of a connection, against the fake issuers of `agent_identity::test_fakes`, with `services`. The
/// adapter fetches as the facade does, then decides.
struct ConnectionAdapter {
    services: Arc<IdentityServices>,
}

impl ScenarioAdapter for ConnectionAdapter {
    async fn run(&self, history: Vec<Message>, when: Message) -> Result<Outcome, String> {
        let Message { name, data: when } = when;
        let history = typed_events::<ConnectionEvent>(CONNECTION_AGGREGATE, history)?;
        let now = chrono::Utc::now();
        match name.as_str() {
            "add-connection" => {
                let command: AddConnection = data(when)?;
                let fetched = Arc::new(Box::pin(Fetched::from(&self.services, &command.url, now)).await);
                decide(&add_connection(size(), fetched), history, command).await
            }
            "sync-connection" => {
                let command: SyncConnection = data(when)?;
                let connection = history.iter().fold(Connection::default(), State::evolve);
                let fetched = match crate::connection::url_to_sync(&connection, &command.connection_id) {
                    Ok(url) => Box::pin(Fetched::from(&self.services, &url, now)).await,
                    // The decider refuses it before it looks at what was fetched; the facade fetches nothing.
                    Err(_) => Fetched::nothing(now),
                };
                decide(&sync_connection(size(), Arc::new(fetched)), history, command).await
            }
            "accept-connection-changes" => decide(&accept_connection_changes(now), history, data(when)?).await,
            "remove-connection" => decide(&remove_connection(), history, data(when)?).await,
            other => Err(format!("no command `{other}` of `connection`")),
        }
    }
}

/// Runs the scenarios of a document with `services`.
struct DocumentAdapter {
    services: Arc<IdentityServices>,
}

/// Command data of the model, deserialized with the fields of the command but its document ID.
fn command_data<T: serde::de::DeserializeOwned>(when: Value) -> Result<T, String> {
    data(when)
}

impl ScenarioAdapter for DocumentAdapter {
    #[allow(clippy::too_many_lines, reason = "one arm per command of the model")]
    async fn run(&self, history: Vec<Message>, when: Message) -> Result<Outcome, String> {
        use identity_kit::did::{Did, DidUrl, Service};
        use identity_kit::jose::Jwk;
        use jsonwebtoken::Algorithm;

        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Overwrite {
            previous_did: Did,
            public_url: url::Url,
        }
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Status {
            status: agent_identity::document::aggregate::Status,
        }
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Keys {
            public_key_jwks: Vec<Jwk>,
        }
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct WithService {
            service_id: String,
            service: Box<Service>,
        }
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct ServiceId {
            service_id: String,
        }
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Key {
            public_key: Box<Jwk>,
            key_id: String,
        }
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Method {
            verification_method_id: DidUrl,
        }
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct WithAlgorithm {
            algorithm: Algorithm,
        }

        let Message { name, data: when } = when;
        let history = typed_events::<DocumentEvent>(DOCUMENT_AGGREGATE, history)?;
        let document_id = Id::new(DOCUMENT_OF_SCENARIOS).map_err(|error| error.to_string())?;
        let services = Arc::clone(&self.services);
        match name.as_str() {
            "create-document" => decide(&create_document(size(), services), history, data(when)?).await,
            "update-public-keys" => {
                let Keys { public_key_jwks } = command_data(when)?;
                let command = UpdatePublicKeys {
                    document_id,
                    public_key_jwks,
                };
                decide(&update_public_keys(size(), services), history, command).await
            }
            "overwrite-previous-did-web" => {
                let Overwrite {
                    previous_did,
                    public_url,
                } = command_data(when)?;
                let command = OverwritePreviousDidWeb {
                    document_id,
                    previous_did,
                    public_url,
                };
                decide(&overwrite_previous_did_web(size()), history, command).await
            }
            "update-document-status" => {
                let Status { status } = command_data(when)?;
                let command = UpdateDocumentStatus { document_id, status };
                decide(&update_document_status(), history, command).await
            }
            "add-service" => {
                let WithService { service_id, service } = command_data(when)?;
                let command = AddService {
                    document_id,
                    service_id,
                    service,
                };
                decide(&add_service(size()), history, command).await
            }
            "remove-service" => {
                let ServiceId { service_id } = command_data(when)?;
                let command = RemoveService {
                    document_id,
                    service_id,
                };
                decide(&remove_service(size()), history, command).await
            }
            "add-public-key" => {
                let Key { public_key, key_id } = command_data(when)?;
                let command = AddPublicKey {
                    document_id,
                    public_key,
                    key_id,
                };
                decide(&add_public_key(size()), history, command).await
            }
            "remove-public-key" => {
                let Method { verification_method_id } = command_data(when)?;
                let command = RemovePublicKey {
                    document_id,
                    verification_method_id,
                };
                decide(&remove_public_key(size()), history, command).await
            }
            "select-signing-key" => {
                let Method { verification_method_id } = command_data(when)?;
                let command = SelectSigningKey {
                    document_id,
                    verification_method_id,
                };
                decide(&select_signing_key(), history, command).await
            }
            "deselect-signing-key" => {
                let WithAlgorithm { algorithm } = command_data(when)?;
                let command = DeselectSigningKey { document_id, algorithm };
                decide(&deselect_signing_key(), history, command).await
            }
            other => Err(format!("no command `{other}` of `document`")),
        }
    }
}

/// Runs the scenarios of a service with `services`.
struct ServiceAdapter {
    services: Arc<IdentityServices>,
}

impl ScenarioAdapter for ServiceAdapter {
    async fn run(&self, history: Vec<Message>, when: Message) -> Result<Outcome, String> {
        let Message { name, data: when } = when;
        let history = typed_events::<ServiceEvent>(SERVICE_AGGREGATE, history)?;
        let services = Arc::clone(&self.services);
        match name.as_str() {
            "add-linked-domains" => decide(&add_linked_domains(size(), services), history, data(when)?).await,
            "renew-linked-domains-credentials" => {
                decide(
                    &renew_linked_domains_credentials(size(), services),
                    history,
                    data(when)?,
                )
                .await
            }
            "remove-linked-domains" => decide(&remove_linked_domains(size()), history, data(when)?).await,
            "add-linked-verifiable-presentations" => {
                let decider = add_linked_verifiable_presentations(size(), services.public_url.clone());
                decide(&decider, history, data(when)?).await
            }
            "remove-linked-verifiable-presentations" => {
                decide(&remove_linked_verifiable_presentations(size()), history, data(when)?).await
            }
            other => Err(format!("no command `{other}` of `service`")),
        }
    }
}

/// `services` changed by `change`.
fn with_services(
    services: &Arc<IdentityServices>,
    change: impl FnOnce(&mut IdentityServices),
) -> Arc<IdentityServices> {
    let mut services = IdentityServices {
        subject: Arc::clone(&services.subject),
        public_url: services.public_url.clone(),
        linkage_clock: Arc::clone(&services.linkage_clock),
        cname_resolver: Arc::clone(&services.cname_resolver),
        client: services.client.clone(),
        allow_local_network_outbound: services.allow_local_network_outbound,
        linked_verifiable_presentations: Arc::clone(&services.linked_verifiable_presentations),
    };
    change(&mut services);
    Arc::new(services)
}

/// The services each feature of `document` runs with: the test services, a public URL whose host is an IP address,
/// and a secret manager whose key store holds no keys, so none under the configured issuer key IDs.
async fn document_services(feature: &str) -> Arc<IdentityServices> {
    let services = IdentityServices::default();
    match feature {
        "document-of-ip-public-url" => with_services(&services, |services| {
            services.public_url = "https://192.0.2.1/".parse().unwrap();
        }),
        "document-without-issuer-keys" => {
            let mut subject = agent_secret_manager::subject::Subject::new().await;
            subject.key_store = Arc::new(identity_kit::keys::InMemoryKeyStore::new());
            with_services(&services, |services| services.subject = Arc::new(subject))
        }
        _ => services,
    }
}

pub(crate) fn to_json(value: impl Serialize) -> Result<Value, String> {
    serde_json::to_value(value).map_err(|error| error.to_string())
}

/// The read models of this crate after `given`, and the answer to a query in the shape of the HTTP API. Every event
/// has its index in `given` as its ID.
struct ProjectionsAdapter;

impl ReadModelAdapter for ProjectionsAdapter {
    #[allow(clippy::too_many_lines, reason = "one arm per query of the model")]
    async fn query(&self, given: Vec<ScopedMessage>, query: Message) -> Result<Value, String> {
        let profiles = Profiles::default();
        let connections = Connections::default();
        let documents = Documents::default();
        let services = Services::default();
        for (index, ScopedMessage { aggregate, event, .. }) in given.into_iter().enumerate() {
            let event_id = u32::try_from(index).map_err(|error| error.to_string())?;
            match aggregate.as_deref() {
                Some(PROFILE_AGGREGATE) => {
                    let events = typed_events::<ProfileEvent>(PROFILE_AGGREGATE, vec![event])?;
                    project(&profiles, stored_events_at(&PROFILE, event_id, time_of_event(), events))
                        .await
                        .map_err(|error| format!("{error:?}"))?;
                }
                Some(CONNECTION_AGGREGATE) => {
                    let id = field(&event.data, "connection_id", &event.name)?;
                    let subject = CONNECTIONS.build(&[&id]);
                    let events = typed_events::<ConnectionEvent>(CONNECTION_AGGREGATE, vec![event])?;
                    project(
                        &connections,
                        stored_events_at(&subject, event_id, time_of_event(), events),
                    )
                    .await
                    .map_err(|error| format!("{error:?}"))?;
                }
                Some(DOCUMENT_AGGREGATE) => {
                    let id = field(&event.data, "document_id", &event.name)?;
                    let subject = DOCUMENTS.build(&[&id]);
                    let events = typed_events::<DocumentEvent>(DOCUMENT_AGGREGATE, vec![event])?;
                    project(
                        &documents,
                        stored_events_at(&subject, event_id, time_of_event(), events),
                    )
                    .await
                    .map_err(|error| format!("{error:?}"))?;
                }
                Some(SERVICE_AGGREGATE) => {
                    let id = field(&event.data, "service_id", &event.name)?;
                    let subject = SERVICES.build(&[&id]);
                    let events = typed_events::<ServiceEvent>(SERVICE_AGGREGATE, vec![event])?;
                    project(&services, stored_events_at(&subject, event_id, time_of_event(), events))
                        .await
                        .map_err(|error| format!("{error:?}"))?;
                }
                other => return Err(format!("event of `{other:?}` is no event of this context")),
            }
        }
        match query.name.as_str() {
            "list-identity-services" => {
                let Ok(all) = queries::services(&services.view).await;
                to_json(
                    all.into_iter()
                        .map(crate::responses::ServiceDto::from)
                        .collect::<Vec<_>>(),
                )
            }
            "get-identity-service" => {
                let id = field(&query.data, "service_id", &query.name)?;
                let Ok(service) = queries::service(&services.view, &id).await;
                to_json(service.map(crate::responses::ServiceDto::from))
            }
            "get-did-configuration" => {
                let Ok(configuration) = queries::did_configuration(&services.view).await;
                to_json(configuration)
            }
            "get-linked-verifiable-presentation" => {
                use agent_identity::services::LinkedVerifiablePresentationSource as _;

                let id = field(&query.data, "presentation_id", &query.name)?;
                let Ok(published) = queries::is_published(&services.view, &id).await;
                if !published {
                    return Ok(Value::Null);
                }
                let presentation = agent_identity::test_fakes::HolderPresentations
                    .signed_presentation(&id)
                    .await
                    .map_err(|error| error.to_string())?;
                Ok(presentation.map_or(Value::Null, |jwt| Value::String(jwt.as_str().to_string())))
            }
            "get-all-documents" => {
                let did_method = match query.data.get("did_method") {
                    Some(did_method) => {
                        Some(serde_json::from_value(did_method.clone()).map_err(|error| error.to_string())?)
                    }
                    None => None,
                };
                let Ok(all) = queries::documents(&documents.view, did_method).await;
                to_json(all)
            }
            "get-document-by-id" => {
                let id = field(&query.data, "document_id", &query.name)?;
                let Ok(document) = queries::document(&documents.view, &id).await;
                to_json(document)
            }
            "get-did-web-document" => {
                let Ok(document) = queries::did_web_document(&documents.view).await;
                to_json(document)
            }
            "get-signing-keys" => {
                use crate::configuration::{SigningCache as _, SubjectSigningCache};
                use agent_identity::document::key_source::NoKeys;

                let services = IdentityServices::default();
                let cache = SubjectSigningCache(Arc::clone(&services.subject));
                let Ok(all) = queries::all_documents(&documents.view).await;
                let mut loaded = Vec::new();
                if let Some(document) = all.values().find(|document| {
                    document.did_method == Some(agent_shared::config::SupportedDidMethod::Web)
                        && document.status != agent_identity::document::aggregate::Status::Disabled
                        && document.document.is_some()
                }) {
                    for (method, key_id) in &document.added_keys {
                        loaded.push((
                            method.clone(),
                            agent_identity::document::keys::load_key(&NoKeys, key_id).await,
                        ));
                    }
                }
                cache.keys_loaded(loaded).await;
                cache.documents_changed(&all).await;
                to_json(
                    agent_identity::document::keys::signing_keys_of(&all, &services.subject)
                        .await
                        .into_iter()
                        .map(crate::responses::SigningKeyDto::from)
                        .collect::<Vec<_>>(),
                )
            }
            "get-verification-method-of-key" => {
                let key_id = field(&query.data, "key_id", &query.name)?;
                let Ok(method) = queries::verification_method_of_key(&documents.view, &key_id).await;
                to_json(method)
            }
            "get-all-connections" => {
                let url = match query.data.get("url").and_then(Value::as_str) {
                    Some(url) => Some(url::Url::parse(url).map_err(|error| error.to_string())?),
                    None => None,
                };
                let did = match query.data.get("did").and_then(Value::as_str) {
                    Some(did) => Some(
                        did.parse::<identity_kit::did::Did>()
                            .map_err(|error| error.to_string())?,
                    ),
                    None => None,
                };
                let Ok(all) = queries::connections(&connections.view, url.as_ref(), did.as_ref()).await;
                to_json(all.into_iter().map(ConnectionDto::from).collect::<Vec<_>>())
            }
            "get-connection-by-id" => {
                let id = field(&query.data, "connection_id", &query.name)?;
                let Ok(connection) = queries::connection(&connections.view, &id).await;
                to_json(connection.map(ConnectionDto::from))
            }
            "get-profile" => {
                let Ok(profile) = queries::profile(&profiles.view).await;
                to_json(profile.map(ProfileDto::from))
            }
            other => Err(format!("no query `{other}`")),
        }
    }
}

/// The value of the string `name` of `data`, of the event or query `of`.
fn field(data: &Value, name: &str, of: &str) -> Result<String, String> {
    data[name]
        .as_str()
        .map(ToString::to_string)
        .ok_or_else(|| format!("`{of}` has no `{name}`"))
}

/// Every aggregate and read model of the model is tested here, and every invariant, command, event and query of the
/// model is exercised by a scenario.
#[test]
fn every_identity_aggregate_and_read_model_is_tested() {
    model_conformance::assert_coverage(
        &model(),
        &Tested {
            bounded_context: IDENTITY,
            aggregates: &AGGREGATES,
            read_models: &READ_MODELS,
        },
    );
}

/// The name inventory: the event types of each `Events` enum are those of the events of its aggregate in the model,
/// no more and no fewer, each the `cloudevents.type` annotation of its event, which the names of the event and its
/// aggregate give; the commands this crate decides are those of the model.
#[test]
fn names_are_those_of_the_model() {
    let model = model();
    let check_events = |aggregate: &str, event_types: &[&str]| {
        let modelled: BTreeSet<String> = model
            .events_of(IDENTITY, aggregate)
            .map(|event| {
                let annotated = event
                    .metadata
                    .annotations
                    .get(CLOUDEVENTS_TYPE)
                    .unwrap_or_else(|| panic!("event `{}` without `{CLOUDEVENTS_TYPE}`", event.name));
                assert_eq!(*annotated, event_types::of(aggregate, &event.name), "{}", event.name);
                annotated.clone()
            })
            .collect();
        let coded: BTreeSet<String> = event_types.iter().map(ToString::to_string).collect();
        assert_eq!(coded, modelled, "the event types of `{aggregate}`");
    };
    check_events(PROFILE_AGGREGATE, ProfileEvent::EVENT_TYPES);
    check_events(CONNECTION_AGGREGATE, ConnectionEvent::EVENT_TYPES);
    check_events(DOCUMENT_AGGREGATE, DocumentEvent::EVENT_TYPES);
    check_events(SERVICE_AGGREGATE, ServiceEvent::EVENT_TYPES);

    let check_commands = |aggregate: &str, commands: &[&str]| {
        let modelled: BTreeSet<&str> = model
            .commands_of(IDENTITY, aggregate)
            .map(|command| command.name.as_str())
            .collect();
        let coded: BTreeSet<&str> = commands.iter().copied().collect();
        assert_eq!(coded, modelled, "the commands of `{aggregate}`");
    };
    check_commands(PROFILE_AGGREGATE, &PROFILE_COMMANDS);
    check_commands(CONNECTION_AGGREGATE, &CONNECTION_COMMANDS);
    check_commands(DOCUMENT_AGGREGATE, &DOCUMENT_COMMANDS);
    check_commands(SERVICE_AGGREGATE, &SERVICE_COMMANDS);
}

/// The data schemas of the events of the model, by event type, for `aggregates`.
fn modelled_schemas(model: &Model, aggregates: &[&str]) -> HashMap<String, Value> {
    aggregates
        .iter()
        .flat_map(|aggregate| {
            model.events_of(IDENTITY, aggregate).map(|event| {
                (
                    event_types::of(aggregate, &event.name),
                    event.data.clone().unwrap_or(Value::Null),
                )
            })
        })
        .collect()
}

/// `schemas.json` holds the data schemas of every event of the model, and the schemas the store registers are those
/// of the aggregates this crate implements.
#[test]
fn registered_schemas_are_those_of_the_model() {
    let model = model();
    let all = modelled_schemas(&model, &AGGREGATES);
    let written: HashMap<String, Value> = crate::schemas::all().clone().into_iter().collect();
    assert_eq!(
        written,
        all,
        "`src/schemas.json` differs from the model; it should be:\n{}",
        serde_json::to_string_pretty(&all).unwrap()
    );
    let registered: HashMap<String, Value> = crate::facade::schemas()
        .into_iter()
        .map(|schema| (schema.event_type().to_string(), schema.schema().clone()))
        .collect();
    assert_eq!(registered, all);
}

/// The data of every event and command in the scenarios of the model matches the schema the model gives it, and the
/// data of every event also the schema this crate registers for its type.
#[test]
fn scenario_data_match_the_schemas() {
    let model = model();
    let registered = crate::schemas::all();
    let mut mismatches = check_scenario_data(&model, IDENTITY);
    for datum in scenario_data(&model, IDENTITY) {
        let DataOf::Event {
            bounded_context: IDENTITY,
            aggregate,
            event,
        } = datum.of
        else {
            continue;
        };
        let what = datum.describe();
        match registered.get(&event_types::of(aggregate, event)) {
            Some(schema) => mismatches.extend(validate(schema, datum.data, &format!("{what}, registered")).err()),
            None => mismatches.push(format!("{what}: no registered schema")),
        }
    }
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

#[tokio::test]
async fn profile_behaves_as_modelled() {
    run_features(
        &model(),
        IDENTITY,
        PROFILE_AGGREGATE,
        &Fixtures::new(),
        &[],
        &ProfileAdapter,
    )
    .await
    .assert_conforms();
}

/// Against the fake issuers of `agent_identity::test_fakes`, with the test services, which may fetch from the local
/// network.
#[tokio::test]
async fn connection_behaves_as_modelled() {
    let (_issuers, fixtures) = fake_issuers().await;
    run_features(
        &model(),
        IDENTITY,
        CONNECTION_AGGREGATE,
        &fixtures,
        &[],
        &ConnectionAdapter {
            services: IdentityServices::default(),
        },
    )
    .await
    .assert_conforms();
}

/// The features of `document` run with services of their own are all the features of `document`.
#[test]
fn every_feature_of_document_is_run() {
    assert_eq!(
        model()
            .features_of(IDENTITY, DOCUMENT_AGGREGATE)
            .map(|feature| feature.name.as_str())
            .collect::<BTreeSet<_>>(),
        DOCUMENT_FEATURES.into_iter().collect(),
    );
}

#[tokio::test]
#[serial_test::serial]
async fn document_behaves_as_modelled() {
    for feature in DOCUMENT_FEATURES {
        let model = with_only_feature(feature);
        run_features(
            &model,
            IDENTITY,
            DOCUMENT_AGGREGATE,
            &Fixtures::new(),
            &[],
            &DocumentAdapter {
                services: document_services(feature).await,
            },
        )
        .await
        .assert_conforms();
    }
}

#[tokio::test]
#[serial_test::serial]
async fn documents_answer_as_modelled() {
    run_read_model_features(
        &model(),
        IDENTITY,
        "documents",
        &Fixtures::new(),
        &[],
        &ProjectionsAdapter,
    )
    .await
    .assert_conforms();
}

/// With the test services, whose secret manager holds the key of the unavailable method of the fixtures as
/// unavailable.
#[tokio::test]
#[serial_test::serial]
async fn service_behaves_as_modelled() {
    use agent_identity::test_fakes::{service_fixtures, UNAVAILABLE_METHOD};
    use agent_secret_manager::subject::MethodKey;

    let services = IdentityServices::default();
    services
        .subject
        .set_method_key(
            UNAVAILABLE_METHOD.parse().unwrap(),
            MethodKey::Unavailable("its key provider does not answer".to_string()),
        )
        .await;
    let fixtures = service_fixtures(&services).await;
    run_features(
        &model(),
        IDENTITY,
        SERVICE_AGGREGATE,
        &fixtures,
        &[],
        &ServiceAdapter { services },
    )
    .await
    .assert_conforms();
}

#[tokio::test]
async fn services_answer_as_modelled() {
    use agent_identity::test_fakes::{unsigned_credential, HOLDER_PRESENTATION, ORIGINS};

    let epoch = chrono::DateTime::UNIX_EPOCH;
    let year = chrono::TimeDelta::days(365);
    let mut fixtures = Fixtures::new().value("<signed presentation of presentation-1>", HOLDER_PRESENTATION);
    for origin in ORIGINS {
        fixtures = fixtures.value(
            &format!("<unsigned credential for {origin}>"),
            unsigned_credential(origin, epoch, epoch + year),
        );
    }
    run_read_model_features(&model(), IDENTITY, "services", &fixtures, &[], &ProjectionsAdapter)
        .await
        .assert_conforms();
}

#[tokio::test]
async fn connections_answer_as_modelled() {
    run_read_model_features(
        &model(),
        IDENTITY,
        "connections",
        &Fixtures::new(),
        &[],
        &ProjectionsAdapter,
    )
    .await
    .assert_conforms();
}

#[tokio::test]
async fn profiles_answer_as_modelled() {
    run_read_model_features(
        &model(),
        IDENTITY,
        "profiles",
        &Fixtures::new(),
        &[],
        &ProjectionsAdapter,
    )
    .await
    .assert_conforms();
}

/// Every entry of `model/identity/BEHAVIOUR-CHANGES.md` with a heading of its own names the scenarios that show it,
/// and each is a scenario of the model of the context, which this crate passes.
#[test]
fn behaviour_changes_with_a_heading_name_scenarios_of_the_model() {
    let path = Model::default_directory().join("identity/BEHAVIOUR-CHANGES.md");
    let markdown = std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    let documented = model_conformance::differences::documented_scenarios(&markdown).unwrap();
    let model = model();
    let headed: BTreeSet<&str> = markdown
        .lines()
        .filter_map(|line| line.strip_prefix("### "))
        .filter_map(|heading| heading.split_once(':').map(|(id, _)| id))
        .collect();
    assert!(!headed.is_empty());
    for entry in &headed {
        let scenarios = documented
            .get(*entry)
            .unwrap_or_else(|| panic!("{entry} names no scenario"));
        assert!(!scenarios.is_empty(), "{entry} names no scenario");
        for scenario in scenarios {
            assert!(
                model.has_scenario(IDENTITY, scenario),
                "{entry} names `{scenario}`, which no feature of `{IDENTITY}` has"
            );
        }
    }
}
