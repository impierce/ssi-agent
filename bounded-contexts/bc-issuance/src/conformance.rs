//! Runs the scenarios of the model of the `issuance` bounded context under `model/issuance` against the deciders of
//! this crate, with the given-when-then support of `ArchitectureKit`, and those of its read models against the
//! projections of this crate, or against the state of a subject for the queries that look up one instance by its ID.
//!
//! The time of a command is the time of the machine; the IDs are counted and the random values come from a fixed
//! seed (`test_utils`). The model describes this crate, so no scenario is listed as a known difference here. What is not
//! in this crate yet, [`NOT_YET_HERE`] lists, and the coverage check leaves it out. The scenarios of credentials and
//! offers, which need issuers, wallets and holders, are run by modules of their own.

use crate::conformance_credential::CREDENTIAL;
use crate::conformance_offer::OFFER;
use crate::credential::Credential;
use crate::credential::CredentialEvent;
use crate::error::{
    CredentialError, NonceError, OfferError, PublicOfferError, ReissuanceError, ServerConfigError, StatusListError,
};
use crate::event_types;
use crate::nonce::{generate_nonce, redeem_nonce, GenerateNonce, Nonce, NonceEvent, RedeemNonce};
use crate::offer::Offer;
use crate::offer::OfferEvent;
use crate::projections::StatusLists;
use crate::projections::{Credentials, Offers, PublicOffers, Reissuances};
use crate::public_offer::{
    change_public_offer, create_public_offer, Change, ChangePublicOffer, CreatePublicOffer, PublicOffer,
    PublicOfferEvent,
};
use crate::queries;
use crate::reissuance::{create_reissuance, CreateReissuance, NewReissuance, Reissuance, ReissuanceEvent};
use crate::server_config::{ServerConfig, ServerConfigCommand, ServerConfigEvent, ServerMetadataInitialized};
use crate::services::Services;
use crate::status_list::{
    add_index, create_status_list, update_index, AddIndex, CreateStatusList, StatusListEvent, StatusListState,
    UpdateIndex,
};
use crate::subjects::{ReissuanceId, StatusListId};
use crate::test_utils::{counted_ids, SeededRandomness};
use architecturekit::testing::{given, project, stored_events_at};
use architecturekit::{replay, Command, Decider, Events, ExecuteError, State};
use eventsourcingdb::EventSize;
use identity_kit::status_list::{StatusList, StatusListToken, StatusType};
use model_conformance::scenario::error_variant;
use model_conformance::scenario_data::{scenario_data, validate, DataOf};
use model_conformance::{
    check_coverage, check_scenario_data, run_features, run_read_model_features, Fixtures, Message, Model, Outcome,
    ReadModelAdapter, ScenarioAdapter, ScopedMessage, Tested,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeSet, HashMap};
use std::fmt::Debug;
use std::sync::Arc;

pub(crate) const ISSUANCE: &str = "issuance";
/// The annotation of an event of the model with its `CloudEvents` type in `EventSourcingDB`.
const CLOUDEVENTS_TYPE: &str = "cloudevents.type";
const NONCE: &str = "nonce";
const PUBLIC_OFFER: &str = "public-offer";
const REISSUANCE: &str = "reissuance";
const STATUS_LIST: &str = "status-list";
const SERVER_CONFIG: &str = "server-config";
const AGGREGATES: [&str; 7] = [
    NONCE,
    PUBLIC_OFFER,
    REISSUANCE,
    STATUS_LIST,
    SERVER_CONFIG,
    CREDENTIAL,
    OFFER,
];
const READ_MODELS: [&str; 7] = [
    "nonces",
    "public-offers",
    "reissuances",
    "status-lists",
    "server-configs",
    "credentials",
    "offers",
];

/// The list of the scenarios of a status list, whose commands name none.
const STATUS_LIST_OF_SCENARIOS: &str = "status-list-1";

/// The scenarios of read models that need the events of an aggregate not in this crate yet, by read model.
const SCENARIOS_NOT_YET_HERE: [(&str, &str); 0] = [];

/// What the model holds that this crate does not answer yet.
const NOT_YET_HERE: [&str; 0] = [];

/// The commands this crate decides, by aggregate, as the model names them.
const COMMANDS: [(&str, &[&str]); 7] = [
    (
        OFFER,
        &[
            "create-credential-offer",
            "add-credentials",
            "send-credential-offer",
            "verify-credential-request",
            "create-credential-response",
        ],
    ),
    (
        CREDENTIAL,
        &[
            "create-unsigned-credential",
            "create-signed-credential",
            "sign-credential",
            "add-notification",
            "update-credential-status",
        ],
    ),
    (NONCE, &["generate-nonce", "redeem-nonce"]),
    (
        PUBLIC_OFFER,
        &[
            "create-public-offer",
            "take-public-offer-offline",
            "take-public-offer-online",
            "delete-public-offer",
        ],
    ),
    (REISSUANCE, &["create-reissuance"]),
    (STATUS_LIST, &["create-status-list", "add-index", "update-index"]),
    (
        SERVER_CONFIG,
        &[
            "initialize-server-metadata",
            "update-issuer-url",
            "update-issuer-display",
            "update-cryptographic-binding-methods",
            "update-signing-algorithms",
            "update-credential-configuration",
            "remove-credential-configuration",
        ],
    ),
];

pub(crate) fn model() -> Model {
    Model::load().unwrap()
}

/// The size limit of the events of a store with the source of the database tests.
pub(crate) fn size() -> EventSize {
    EventSize::new("https://unicore.test")
}

/// The services of the scenarios: the clock of the machine, counted IDs, randomness of a fixed seed.
pub(crate) fn services() -> Services {
    Services::new(
        Arc::new(chrono::Utc::now),
        counted_ids(),
        Arc::new(SeededRandomness::new(0)),
    )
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
    let (_, name) = event_types::name_of(event_type).ok_or_else(|| format!("`{event_type}` is no issuance type"))?;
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

pub(crate) fn data<T: DeserializeOwned>(data: Value) -> Result<T, String> {
    serde_json::from_value(data).map_err(|error| format!("the command does not deserialize: {error}"))
}

pub(crate) fn to_json(value: impl Serialize) -> Result<Value, String> {
    serde_json::to_value(value).map_err(|error| error.to_string())
}

/// The value of the string parameter `name` of `query`.
pub(crate) fn parameter(query: &Message, name: &str) -> Result<String, String> {
    query.data[name]
        .as_str()
        .map(ToString::to_string)
        .ok_or_else(|| format!("query `{}` without the parameter `{name}`", query.name))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NonceData {
    c_nonce: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreatePublicOfferData {
    offer_id: String,
    template_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicOfferData {
    offer_id: String,
}

/// The command `name` of the server config from its data, with the public URL and the preferred signing algorithm of
/// the test configuration, as the facade reads them.
fn server_config_command(name: &str, when: Value) -> Result<ServerConfigCommand, String> {
    use agent_shared::config::{config, get_preferred_signing_algorithm, CredentialConfiguration};

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Url {
        url: url::Url,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Display {
        display: Option<Vec<Value>>,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Methods {
        cryptographic_binding_methods_supported: Vec<String>,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Algorithms {
        signing_algorithms_supported: Vec<jsonwebtoken::Algorithm>,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Update {
        credential_configuration: CredentialConfiguration,
        provisioned: bool,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Remove {
        credential_configuration_id: String,
        provisioned: bool,
    }
    Ok(match name {
        "initialize-server-metadata" => {
            ServerConfigCommand::InitializeServerMetadata(Box::new(data::<ServerMetadataInitialized>(when)?))
        }
        "update-issuer-url" => ServerConfigCommand::UpdateIssuerUrl {
            url: data::<Url>(when)?.url,
        },
        "update-issuer-display" => ServerConfigCommand::UpdateIssuerDisplay {
            display: data::<Display>(when)?.display,
        },
        "update-cryptographic-binding-methods" => ServerConfigCommand::UpdateCryptographicBindingMethods {
            cryptographic_binding_methods_supported: data::<Methods>(when)?.cryptographic_binding_methods_supported,
        },
        "update-signing-algorithms" => ServerConfigCommand::UpdateSigningAlgorithms {
            signing_algorithms_supported: data::<Algorithms>(when)?.signing_algorithms_supported,
            preferred_signing_algorithm: get_preferred_signing_algorithm(),
        },
        "update-credential-configuration" => {
            let Update {
                credential_configuration,
                provisioned,
            } = data(when)?;
            ServerConfigCommand::UpdateCredentialConfiguration {
                credential_configuration: Box::new(credential_configuration),
                provisioned,
                public_url: config().public_url.clone(),
                preferred_signing_algorithm: get_preferred_signing_algorithm(),
            }
        }
        "remove-credential-configuration" => {
            let Remove {
                credential_configuration_id,
                provisioned,
            } = data(when)?;
            ServerConfigCommand::RemoveCredentialConfiguration {
                credential_configuration_id,
                provisioned,
            }
        }
        other => return Err(format!("no command `{other}` of `{SERVER_CONFIG}`")),
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateStatusListData {
    id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IndexData {
    index: usize,
    status: StatusType,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateReissuanceData {
    reissuance_id: String,
    original_credential_id: String,
    new_credential_id: String,
    offer_id: String,
    credential_configuration_id: String,
    reason: Option<String>,
    trigger_type: Option<String>,
    triggered_by: Option<String>,
}

/// Runs the scenarios of one aggregate, by the names of the model.
pub(crate) struct Adapter {
    pub(crate) aggregate: &'static str,
}

impl ScenarioAdapter for Adapter {
    async fn run(&self, history: Vec<Message>, when: Message) -> Result<Outcome, String> {
        let Message { name, data: when } = when;
        match (self.aggregate, name.as_str()) {
            (NONCE, "generate-nonce") => {
                let history = typed_events::<NonceEvent>(NONCE, history)?;
                let NonceData { c_nonce } = data(when)?;
                decide(&generate_nonce(size(), services()), history, GenerateNonce { c_nonce }).await
            }
            (NONCE, "redeem-nonce") => {
                let history = typed_events::<NonceEvent>(NONCE, history)?;
                let NonceData { c_nonce } = data(when)?;
                decide(&redeem_nonce(size(), services()), history, RedeemNonce { c_nonce }).await
            }
            (PUBLIC_OFFER, "create-public-offer") => {
                let history = typed_events::<PublicOfferEvent>(PUBLIC_OFFER, history)?;
                let CreatePublicOfferData { offer_id, template_id } = data(when)?;
                let command = CreatePublicOffer { offer_id, template_id };
                decide(&create_public_offer(size(), services()), history, command).await
            }
            (PUBLIC_OFFER, command) => {
                let change = match command {
                    "take-public-offer-offline" => Change::TakeOffline,
                    "take-public-offer-online" => Change::TakeOnline,
                    "delete-public-offer" => Change::Delete,
                    other => return Err(format!("no command `{other}` of `{PUBLIC_OFFER}`")),
                };
                let history = typed_events::<PublicOfferEvent>(PUBLIC_OFFER, history)?;
                let PublicOfferData { offer_id } = data(when)?;
                let command = ChangePublicOffer { offer_id, change };
                decide(&change_public_offer(size(), services()), history, command).await
            }
            (REISSUANCE, "create-reissuance") => {
                let history = typed_events::<ReissuanceEvent>(REISSUANCE, history)?;
                let CreateReissuanceData {
                    reissuance_id,
                    original_credential_id,
                    new_credential_id,
                    offer_id,
                    credential_configuration_id,
                    reason,
                    trigger_type,
                    triggered_by,
                } = data(when)?;
                let command = CreateReissuance {
                    reissuance_id: ReissuanceId::new(reissuance_id).map_err(|error| error.to_string())?,
                    reissuance: NewReissuance {
                        original_credential_id,
                        new_credential_id,
                        offer_id,
                        credential_configuration_id,
                        reason,
                        trigger_type,
                        triggered_by,
                    },
                };
                decide(&create_reissuance(size(), services()), history, command).await
            }
            (STATUS_LIST, command) => {
                let history = typed_events::<StatusListEvent>(STATUS_LIST, history)?;
                let list = |id: String| StatusListId::new(id).map_err(|error| error.to_string());
                match command {
                    "create-status-list" => {
                        let CreateStatusListData { id } = data(when)?;
                        let command = CreateStatusList { id: list(id)? };
                        decide(&create_status_list(size(), services()), history, command).await
                    }
                    "add-index" => {
                        let IndexData { index, status } = data(when)?;
                        let id = list(STATUS_LIST_OF_SCENARIOS.to_string())?;
                        decide(&add_index(size(), services()), history, AddIndex { id, index, status }).await
                    }
                    "update-index" => {
                        let IndexData { index, status } = data(when)?;
                        let id = list(STATUS_LIST_OF_SCENARIOS.to_string())?;
                        decide(
                            &update_index(size(), services()),
                            history,
                            UpdateIndex { id, index, status },
                        )
                        .await
                    }
                    other => Err(format!("no command `{other}` of `{STATUS_LIST}`")),
                }
            }
            (SERVER_CONFIG, command) => {
                let history = typed_events::<ServerConfigEvent>(SERVER_CONFIG, history)?;
                let command = server_config_command(command, when)?;
                decide(&crate::server_config::decide(size(), services()), history, command).await
            }
            (aggregate, other) => Err(format!("no command `{other}` of `{aggregate}`")),
        }
    }
}

/// The given events of a read-model scenario that belong to `aggregate`, by the ID their field `field` names, in
/// order; an event of another aggregate fails.
pub(crate) fn by_id(given: Vec<ScopedMessage>, aggregate: &str, field: &str) -> Result<Vec<(String, Message)>, String> {
    given
        .into_iter()
        .map(
            |ScopedMessage {
                 aggregate: of, event, ..
             }| {
                if of.as_deref() != Some(aggregate) {
                    return Err(format!(
                        "event `{}` of `{of:?}` is no event of `{aggregate}`",
                        event.name
                    ));
                }
                Ok((parameter(&event, field)?, event))
            },
        )
        .collect()
}

/// The given events of `aggregate`, and the others.
pub(crate) fn split(given: Vec<ScopedMessage>, aggregate: &str) -> (Vec<ScopedMessage>, Vec<ScopedMessage>) {
    given
        .into_iter()
        .partition(|scoped| scoped.aggregate.as_deref() == Some(aggregate))
}

/// Feeds `events` of `aggregate`, each of the instance its ID names, to `projection`, one event ID after the other.
pub(crate) async fn project_all<E, P>(
    projection: &P,
    aggregate: &str,
    events: Vec<(String, Message)>,
    subject: impl Fn(&str) -> architecturekit::Subject,
) -> Result<(), String>
where
    E: Events,
    P: architecturekit::Projection<Event = E>,
    P::Error: Debug,
{
    for (index, (id, event)) in events.into_iter().enumerate() {
        let events = typed_events::<E>(aggregate, vec![event])?;
        let event_id = u32::try_from(index).map_err(|error| error.to_string())?;
        project(
            projection,
            stored_events_at(&subject(&id), event_id, chrono::Utc::now(), events),
        )
        .await
        .map_err(|error| format!("{error:?}"))?;
    }
    Ok(())
}

/// The state of the instance `id`, folded from those of `events` that belong to it, as the store loads it.
pub(crate) fn state_of<S: State>(aggregate: &str, events: &[(String, Message)], id: &str) -> Result<S, String> {
    let history = typed_events::<S::Event>(
        aggregate,
        events
            .iter()
            .filter(|(of, _)| of == id)
            .map(|(_, event)| event.clone())
            .collect(),
    )?;
    replay(history).map_err(|error| error.to_string())
}

/// The read models of this crate after `given`, and the answer to a query.
struct ReadModelsAdapter;

impl ReadModelAdapter for ReadModelsAdapter {
    #[allow(clippy::too_many_lines, reason = "one arm per query of the model")]
    async fn query(&self, given: Vec<ScopedMessage>, query: Message) -> Result<Value, String> {
        match query.name.as_str() {
            "get-nonce" => {
                let events = by_id(given, NONCE, "c_nonce")?;
                let state: Nonce = state_of(NONCE, &events, &parameter(&query, "c_nonce")?)?;
                to_json(queries::nonce(&state))
            }
            "get-credential" => {
                let events = by_id(given, CREDENTIAL, "credential_id")?;
                let state: Credential = state_of(CREDENTIAL, &events, &parameter(&query, "credential_id")?)?;
                to_json(queries::credential(&state))
            }
            "list-credentials" => {
                let credentials = Credentials::default();
                project_all::<CredentialEvent, _>(
                    &credentials,
                    CREDENTIAL,
                    by_id(given, CREDENTIAL, "credential_id")?,
                    |id| crate::subjects::credential(&crate::subjects::CredentialId::new(id).unwrap()),
                )
                .await?;
                to_json(queries::list_credentials(&credentials.view).await)
            }
            "get-offer" => {
                let events = by_id(given, OFFER, "offer_id")?;
                let state: Offer = state_of(OFFER, &events, &parameter(&query, "offer_id")?)?;
                to_json(queries::offer(&state))
            }
            "list-offers" => {
                let offers = Offers::default();
                project_all::<OfferEvent, _>(&offers, OFFER, by_id(given, OFFER, "offer_id")?, crate::subjects::offer)
                    .await?;
                to_json(queries::list_offers(&offers.view).await)
            }
            "get-credential-offer" => {
                let offer_id = parameter(&query, "offer_id")?;
                let (public_offer_events, offer_events) = split(given, PUBLIC_OFFER);
                let offer: Offer = state_of(OFFER, &by_id(offer_events, OFFER, "offer_id")?, &offer_id)?;
                let public_offer: PublicOffer = state_of(
                    PUBLIC_OFFER,
                    &by_id(public_offer_events, PUBLIC_OFFER, "offer_id")?,
                    &offer_id,
                )?;
                to_json(queries::credential_offer(&offer, &public_offer))
            }
            "get-public-offer" => {
                let events = by_id(given, PUBLIC_OFFER, "offer_id")?;
                let state: PublicOffer = state_of(PUBLIC_OFFER, &events, &parameter(&query, "offer_id")?)?;
                to_json(queries::public_offer(&state))
            }
            "list-public-offers" => {
                let public_offers = PublicOffers::default();
                let (given, offer_events) = split(given, PUBLIC_OFFER);
                let offers = Offers::default();
                project_all::<OfferEvent, _>(
                    &offers,
                    OFFER,
                    by_id(offer_events, OFFER, "offer_id")?,
                    crate::subjects::offer,
                )
                .await?;
                for (index, (offer_id, event)) in by_id(given, PUBLIC_OFFER, "offer_id")?.into_iter().enumerate() {
                    let events = typed_events::<PublicOfferEvent>(PUBLIC_OFFER, vec![event])?;
                    let subject = crate::subjects::public_offer(&offer_id);
                    let event_id = u32::try_from(index).map_err(|error| error.to_string())?;
                    project(
                        &public_offers,
                        stored_events_at(&subject, event_id, chrono::Utc::now(), events),
                    )
                    .await
                    .map_err(|error| format!("{error:?}"))?;
                }
                to_json(queries::list_public_offers(&public_offers.view, &offers.view).await)
            }
            "get-credential-reissuance" => {
                let events = by_id(given, REISSUANCE, "reissuance_id")?;
                let state: Reissuance = state_of(REISSUANCE, &events, &parameter(&query, "id")?)?;
                to_json(queries::reissuance(&state))
            }
            "list-credential-reissuances" => {
                let reissuances = Reissuances::default();
                for (index, (id, event)) in by_id(given, REISSUANCE, "reissuance_id")?.into_iter().enumerate() {
                    let events = typed_events::<ReissuanceEvent>(REISSUANCE, vec![event])?;
                    let subject =
                        crate::subjects::reissuance(&ReissuanceId::new(id).map_err(|error| error.to_string())?);
                    let event_id = u32::try_from(index).map_err(|error| error.to_string())?;
                    project(
                        &reissuances,
                        stored_events_at(&subject, event_id, chrono::Utc::now(), events),
                    )
                    .await
                    .map_err(|error| format!("{error:?}"))?;
                }
                to_json(queries::list_reissuances(&reissuances.view).await)
            }
            "get-status-list" => {
                let events = by_id(given, STATUS_LIST, "id")?;
                let state: StatusListState = state_of(STATUS_LIST, &events, &parameter(&query, "status_list_id")?)?;
                to_json(queries::status_list(&state))
            }
            "get-status-list-token" => {
                let events = by_id(given, STATUS_LIST, "id")?;
                let id = parameter(&query, "status_list_id")?;
                let state: StatusListState = state_of(STATUS_LIST, &events, &id)?;
                let Some(item) = queries::status_list(&state) else {
                    return Ok(Value::Null);
                };
                let signer = crate::signing::InstanceSigner::new(Arc::new(
                    agent_secret_manager::subject::Subject::test_subject().await,
                ));
                let id = StatusListId::new(id).map_err(|error| error.to_string())?;
                crate::facade::signed_token(&signer, &id, item.list, chrono::Utc::now())
                    .await
                    .map(Value::String)
                    .map_err(|error| error.to_string())
            }
            "list-status-lists" => {
                let status_lists = StatusLists::default();
                for (index, (id, event)) in by_id(given, STATUS_LIST, "id")?.into_iter().enumerate() {
                    let events = typed_events::<StatusListEvent>(STATUS_LIST, vec![event])?;
                    let subject =
                        crate::subjects::status_list(&StatusListId::new(id).map_err(|error| error.to_string())?);
                    let event_id = u32::try_from(index).map_err(|error| error.to_string())?;
                    project(
                        &status_lists,
                        stored_events_at(&subject, event_id, chrono::Utc::now(), events),
                    )
                    .await
                    .map_err(|error| format!("{error:?}"))?;
                }
                let lists = queries::list_status_lists(&status_lists.view).await;
                if lists.is_empty() {
                    return Ok(Value::Null);
                }
                let mut by_id = serde_json::Map::new();
                for list in lists {
                    by_id.insert(list.id.clone(), to_json(list)?);
                }
                Ok(Value::Object(by_id))
            }
            "get-server-config"
            | "get-credential-issuer-metadata"
            | "get-authorization-server-metadata"
            | "get-sd-jwt-vc-type-metadata" => {
                let events = given
                    .into_iter()
                    .map(|ScopedMessage { aggregate, event, .. }| {
                        if aggregate.as_deref() == Some(SERVER_CONFIG) {
                            Ok(event)
                        } else {
                            Err(format!(
                                "event `{}` of `{aggregate:?}` is no event of the server config",
                                event.name
                            ))
                        }
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                let state: ServerConfig = replay(typed_events::<ServerConfigEvent>(SERVER_CONFIG, events)?)
                    .map_err(|error| error.to_string())?;
                let config = agent_shared::config::config();
                match query.name.as_str() {
                    "get-server-config" => to_json(queries::server_config(&state)),
                    "get-credential-issuer-metadata" => {
                        let display = config
                            .display
                            .iter()
                            .map(|display| serde_json::json!(display))
                            .collect();
                        to_json(queries::credential_issuer_metadata(&state, display))
                    }
                    "get-authorization-server-metadata" => to_json(queries::authorization_server_metadata(&state)),
                    _ => to_json(queries::type_metadata(
                        &state,
                        &parameter(&query, "credential_configuration_id")?,
                        &parameter(&query, "version")?,
                        config.public_url.as_str(),
                    )),
                }
            }
            other => Err(format!("no query `{other}`")),
        }
    }
}

/// Every aggregate and read model of the model that this crate holds is tested here, and every invariant, command,
/// event and query of the model is exercised by a scenario; what [`NOT_YET_HERE`] names is left out.
#[test]
fn every_issuance_aggregate_and_read_model_is_tested() {
    let problems: Vec<String> = check_coverage(
        &model(),
        &Tested {
            bounded_context: ISSUANCE,
            aggregates: &AGGREGATES,
            read_models: &READ_MODELS,
        },
    )
    .into_iter()
    .filter(|problem| !NOT_YET_HERE.iter().any(|name| problem.contains(name)))
    .collect();
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

/// The name inventory: the event types of each `Events` enum are those of the events of its aggregate in the model,
/// no more and no fewer, each the `cloudevents.type` annotation of its event; the commands this crate decides are
/// those of the model.
#[test]
fn names_are_those_of_the_model() {
    let model = model();
    let check_events = |aggregate: &str, event_types: &[&str]| {
        let modelled: BTreeSet<String> = model
            .events_of(ISSUANCE, aggregate)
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
    check_events(NONCE, NonceEvent::EVENT_TYPES);
    check_events(PUBLIC_OFFER, PublicOfferEvent::EVENT_TYPES);
    check_events(REISSUANCE, ReissuanceEvent::EVENT_TYPES);
    check_events(STATUS_LIST, StatusListEvent::EVENT_TYPES);
    check_events(SERVER_CONFIG, ServerConfigEvent::EVENT_TYPES);
    check_events(CREDENTIAL, CredentialEvent::EVENT_TYPES);
    check_events(OFFER, OfferEvent::EVENT_TYPES);

    for (aggregate, commands) in COMMANDS {
        let modelled: BTreeSet<&str> = model
            .commands_of(ISSUANCE, aggregate)
            .map(|command| command.name.as_str())
            .collect();
        let coded: BTreeSet<&str> = commands.iter().copied().collect();
        assert_eq!(coded, modelled, "the commands of `{aggregate}`");
    }
}

/// Each error variant of an aggregate is named by exactly one invariant of the aggregate in the model, but for
/// `TooLarge`, which the description of the aggregate names; and each invariant names a variant of the error enum.
pub(crate) fn assert_one_invariant_per_error(aggregate: &str, enum_name: &str, variants: &[&str]) {
    let model = model();
    let found = model.aggregate(ISSUANCE, aggregate).unwrap();
    let mut problems = Vec::new();
    for variant in variants {
        let named = format!("`{enum_name}::{variant}`");
        let invariants: Vec<&str> = found
            .invariants
            .iter()
            .filter(|invariant| invariant.rule.contains(&named))
            .map(|invariant| invariant.name.as_str())
            .collect();
        let expected = usize::from(*variant != "TooLarge");
        if invariants.len() != expected {
            problems.push(format!("{named} is named by the invariants {invariants:?}"));
        }
    }
    for invariant in &found.invariants {
        if !variants
            .iter()
            .any(|variant| invariant.rule.contains(&format!("`{enum_name}::{variant}`")))
        {
            problems.push(format!(
                "invariant `{}` names no variant of `{enum_name}`",
                invariant.name
            ));
        }
    }
    assert!(
        problems.is_empty(),
        "invariants and errors of aggregate `{aggregate}` disagree:\n  - {}",
        problems.join("\n  - ")
    );
}

#[test]
fn every_refusal_is_named_by_one_invariant() {
    use strum::VariantNames as _;

    assert_one_invariant_per_error(NONCE, "NonceError", NonceError::VARIANTS);
    assert_one_invariant_per_error(PUBLIC_OFFER, "PublicOfferError", PublicOfferError::VARIANTS);
    assert_one_invariant_per_error(REISSUANCE, "ReissuanceError", ReissuanceError::VARIANTS);
    assert_one_invariant_per_error(STATUS_LIST, "StatusListError", StatusListError::VARIANTS);
    assert_one_invariant_per_error(SERVER_CONFIG, "ServerConfigError", ServerConfigError::VARIANTS);
    assert_one_invariant_per_error(CREDENTIAL, "CredentialError", CredentialError::VARIANTS);
    assert_one_invariant_per_error(OFFER, "OfferError", OfferError::VARIANTS);
}

/// The fields of events that the scenarios of the model fill with a placeholder, a string, where the code writes an
/// object or an array: the model lets them be strings too, the schema the store registers does not. By event type,
/// field and the one type the code writes.
pub(crate) const PLACEHOLDER_FIELDS: [(&str, &str, &str); 4] = [
    (
        "com.impierce.unicore.issuance.status-list.created",
        "status_list",
        "object",
    ),
    (
        "com.impierce.unicore.issuance.status-list.index-added",
        "status_list",
        "object",
    ),
    (
        "com.impierce.unicore.issuance.status-list.index-added",
        "used_indices",
        "array",
    ),
    (
        "com.impierce.unicore.issuance.status-list.index-updated",
        "status_list",
        "object",
    ),
];

/// The schema of the model for `event_type`, with the fields of [`PLACEHOLDER_FIELDS`] of the one type the code writes.
fn strict(event_type: &str, mut schema: Value) -> Value {
    for (of, field, strict_type) in PLACEHOLDER_FIELDS {
        if of == event_type {
            schema["properties"][field]["type"] = Value::from(strict_type);
        }
    }
    schema
}

/// The data of a scenario with each placeholder in a field of [`PLACEHOLDER_FIELDS`] replaced by a value of the type
/// the code writes, as the fixtures of the scenarios do: an empty list, or no index in use.
fn resolved(event_type: &str, data: &Value) -> Value {
    let mut data = data.clone();
    for (of, field, strict_type) in PLACEHOLDER_FIELDS {
        if of == event_type && data[field].as_str().is_some_and(|text| text.starts_with('<')) {
            data[field] = if strict_type == "array" {
                Value::Array(vec![])
            } else {
                list_with(&[])
            };
        }
    }
    data
}

/// The placeholders of the fields of [`PLACEHOLDER_FIELDS`] are no data the store takes; resolved, the data are.
#[test]
fn the_registered_schemas_refuse_the_placeholders_of_the_scenarios() {
    let registered: HashMap<String, Value> = crate::facade::schemas()
        .into_iter()
        .map(|schema| (schema.event_type().to_string(), schema.schema().clone()))
        .collect();
    let data = serde_json::json!({ "id": "status-list-1", "status_list": "<empty status list>", "used_indices": [] });
    let event_type = "com.impierce.unicore.issuance.status-list.created";
    assert!(validate(&registered[event_type], &data, "placeholder").is_err());
    assert!(validate(&registered[event_type], &resolved(event_type, &data), "resolved").is_ok());
}

/// The schemas the store registers are the data schemas of the events of the model, but for the fields the scenarios
/// fill with placeholders, which are of the one type the code writes.
#[test]
fn registered_schemas_are_those_of_the_model() {
    let model = model();
    let modelled: HashMap<String, Value> = AGGREGATES
        .iter()
        .flat_map(|aggregate| {
            model.events_of(ISSUANCE, aggregate).map(|event| {
                let event_type = event_types::of(aggregate, &event.name);
                let schema = strict(&event_type, event.data.clone().unwrap_or(Value::Null));
                (event_type, schema)
            })
        })
        .collect();
    let registered: HashMap<String, Value> = crate::facade::schemas()
        .into_iter()
        .map(|schema| (schema.event_type().to_string(), schema.schema().clone()))
        .collect();
    assert_eq!(
        registered,
        modelled,
        "`src/schemas.json` differs from the model; it should be:\n{}",
        serde_json::to_string_pretty(&modelled).unwrap()
    );
    assert_eq!(crate::schemas::all().len(), registered.len());
}

/// The data of every event and command in the scenarios of the model matches the schema the model gives it, and the
/// data of every event of an aggregate of this crate also the schema this crate registers for its type.
#[test]
fn scenario_data_match_the_schemas() {
    let model = model();
    let registered: HashMap<String, Value> = crate::facade::schemas()
        .into_iter()
        .map(|schema| (schema.event_type().to_string(), schema.schema().clone()))
        .collect();
    let mut mismatches = check_scenario_data(&model, ISSUANCE);
    for datum in scenario_data(&model, ISSUANCE) {
        let DataOf::Event {
            bounded_context: ISSUANCE,
            aggregate,
            event,
        } = datum.of
        else {
            continue;
        };
        if !AGGREGATES.contains(&aggregate) {
            continue;
        }
        let what = datum.describe();
        let event_type = event_types::of(aggregate, event);
        match registered.get(&event_type) {
            Some(schema) => mismatches.extend(
                validate(
                    schema,
                    &resolved(&event_type, datum.data),
                    &format!("{what}, registered"),
                )
                .err(),
            ),
            None => mismatches.push(format!("{what}: no registered schema")),
        }
    }
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

pub(crate) async fn aggregate_behaves_as_modelled(aggregate: &'static str, fixtures: &Fixtures) {
    run_features(&model(), ISSUANCE, aggregate, fixtures, &[], &Adapter { aggregate })
        .await
        .assert_conforms();
}

/// The model without the scenarios of [`SCENARIOS_NOT_YET_HERE`].
fn model_of_this_crate() -> Model {
    let mut model = model();
    for feature in &mut model.read_model_features {
        let read_model = feature.scope.read_model.clone().unwrap_or_default();
        feature
            .scenarios
            .retain(|scenario| !SCENARIOS_NOT_YET_HERE.contains(&(read_model.as_str(), scenario.name.as_str())));
    }
    model
}

#[test]
fn the_scenarios_held_back_are_scenarios_of_the_model() {
    let model = model();
    for (_, scenario) in SCENARIOS_NOT_YET_HERE {
        assert!(model.has_scenario(ISSUANCE, scenario), "{scenario}");
    }
}

pub(crate) async fn read_model_answers_as_modelled(read_model: &str, fixtures: &Fixtures) {
    run_read_model_features(
        &model_of_this_crate(),
        ISSUANCE,
        read_model,
        fixtures,
        &[],
        &ReadModelsAdapter,
    )
    .await
    .assert_conforms();
}

#[tokio::test]
async fn nonce_behaves_as_modelled() {
    aggregate_behaves_as_modelled(NONCE, &Fixtures::new()).await;
}

/// Checks that a value is an RFC 3339 time between the time the matcher was made, before the scenarios run, and the
/// time it is called, after the command.
pub(crate) fn time_of_the_command() -> impl Fn(&Value) -> Result<(), String> {
    let earliest = chrono::Utc::now();
    move |value| {
        let text = value.as_str().ok_or_else(|| format!("{value} is no string"))?;
        let time = chrono::DateTime::parse_from_rfc3339(text).map_err(|error| format!("`{text}`: {error}"))?;
        let latest = chrono::Utc::now();
        if (earliest..=latest).contains(&time.to_utc()) {
            Ok(())
        } else {
            Err(format!("`{text}` is not between {earliest} and {latest}"))
        }
    }
}

#[tokio::test]
async fn public_offer_behaves_as_modelled() {
    let fixtures = Fixtures::new().matcher("<time of the command>", time_of_the_command());
    aggregate_behaves_as_modelled(PUBLIC_OFFER, &fixtures).await;
}

#[tokio::test]
async fn public_offers_answer_as_modelled() {
    read_model_answers_as_modelled("public-offers", &Fixtures::new()).await;
}

#[tokio::test]
async fn reissuance_behaves_as_modelled() {
    let fixtures = Fixtures::new().matcher("<time of the command>", time_of_the_command());
    aggregate_behaves_as_modelled(REISSUANCE, &fixtures).await;
}

#[tokio::test]
async fn reissuances_answer_as_modelled() {
    read_model_answers_as_modelled("reissuances", &Fixtures::new()).await;
}

/// A list of 8192 entries with the statuses `entries` and every other entry `VALID`.
pub(crate) fn list_with(entries: &[(u64, u8)]) -> Value {
    let mut list = StatusList::from_bytes(2, vec![0; 2048]).unwrap();
    for (index, status) in entries {
        list.set(*index, StatusType(*status)).unwrap();
    }
    serde_json::to_value(list).unwrap()
}

/// Checks that a value is a list of 8192 two-bit entries with the statuses `entries`, and every other entry `VALID`
/// or `INVALID`, as the random values of entries not in use are, with both among them.
pub(crate) fn random_elsewhere(entries: &'static [(u64, u8)]) -> impl Fn(&Value) -> Result<(), String> {
    move |value| {
        let list: StatusList = serde_json::from_value(value.clone()).map_err(|error| error.to_string())?;
        if list.bits() != 2 || list.len() != crate::status_list::ENTRIES {
            return Err(format!("a list of {} entries of {} bits", list.len(), list.bits()));
        }
        let mut random = [0usize; 2];
        for index in 0..crate::status_list::ENTRIES as u64 {
            let status = list.get(index).unwrap().value();
            match entries.iter().find(|(entry, _)| *entry == index) {
                Some((_, expected)) if status != *expected => {
                    return Err(format!("entry {index} is {status}, not {expected}"))
                }
                Some(_) => {}
                None if status > 1 => return Err(format!("entry {index} is {status}, neither 0 nor 1")),
                None => random[usize::from(status)] += 1,
            }
        }
        if random.contains(&0) {
            return Err(format!("the entries not named are not random: {random:?}"));
        }
        Ok(())
    }
}

/// The values of the placeholders of indices in use.
pub(crate) fn indices_fixtures(fixtures: Fixtures) -> Fixtures {
    let in_use = |count: usize| Value::from((1000..1000 + count).collect::<Vec<_>>());
    let mut then_123: Vec<usize> = (1000..6733).collect();
    then_123.push(123);
    fixtures
        .value("<5733 indices in use>", in_use(5733))
        .value("<5734 indices in use>", in_use(5734))
        .value("<5733 indices in use, then 123>", Value::from(then_123))
}

#[tokio::test]
async fn status_list_behaves_as_modelled() {
    let fixtures = Fixtures::new()
        .value("<empty status list>", list_with(&[]))
        .matcher("<list: 123 VALID; random elsewhere>", random_elsewhere(&[(123, 0)]))
        .matcher(
            "<list: 123 VALID, 8191 SUSPENDED; random elsewhere>",
            random_elsewhere(&[(123, 0), (8191, 2)]),
        )
        .matcher("<list: 123 INVALID; random elsewhere>", random_elsewhere(&[(123, 1)]))
        .matcher("<list: 123 status 3; random elsewhere>", random_elsewhere(&[(123, 3)]));
    aggregate_behaves_as_modelled(STATUS_LIST, &indices_fixtures(fixtures)).await;
}

/// Checks that a value is a status list token of the list `status_list_id` with the list `list`, signed by the key of
/// the test subject its `kid` names, of type `statuslist+jwt`, without `iss`, `exp` and `ttl`.
fn status_list_token(status_list_id: &'static str, list: Value) -> impl Fn(&Value) -> Result<(), String> {
    move |value| {
        let jwt = value.as_str().ok_or_else(|| format!("{value} is no string"))?;
        let header = jsonwebtoken::decode_header(jwt).map_err(|error| error.to_string())?;
        if header.typ.as_deref() != Some(StatusListToken::TYP) {
            return Err(format!("the type is {:?}", header.typ));
        }
        let kid = header.kid.ok_or("no `kid`")?;
        let key = tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async {
                agent_secret_manager::subject::Subject::test_subject()
                    .await
                    .resolve_public_key(&kid)
                    .await
            })
        })
        .map_err(|error| error.to_string())?;
        let mut validation = jsonwebtoken::Validation::new(header.alg);
        validation.required_spec_claims.clear();
        validation.validate_exp = false;
        let claims: Value = jsonwebtoken::decode(
            jwt,
            &key.to_decoding_key().map_err(|error| error.to_string())?,
            &validation,
        )
        .map_err(|error| format!("the signature does not verify: {error}"))?
        .claims;
        let sub = format!("https://my-domain.example.org/ietf-oauth-token-status-list/{status_list_id}");
        if claims["sub"] != sub.as_str() || claims["status_list"] != list || !claims["iat"].is_i64() {
            return Err(format!("unexpected claims {claims}"));
        }
        for absent in ["iss", "exp", "ttl"] {
            if claims.get(absent).is_some() {
                return Err(format!("the claim `{absent}` is present"));
            }
        }
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn status_lists_answer_as_modelled() {
    let fixtures = Fixtures::new()
        .value("<empty status list>", list_with(&[]))
        .value("<list with 123 INVALID>", list_with(&[(123, 1)]))
        .matcher(
            "<status list token of status-list-1 with 123 INVALID signed by the instance>",
            status_list_token("status-list-1", list_with(&[(123, 1)])),
        );
    read_model_answers_as_modelled("status-lists", &fixtures).await;
}

#[tokio::test]
async fn server_config_behaves_as_modelled() {
    aggregate_behaves_as_modelled(SERVER_CONFIG, &Fixtures::new()).await;
}

#[tokio::test]
async fn server_configs_answer_as_modelled() {
    read_model_answers_as_modelled("server-configs", &Fixtures::new()).await;
}

#[tokio::test]
async fn credentials_answer_as_modelled() {
    use oid4vci::credential_issuer::credential_configurations_supported::CredentialConfigurationsSupportedObject;

    let fixtures = Fixtures::new().value(
        "<default credential configuration>",
        serde_json::to_value(CredentialConfigurationsSupportedObject::default()).unwrap(),
    );
    read_model_answers_as_modelled("credentials", &fixtures).await;
}

#[tokio::test]
async fn offers_answer_as_modelled() {
    read_model_answers_as_modelled("offers", &Fixtures::new()).await;
}

#[tokio::test]
async fn nonces_answer_as_modelled() {
    read_model_answers_as_modelled("nonces", &Fixtures::new()).await;
}

/// Every entry of `model/issuance/BEHAVIOUR-CHANGES.md` with a heading of its own names the scenarios that show it,
/// and each is a scenario of the model of the context, which this crate passes.
#[test]
fn behaviour_changes_with_a_heading_name_scenarios_of_the_model() {
    let path = Model::default_directory().join("issuance/BEHAVIOUR-CHANGES.md");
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
                model.has_scenario(ISSUANCE, scenario),
                "{entry} names `{scenario}`, which no feature of `{ISSUANCE}` has"
            );
        }
    }
}
