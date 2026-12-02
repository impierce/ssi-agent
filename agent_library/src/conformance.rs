//! Checks the aggregates and views of this crate against the model of the `library` bounded context under
//! `model/library`: their command and event names (layer 1), the scenarios of the aggregates' features (layer 2), run
//! with the `cqrs-es` test framework, and those of the read models' features (layer 3), answered by the HTTP API of
//! `agent_api_http` on the views of this crate.
//!
//! The model describes `bc-library`. Where this crate behaves differently, the scenario is listed as a known
//! difference with what this crate does instead, documented in `model/library/BEHAVIOUR-CHANGES.md`. Besides, its
//! template events carry `modified_at`, which the events of the model do not (`L-B-5`): the scenarios run through
//! [`TimedAdapter`], which adds it to the given events and checks and removes it from the published ones.

use crate::catalog::services::{CatalogServiceImpl, CatalogServices};
use crate::catalog::{aggregate::Catalog, command::CatalogCommand, event::CatalogEvent};
use crate::template::aggregate::{Status, Template};
use crate::template::views::TemplateView;
use crate::template::{command::TemplateCommand, event::TemplateEvent};
use agent_shared::conformance::{from_data, CqrsAdapter};
use agent_shared::custom_queries::ListAllQuery;
use agent_shared::generic_query::generic_query;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use cqrs_es::persist::{ViewContext, ViewRepository as _};
use cqrs_es::{Aggregate, EventEnvelope, Query as _, View};
use model_conformance::scenario::tag;
use model_conformance::{
    assert_coverage, assert_documented, assert_inventory, assert_scenario_data, run_features, run_read_model_features,
    Fixtures, Inventory, KnownDifference, Message, Model, Outcome, ReadModelAdapter, ScenarioAdapter, ScopedMessage,
    Tested,
};
use serde::de::DeserializeOwned;
use serde_json::json;
use serde_json::Value;
use shared_kernel::test_utils::in_memory::MemViewRepository;
use std::any::type_name;
use std::collections::HashMap;
use std::sync::Arc;
use strum::VariantNames as _;
use tower::ServiceExt as _;

const LIBRARY: &str = "library";
const CATALOG: &str = "catalog";
const TEMPLATE: &str = "template";

/// The aggregates of the `library` bounded context, by their name in the model. Each has a name inventory test and a
/// scenario test below.
const AGGREGATES: [&str; 2] = [CATALOG, TEMPLATE];

/// The read models of the `library` bounded context, by their name in the model. Each has a scenario test below.
const READ_MODELS: [&str; 2] = ["catalogs", "templates"];

/// The templates the `templates` read model holds for the scenarios of catalogs, with their status. A deleted
/// template is kept by the view by ID, which treats it as missing.
const TEMPLATES_OF_CATALOG_SCENARIOS: [(&str, Status); 4] = [
    ("template-1", Status::Published),
    ("template-2", Status::Draft),
    ("template-3", Status::Archived),
    ("deleted-template", Status::Deleted),
];

fn model() -> Model {
    Model::load().unwrap()
}

/// Every aggregate and read model of the model is tested here, and every invariant, command, event and query of the
/// model is exercised by a scenario.
#[test]
fn every_library_aggregate_and_read_model_is_tested() {
    assert_coverage(
        &model(),
        &Tested {
            bounded_context: LIBRARY,
            aggregates: &AGGREGATES,
            read_models: &READ_MODELS,
        },
    );
}

/// The data of every event and command in the scenarios of the model matches the schema the model gives it.
#[test]
fn scenario_data_match_the_schemas() {
    assert_scenario_data(&model(), LIBRARY);
}

#[test]
fn catalog_names_match() {
    assert_inventory(
        &model(),
        &Inventory {
            bounded_context: LIBRARY,
            aggregate: CATALOG,
            aggregate_type: Catalog::TYPE,
            aggregate_rust_type: type_name::<Catalog>(),
            command_enum: type_name::<CatalogCommand>(),
            command_variants: CatalogCommand::VARIANTS,
            event_enum: type_name::<CatalogEvent>(),
            event_variants: CatalogEvent::VARIANTS,
            commands_not_in_code: &[],
        },
    );
}

#[test]
fn template_names_match() {
    assert_inventory(
        &model(),
        &Inventory {
            bounded_context: LIBRARY,
            aggregate: TEMPLATE,
            aggregate_type: Template::TYPE,
            aggregate_rust_type: type_name::<Template>(),
            command_enum: type_name::<TemplateCommand>(),
            command_variants: TemplateCommand::VARIANTS,
            event_enum: type_name::<TemplateEvent>(),
            event_variants: TemplateEvent::VARIANTS,
            commands_not_in_code: &["update-template"],
        },
    );
}

/// Builds the command `variant` of an enum whose variants are structs, from the data of a scenario, which must have
/// exactly the fields of the variant. The enums deserialize untagged, which cannot tell variants of the same fields
/// apart.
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

/// The command `variant` of a catalog, from the data of a scenario.
fn catalog_command(variant: &str, data: Value) -> Result<CatalogCommand, String> {
    use crate::catalog::aggregate::{CatalogDisplay, CatalogVisibility};

    command_of!(variant, data, CatalogCommand {
        CreateCatalog { catalog_id: String, display: CatalogDisplay, visibility: CatalogVisibility },
        ChangeCatalogAppearance { catalog_id: String, display: CatalogDisplay },
        MakeCatalogPublic { catalog_id: String },
        MakeCatalogPrivate { catalog_id: String },
        AddTemplateIds { catalog_id: String, template_ids: Vec<String> },
        RemoveTemplateIds { catalog_id: String, template_ids: Vec<String> },
        DeleteCatalog { catalog_id: String },
    })
}

/// The command `variant` of a template, from the data of a scenario.
fn template_command(variant: &str, data: Value) -> Result<TemplateCommand, String> {
    use crate::template::command::{
        DataModel, Display, Expiration, HolderType, PropertyAttribute, PublicTemplateContent, TemplateOrigin,
        Visibility,
    };
    use agent_shared::config::Authorization;

    type Attributes = HashMap<String, PropertyAttribute>;

    command_of!(variant, data, TemplateCommand {
        CreateNewTemplate {
            template_id: String,
            source_template_id: Option<String>,
            title: String,
            display: Box<Option<Display>>,
            data_model: DataModel,
            holder_type: HolderType,
            tags: Option<Vec<String>>,
            status: Status,
            visibility: Visibility,
            credential_expiration: Option<Expiration>,
            description: Option<String>,
            r#type: Vec<String>,
            schema: Box<Option<Value>>,
            schema_properties_attributes: Option<Attributes>,
            holder_authorization: Authorization,
            origin: Option<Box<TemplateOrigin>>,
        },
        UpdateTitle { template_id: String, title: String },
        UpdateDisplay { template_id: String, display: Display },
        UpdateTags { template_id: String, tags: Vec<String> },
        UpdateStatus { template_id: String, status: Status },
        UpdateVisibility { template_id: String, visibility: Visibility },
        UpdateDescription { template_id: String, description: String },
        UpdateType { template_id: String, r#type: Vec<String> },
        UpdateSchema { template_id: String, schema: Value },
        UpdateSchemaPropertiesAttributes { template_id: String, schema_properties_attributes: Attributes },
        UpdateCredentialExpiration { template_id: String, credential_expiration: Expiration },
        UpdateHolderAuthorization { template_id: String, holder_authorization: Authorization },
        ReplaceContent { template_id: String, content: Box<PublicTemplateContent>, origin: Option<TemplateOrigin> },
        UpdateOrigin { template_id: String, origin: Option<TemplateOrigin> },
        DeleteTemplate { template_id: String },
    })
}

/// Whether `value` is an RFC 3339 date and time.
fn rfc_3339(value: &Value) -> Result<(), String> {
    let text = value.as_str().ok_or_else(|| format!("{value} is no string"))?;
    chrono::DateTime::parse_from_rfc3339(text)
        .map(|_| ())
        .map_err(|error| format!("`{text}` is no RFC 3339 date and time: {error}"))
}

/// The services of a catalog: the real check against a view of templates that holds
/// [`TEMPLATES_OF_CATALOG_SCENARIOS`].
async fn catalog_services() -> Arc<dyn CatalogServices> {
    let templates = MemViewRepository::<TemplateView, Template>::default();
    for (template_id, status) in TEMPLATES_OF_CATALOG_SCENARIOS {
        let view = TemplateView {
            template_id: template_id.to_string(),
            status,
            ..TemplateView::default()
        };
        templates
            .update_view(view, ViewContext::new(template_id.to_string(), 0))
            .await
            .unwrap();
    }
    Arc::new(CatalogServiceImpl {
        template_view_repo: Arc::new(templates),
    })
}

#[tokio::test]
async fn catalog_behaves_as_modelled() {
    let model = model();
    let adapter = CqrsAdapter::<Catalog>::new(&model, LIBRARY, CATALOG, catalog_services().await, catalog_command);

    run_features(
        &model,
        LIBRARY,
        CATALOG,
        &Fixtures::new(),
        &known_differences(),
        &adapter,
    )
    .await
    .assert_conforms();
}

#[tokio::test]
async fn template_behaves_as_modelled() {
    let model = model();
    let adapter = TimedAdapter(CqrsAdapter::<Template>::new(
        &model,
        LIBRARY,
        TEMPLATE,
        (),
        template_command,
    ));

    run_features(
        &model,
        LIBRARY,
        TEMPLATE,
        &Fixtures::new(),
        &known_differences(),
        &adapter,
    )
    .await
    .assert_conforms();
}

const BEHAVIOUR_CHANGES: &str = "model/library/BEHAVIOUR-CHANGES.md";

/// The scenarios on which this crate does not behave as the model, which describes `bc-library`, says, with the
/// entry of `model/library/BEHAVIOUR-CHANGES.md` that documents each and what this crate does instead.
fn known_differences() -> Vec<KnownDifference> {
    let created_catalog = |name: &str, description: &str, visibility: &str| json!({ "id": "catalog-1", "display": { "name": name, "description": description, "icon": null }, "visibility": visibility });
    // The template the creation again sends: a public draft without display, tags, description or schema.
    let again = json!({
        "template_id": "template-1",
        "source_template_id": null,
        "title": "Diploma",
        "display": null,
        "data_model": "w3c_vc_data_model_v2-0",
        "holder_type": "individual",
        "tags": null,
        "status": "draft",
        "visibility": "public",
        "credential_expiration": { "type": "never" },
        "description": null,
        "type": ["VerifiableCredential"],
        "schema": null,
        "schema_properties_attributes": null,
        "holder_authorization": { "pre_authorized": true },
    });
    let mut differences = vec![
        KnownDifference::events(
            CATALOG,
            "create-catalog-again",
            "L-B-1",
            [("created", created_catalog("Badges", "Badges of the faculty", "Public"))],
        ),
        KnownDifference::events(TEMPLATE, "create-template-again", "L-B-1", [("created", again.clone())]),
        KnownDifference::events(
            TEMPLATE,
            "create-template-again-after-deletion",
            "L-B-1",
            [("created", again)],
        ),
        KnownDifference::events(
            CATALOG,
            "create-catalog-again-after-deletion",
            "L-B-1",
            [("created", created_catalog("Badges", "Badges of the faculty", "Public"))],
        ),
        KnownDifference::events(
            TEMPLATE,
            "replace-content-clearing-display-name",
            "L-B-16",
            [("origin-updated", json!({ "template_id": "template-1", "origin": null }))],
        ),
        KnownDifference::events(
            CATALOG,
            "change-appearance-of-unknown-catalog",
            "L-B-2",
            [(
                "appearance-changed",
                json!({ "id": "catalog-1", "display": { "name": "Diplomas", "description": "Diplomas of the faculty", "icon": null } }),
            )],
        ),
        KnownDifference::events(
            CATALOG,
            "delete-unknown-catalog",
            "L-B-2",
            [("deleted", json!({ "id": "catalog-1" }))],
        ),
        KnownDifference::events(
            TEMPLATE,
            "update-title-of-unknown-template",
            "L-B-2",
            [(
                "title-updated",
                json!({ "template_id": "template-1", "title": "Diploma" }),
            )],
        ),
        KnownDifference::events(
            TEMPLATE,
            "delete-unknown-template",
            "L-B-2",
            [("deleted", json!({ "template_id": "template-1" }))],
        ),
    ];
    differences.extend(
        [
            "update-title-of-deleted-template",
            "update-display-of-deleted-template",
            "update-tags-of-deleted-template",
            "update-status-of-deleted-template",
            "update-visibility-of-deleted-template",
            "update-description-of-deleted-template",
            "update-type-of-deleted-template",
            "update-schema-of-deleted-template",
            "update-attributes-of-deleted-template",
            "update-credential-expiration-of-deleted-template",
            "update-holder-authorization-of-deleted-template",
            "replace-content-of-deleted-template",
            "update-origin-of-deleted-template",
            "delete-deleted-template",
            "delete-template-deleted-by-status",
        ]
        .map(|scenario| {
            KnownDifference::rejected(TEMPLATE, scenario, "L-B-2", "TemplateError::DeletedTemplateTerminal")
        }),
    );
    differences.extend(
        [
            "update-template-of-several-fields",
            "update-template-refused-in-the-middle",
            "update-template-with-invalid-origin",
            "update-template-without-fields",
            "update-template-of-unknown-template",
        ]
        .map(|scenario| {
            KnownDifference::not_expressible(
                TEMPLATE,
                scenario,
                "L-B-3",
                "no command `update-template`: `POST /v0/update-template` sends one command per field",
            )
        }),
    );
    differences.extend(catalog_times());
    differences
}

/// The read-model scenarios of catalogs that show `modified_at`: this crate answers with the time at which its view
/// applied the catalog's last event, not the time of that event (`L-B-4`).
fn catalog_times() -> Vec<KnownDifference> {
    fn at_projection(value: &mut Value) {
        match value {
            Value::Object(object) => {
                for (key, member) in object.iter_mut() {
                    if key == "modified_at" {
                        *member = json!("<time of projection>");
                    } else {
                        at_projection(member);
                    }
                }
            }
            Value::Array(items) => items.iter_mut().for_each(at_projection),
            _ => {}
        }
    }

    let model = model();
    model
        .read_model_features_of(LIBRARY, "catalogs")
        .flat_map(|feature| &feature.scenarios)
        .filter_map(|scenario| {
            let model_conformance::model::ReadModelThen::Result(result) = &scenario.then else {
                return None;
            };
            let mut deviating = result.clone();
            at_projection(&mut deviating);
            (deviating != *result).then(|| {
                let name: &'static str = Box::leak(scenario.name.clone().into_boxed_str());
                KnownDifference::result("catalogs", name, "L-B-4", deviating)
            })
        })
        .collect()
}

#[test]
fn known_differences_are_those_documented() {
    let path = Model::default_directory().join("library/BEHAVIOUR-CHANGES.md");
    let markdown = std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    assert_documented(&markdown, BEHAVIOUR_CHANGES, &model(), LIBRARY, &known_differences());
}

/// The time this crate's template events carry, which the events of the model do not (`L-B-5`).
const MODIFIED_AT: &str = "modified_at";

/// Whether the template event named `event` in the model carries `modified_at` in this crate: all but `deleted`.
fn carries_modified_at(event: &str) -> bool {
    event != "deleted"
}

/// Runs the scenarios of templates through the adapter on `cqrs-es`, adding `modified_at` to the given events and
/// checking that every published event carries it as an RFC 3339 time, which it then removes.
struct TimedAdapter(CqrsAdapter<Template>);

impl ScenarioAdapter for TimedAdapter {
    async fn run(&self, given: Vec<Message>, when: Message) -> Result<Outcome, String> {
        let given = given
            .into_iter()
            .map(|mut event| {
                if carries_modified_at(&event.name) {
                    event.data[MODIFIED_AT] = json!("2024-01-01T00:00:00Z");
                }
                event
            })
            .collect();
        match self.0.run(given, when).await? {
            Outcome::Events(events) => events
                .into_iter()
                .map(|mut event| {
                    if carries_modified_at(&event.name) {
                        let time = event
                            .data
                            .as_object_mut()
                            .and_then(|data| data.remove(MODIFIED_AT))
                            .ok_or_else(|| format!("event `{}` without `{MODIFIED_AT}`", event.name))?;
                        rfc_3339(&time)?;
                    }
                    Ok(event)
                })
                .collect::<Result<_, String>>()
                .map(Outcome::Events),
            rejected => Ok(rejected),
        }
    }
}

/// Answers the queries of a read model through the HTTP API of `agent_api_http`, on the views of this crate fed with
/// the scenario's events through the queries the application registers for them (`GenericQuery` for the view of one
/// aggregate, `ListAllQuery` for the view of all). An answer `404` is `null`.
///
/// The API links the library crate itself, not the build of it under test, so the views and events are those of
/// `::agent_library`.
struct HttpAdapter;

/// Feeds the events of `given`, each an event of `aggregate` whose ID is its data's `id_field`, into `one`, the view
/// by ID, and into `all`, the view of all named `all_name`.
async fn feed<A, V, AV>(
    aggregate: &str,
    id_field: &str,
    given: Vec<ScopedMessage>,
    one: Arc<MemViewRepository<V, A>>,
    all: Arc<MemViewRepository<AV, A>>,
    all_name: &str,
) -> Result<(), String>
where
    A: Aggregate + 'static,
    A::Event: DeserializeOwned,
    V: View<A> + Clone + 'static,
    AV: View<A> + Clone + 'static,
{
    let names = model().names(LIBRARY, aggregate).map_err(|error| error.0)?;
    let one_query = generic_query(one);
    let all_query = ListAllQuery::new(all, all_name);
    let mut sequences: HashMap<String, usize> = HashMap::new();
    for ScopedMessage {
        aggregate: event_aggregate,
        event,
        ..
    } in given
    {
        if event_aggregate.as_deref() != Some(aggregate) {
            return Err(format!("event `{}` is not one of `{aggregate}`", event.name));
        }
        let aggregate_id = event.data[id_field]
            .as_str()
            .ok_or_else(|| format!("event `{}` has no `{id_field}`", event.name))?
            .to_string();
        let variant = names.event_variant(&event.name).map_err(|error| error.0)?;
        let payload: A::Event = serde_json::from_value(tag(variant, event.data))
            .map_err(|error| format!("event `{}` does not deserialize: {error}", event.name))?;
        let sequence = sequences.entry(aggregate_id.clone()).or_default();
        *sequence += 1;
        let envelope = EventEnvelope {
            aggregate_id: aggregate_id.clone(),
            sequence: *sequence,
            payload,
            metadata: HashMap::new(),
        };
        one_query.dispatch(&aggregate_id, std::slice::from_ref(&envelope)).await;
        all_query.dispatch(&aggregate_id, &[envelope]).await;
    }
    Ok(())
}

fn parameter(query: &Message, name: &str) -> Result<String, String> {
    query.data[name]
        .as_str()
        .map(ToString::to_string)
        .ok_or_else(|| format!("query `{}` without the parameter `{name}`", query.name))
}

impl ReadModelAdapter for HttpAdapter {
    async fn query(&self, given: Vec<ScopedMessage>, query: Message) -> Result<Value, String> {
        use ::agent_library::catalog::{
            aggregate::Catalog, views::view_all_catalogs::AllCatalogsView, views::CatalogView,
        };
        use ::agent_library::template::{
            aggregate::Template, views::all_templates::AllTemplatesView, views::TemplateView,
        };

        let mut state =
            ::agent_library::library_state(&agent_store::in_memory::InMemory, &Default::default(), vec![]).await;

        // The time of a template event is in its data in this crate: the time the features give the event.
        let given = given
            .into_iter()
            .enumerate()
            .map(|(index, mut scoped)| {
                if scoped.aggregate.as_deref() == Some(TEMPLATE) && carries_modified_at(&scoped.event.name) {
                    scoped.event.data[MODIFIED_AT] = json!(time_of_event(index + 1).to_rfc3339());
                }
                scoped
            })
            .collect::<Vec<_>>();
        let (templates, catalogs): (Vec<_>, Vec<_>) = given
            .into_iter()
            .partition(|event| event.aggregate.as_deref() == Some(TEMPLATE));
        let template = Arc::new(MemViewRepository::<TemplateView, Template>::default());
        let all_templates = Arc::new(MemViewRepository::<AllTemplatesView, Template>::default());
        feed(
            TEMPLATE,
            "template_id",
            templates,
            Arc::clone(&template),
            Arc::clone(&all_templates),
            "all_templates",
        )
        .await?;
        let catalog = Arc::new(MemViewRepository::<CatalogView, Catalog>::default());
        let all_catalogs = Arc::new(MemViewRepository::<AllCatalogsView, Catalog>::default());
        feed(
            CATALOG,
            "id",
            catalogs,
            Arc::clone(&catalog),
            Arc::clone(&all_catalogs),
            "all_catalogs",
        )
        .await?;
        state.query.template = template;
        state.query.all_templates = all_templates;
        state.query.catalog = catalog;
        state.query.all_catalogs = all_catalogs;
        let state = Arc::new(state);

        let path = match query.name.as_str() {
            "get-template-by-id" => format!("/v0/get-template-by-id/{}", parameter(&query, "id")?),
            "get-all-templates" => "/v0/list-all-templates".to_string(),
            "get-public-templates" => "/public/templates".to_string(),
            "get-catalog-by-id" => format!("/v0/get-catalog-by-id/{}", parameter(&query, "catalog_id")?),
            "get-all-catalogs" => "/v0/get-all-catalogs".to_string(),
            other => return Err(format!("no query `{other}`")),
        };
        let router =
            agent_api_http::v0::library::router(Arc::clone(&state)).merge(agent_api_http::public::router(Some(state)));
        let response = router
            .oneshot(
                Request::get(&path)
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
}

/// The time at which the n-th event of the `given` of a read-model scenario, counting from 1, was stored, as the
/// features of the read models say: midnight UTC of 1 January 2024 plus n - 1 days.
fn time_of_event(n: usize) -> chrono::DateTime<chrono::Utc> {
    let first = chrono::DateTime::parse_from_rfc3339("2024-01-01T00:00:00Z")
        .unwrap()
        .to_utc();
    first + chrono::Days::new(u64::try_from(n - 1).unwrap())
}

async fn read_model_answers_as_modelled(read_model: &str) {
    let fixtures = match read_model {
        "catalogs" => Fixtures::new().matcher("<time of projection>", rfc_3339),
        _ => Fixtures::new(),
    };
    run_read_model_features(
        &model(),
        LIBRARY,
        read_model,
        &fixtures,
        &known_differences(),
        &HttpAdapter,
    )
    .await
    .assert_conforms();
}

#[tokio::test]
async fn catalogs_answer_as_modelled() {
    read_model_answers_as_modelled("catalogs").await;
}

#[tokio::test]
async fn templates_answer_as_modelled() {
    read_model_answers_as_modelled("templates").await;
}
