//! Checks the aggregates and views of this crate against the model of the `library` bounded context under
//! `model/library`: their command and event names (layer 1), the scenarios of the aggregates' features (layer 2), run
//! with the `cqrs-es` test framework, and those of the read models' features (layer 3), answered by the HTTP API of
//! `agent_api_http` on the views of this crate.
//!
//! The model describes this crate as it is, so there are no known differences.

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
    assert_coverage, assert_inventory, assert_scenario_data, run_features, run_read_model_features, Fixtures,
    Inventory, Message, Model, ReadModelAdapter, ScopedMessage, Tested,
};
use serde::de::DeserializeOwned;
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
            commands_not_in_code: &[],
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

    run_features(&model, LIBRARY, CATALOG, &Fixtures::new(), &[], &adapter)
        .await
        .assert_conforms();
}

#[tokio::test]
async fn template_behaves_as_modelled() {
    let model = model();
    let adapter = CqrsAdapter::<Template>::new(&model, LIBRARY, TEMPLATE, (), template_command);
    let fixtures = Fixtures::new().matcher("<time of the change>", rfc_3339);

    run_features(&model, LIBRARY, TEMPLATE, &fixtures, &[], &adapter)
        .await
        .assert_conforms();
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

async fn read_model_answers_as_modelled(read_model: &str) {
    let fixtures = match read_model {
        "catalogs" => Fixtures::new().matcher("<time of projection>", rfc_3339),
        _ => Fixtures::new(),
    };
    run_read_model_features(&model(), LIBRARY, read_model, &fixtures, &[], &HttpAdapter)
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
