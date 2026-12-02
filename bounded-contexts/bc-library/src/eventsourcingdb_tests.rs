//! The facade against a real `EventSourcingDB` (feature `docker-tests`). Every test starts a database of its own, see
//! `eventsourcingdb::test_database`. The comparisons with `agent_library` run its HTTP handlers on the in-memory event
//! store.

use crate::access::Access;
use crate::catalog::{add_template_ids, AddTemplateIds};
use crate::conformance::size;
use crate::error::{CatalogError, TemplateError};
use crate::facade::{Library, LibraryError, NewTemplate};
use crate::subjects::TEMPLATES;
use crate::template::{CreateNewTemplate, TemplateChanges, TemplateCreated, TemplateEvent, TemplateState};
use crate::Id;
use agent_library::catalog::aggregate::{CatalogDisplay, CatalogVisibility};
use agent_library::template::aggregate::{Display, Logo, Status, Visibility};
use architecturekit::eventsourcingdb::Event as StoredEvent;
use architecturekit::{Decider, EventOn, Precondition, Store};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use eventsourcingdb::test_database::Database;
use eventsourcingdb::StoreFailure;
use futures::{StreamExt as _, TryStreamExt as _};
use serde_json::{json, Value};
use shared_kernel::async_trait;
use shared_kernel::authorization::{
    Actor, AuthorizationChecker, AuthorizationError, AuthorizationOperation, AuthorizationRequest, Caller,
};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tower::ServiceExt as _;

const SOURCE: &str = "https://unicore.test";

async fn start(database: &Database) -> Library {
    Library::start(database.client(), SOURCE).await.unwrap()
}

fn new_template(title: &str) -> NewTemplate {
    NewTemplate {
        title: title.to_string(),
        tags: Some(vec!["degree".to_string()]),
        description: Some("Awarded on graduation".to_string()),
        schema: Some(json!({ "type": "object", "properties": { "name": { "type": "string" } } })),
        ..NewTemplate::default()
    }
}

fn display(name: &str) -> CatalogDisplay {
    CatalogDisplay {
        name: name.to_string(),
        description: "Of the faculty".to_string(),
        icon: None,
    }
}

/// The events stored on `subject`, oldest first.
async fn events_of(database: &Database, subject: &str) -> Vec<StoredEvent> {
    database
        .client()
        .read_events(subject, None)
        .await
        .unwrap()
        .try_collect()
        .await
        .unwrap()
}

fn public() -> Access {
    Access::public()
}

#[tokio::test]
#[allow(clippy::too_many_lines, reason = "every use case in turn, on one database")]
async fn serves_the_use_cases_of_the_handlers() {
    let database = Database::start().await;
    let library = start(&database).await;
    let access = public();

    let template = library
        .create_template(&access, new_template(" Diploma "))
        .await
        .unwrap();
    assert_eq!(template.title, "Diploma");
    assert!(template.modified_at.is_some());
    let template_id = template.template_id.clone();
    let stored = events_of(&database, &format!("/library/template/{template_id}")).await;
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].ty(), "com.impierce.unicore.library.template.created");
    assert_eq!(stored[0].source(), SOURCE);
    assert_eq!(
        library
            .template(&access, &template_id)
            .await
            .unwrap()
            .map(|template| template.title),
        Some("Diploma".to_string())
    );

    library
        .update_template(
            &access,
            &template_id,
            TemplateChanges {
                title: Some("Master diploma".to_string()),
                status: Some(Status::Published),
                visibility: Some(Visibility::Public),
                ..TemplateChanges::default()
            },
        )
        .await
        .unwrap();
    let updated = library.template(&access, &template_id).await.unwrap().unwrap();
    assert_eq!(
        (updated.title.as_str(), &updated.status, &updated.visibility),
        ("Master diploma", &Status::Published, &Visibility::Public)
    );
    assert_eq!(library.public_templates().await.len(), 1);

    let copy = library.duplicate_template(&access, &template_id).await.unwrap();
    assert_eq!(copy.title, "Master diploma Copy");
    assert_eq!(copy.source_template_id.as_deref(), Some(template_id.as_str()));
    assert_eq!((copy.status, copy.visibility), (Status::Draft, Visibility::Private));
    assert_eq!(library.templates(&access).await.unwrap().len(), 2);

    let catalog = library
        .create_catalog(&access, display("Diplomas"), CatalogVisibility::Private)
        .await
        .unwrap();
    let catalog_id = catalog.catalog_id.clone();
    let catalog = library
        .add_templates_to_catalog(
            &access,
            &catalog_id,
            vec![template_id.clone(), copy.template_id.clone()],
        )
        .await
        .unwrap();
    assert_eq!(catalog.template_ids, [template_id.clone(), copy.template_id.clone()]);
    let catalog = library
        .remove_templates_from_catalog(&access, &catalog_id, vec![copy.template_id.clone()])
        .await
        .unwrap();
    assert_eq!(catalog.template_ids, std::slice::from_ref(&template_id));
    let catalog = library
        .change_catalog_appearance(&access, &catalog_id, display("Degrees"))
        .await
        .unwrap();
    assert_eq!(catalog.display.name, "Degrees");
    let catalog = library.make_catalog_public(&access, &catalog_id).await.unwrap();
    assert_eq!(catalog.visibility, CatalogVisibility::Public);
    let catalog = library.make_catalog_private(&access, &catalog_id).await.unwrap();
    assert_eq!(catalog.visibility, CatalogVisibility::Private);
    assert_eq!(library.catalogs(&access).await.unwrap().len(), 1);

    assert!(matches!(
        library
            .add_templates_to_catalog(&access, &catalog_id, vec!["unknown".to_string(), "a.b".to_string()])
            .await,
        Err(LibraryError::Catalog(CatalogError::TemplateNotFound(missing))) if missing == "unknown, a.b"
    ));

    library.delete_template(&access, &copy.template_id).await.unwrap();
    assert!(matches!(
        library.delete_template(&access, &copy.template_id).await,
        Err(LibraryError::Template(TemplateError::TemplateNotFound(_)))
    ));
    assert!(matches!(
        library.duplicate_template(&access, &copy.template_id).await,
        Err(LibraryError::Template(TemplateError::SourceTemplateNotFound(_)))
    ));
    assert!(matches!(
        library
            .add_templates_to_catalog(&access, &catalog_id, vec![copy.template_id.clone()])
            .await,
        Err(LibraryError::Catalog(CatalogError::TemplateNotFound(_)))
    ));
    assert!(library.template(&access, &copy.template_id).await.unwrap().is_none());

    library.delete_catalog(&access, &catalog_id).await.unwrap();
    assert!(library.catalog(&access, &catalog_id).await.unwrap().is_none());
    assert!(matches!(
        library.make_catalog_public(&access, &catalog_id).await,
        Err(LibraryError::Catalog(CatalogError::CatalogNotFound(_)))
    ));
    assert!(matches!(
        library.update_template(&access, "", TemplateChanges::default()).await,
        Err(LibraryError::Template(TemplateError::TemplateIdMissing))
    ));
}

#[tokio::test]
async fn update_template_writes_all_fields_or_none() {
    let database = Database::start().await;
    let library = start(&database).await;
    let access = public();
    let template = library.create_template(&access, new_template("Diploma")).await.unwrap();
    let template_id = template.template_id;
    let subject = format!("/library/template/{template_id}");
    library
        .update_template(
            &access,
            &template_id,
            TemplateChanges {
                status: Some(Status::Published),
                ..TemplateChanges::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(events_of(&database, &subject).await.len(), 2);

    // Archiving is allowed, making the archived template public is not: nothing is written.
    let refused = library
        .update_template(
            &access,
            &template_id,
            TemplateChanges {
                title: Some("Master diploma".to_string()),
                status: Some(Status::Archived),
                visibility: Some(Visibility::Public),
                ..TemplateChanges::default()
            },
        )
        .await;
    assert!(matches!(
        refused,
        Err(LibraryError::Template(TemplateError::ArchivedTemplateImmutable))
    ));
    assert_eq!(events_of(&database, &subject).await.len(), 2);
    let kept = library.template(&access, &template_id).await.unwrap().unwrap();
    assert_eq!((kept.title.as_str(), kept.status), ("Diploma", Status::Published));

    // Three fields, written together in one write.
    library
        .update_template(
            &access,
            &template_id,
            TemplateChanges {
                title: Some("Master diploma".to_string()),
                tags: Some(vec![]),
                visibility: Some(Visibility::Public),
                ..TemplateChanges::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(events_of(&database, &subject).await.len(), 5);

    // The handler of `agent_library` writes the fields before the refusal.
    let (app, _) = handlers().await;
    let created = send(
        &app,
        "/v0/create-new-template",
        json!({ "title": "Diploma", "status": "published" }),
    )
    .await;
    let id = created.1["id"].as_str().unwrap().to_string();
    let (status, _) = send(
        &app,
        "/v0/update-template",
        json!({ "id": id, "title": "Master diploma", "status": "archived", "visibility": "public" }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (_, partly) = get(&app, &format!("/v0/get-template-by-id/{id}")).await;
    assert_eq!(
        (partly["title"].as_str(), partly["status"].as_str()),
        (Some("Master diploma"), Some("archived"))
    );
}

/// Two creations under one ID at the same time: the one that decided on a subject that has an event by the time it
/// writes fails with a conflict, and the other stays.
#[tokio::test]
async fn a_creation_racing_another_under_the_same_id_fails_with_a_conflict() {
    let database = Database::start().await;
    let library = start(&database).await;
    let other = Arc::new(Store::builder(database.client(), SOURCE).build());
    let template_id = Id::generate();
    let created = |title: &str| TemplateCreated {
        template_id: template_id.to_string(),
        source_template_id: None,
        title: title.to_string(),
        display: Box::new(None),
        data_model: agent_library::template::aggregate::DataModel::default(),
        holder_type: agent_library::template::aggregate::HolderType::default(),
        tags: None,
        status: Status::Draft,
        visibility: Visibility::Private,
        credential_expiration: agent_library::template::aggregate::Expiration::Never,
        description: None,
        r#type: vec!["VerifiableCredential".to_string()],
        schema: Box::new(None),
        schema_properties_attributes: None,
        holder_authorization: agent_shared::config::Authorization::default(),
        origin: None,
    };
    let first = created("First");
    let second = created("Second");
    let racing = Decider::new(move |_: CreateNewTemplate, state: TemplateState| {
        let other = Arc::clone(&other);
        let first = first.clone();
        let second = second.clone();
        async move {
            assert!(!state.created);
            let subject = TEMPLATES.build(&[first.template_id.as_str()]);
            other
                .write(
                    vec![EventOn::new(subject, &first)],
                    vec![Precondition::unconditionally()],
                )
                .await
                .unwrap();
            Ok::<_, TemplateError>(vec![TemplateEvent::Created(second)])
        }
    });
    let command = CreateNewTemplate {
        template_id: template_id.clone(),
        source_template_id: None,
        title: "Second".to_string(),
        display: None,
        data_model: agent_library::template::aggregate::DataModel::default(),
        holder_type: agent_library::template::aggregate::HolderType::default(),
        tags: None,
        status: Status::Draft,
        visibility: Visibility::Private,
        credential_expiration: None,
        description: None,
        r#type: vec![],
        schema: None,
        schema_properties_attributes: None,
        holder_authorization: agent_shared::config::Authorization::default(),
        origin: None,
    };
    let error = library.execute(&racing, command).await.unwrap_err();
    assert!(matches!(
        LibraryError::store(error, LibraryError::Template),
        LibraryError::Store(StoreFailure::Conflict)
    ));
    let (kept, _) = library.load_template(&template_id).await.unwrap().unwrap();
    assert_eq!(kept.title, "First");
}

/// A template that changes between the read of the facade and the write of `add-template-ids` makes the command fail
/// with a conflict, so that a template deleted meanwhile is not added.
#[tokio::test]
async fn adding_a_template_that_changed_since_it_was_read_fails_with_a_conflict() {
    let database = Database::start().await;
    let library = start(&database).await;
    let access = public();
    let template = library.create_template(&access, new_template("Diploma")).await.unwrap();
    let catalog = library
        .create_catalog(&access, display("Diplomas"), CatalogVisibility::Private)
        .await
        .unwrap();
    let template_id = Id::new(template.template_id.as_str()).unwrap();
    let (_, revision) = library.load_template(&template_id).await.unwrap().unwrap();

    library.delete_template(&access, template_id.as_str()).await.unwrap();

    let error = library
        .execute(
            &add_template_ids(size()),
            AddTemplateIds {
                catalog_id: Id::new(catalog.catalog_id.as_str()).unwrap(),
                template_ids: vec![template_id.to_string()],
                existing_templates: [(template_id.clone(), revision)].into(),
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(
        LibraryError::store(error, LibraryError::Catalog),
        LibraryError::Store(StoreFailure::Conflict)
    ));
    assert!(library
        .catalog(&access, &catalog.catalog_id)
        .await
        .unwrap()
        .unwrap()
        .template_ids
        .is_empty());
}

#[tokio::test]
async fn rebuilds_the_read_models_on_a_new_start() {
    let database = Database::start().await;
    let access = public();
    let (templates, catalogs) = {
        let library = start(&database).await;
        let template = library.create_template(&access, new_template("Diploma")).await.unwrap();
        library.create_template(&access, new_template("Badge")).await.unwrap();
        let catalog = library
            .create_catalog(&access, display("Diplomas"), CatalogVisibility::Public)
            .await
            .unwrap();
        library
            .add_templates_to_catalog(&access, &catalog.catalog_id, vec![template.template_id])
            .await
            .unwrap();
        let templates = library.templates(&access).await.unwrap();
        let catalogs = library.catalogs(&access).await.unwrap();
        library.stop().await;
        (templates, catalogs)
    };
    let library = start(&database).await;
    assert_eq!(
        serde_json::to_value(library.templates(&access).await.unwrap()).unwrap(),
        serde_json::to_value(templates).unwrap()
    );
    assert_eq!(
        serde_json::to_value(library.catalogs(&access).await.unwrap()).unwrap(),
        serde_json::to_value(catalogs).unwrap()
    );
}

#[tokio::test]
async fn refuses_events_too_large_before_anything_is_written() {
    let database = Database::start().await;
    let library = start(&database).await;
    let access = public();
    let logo = format!("data:image/png;base64,{}", "A".repeat(64 * 1024));
    let refused = library
        .create_template(
            &access,
            NewTemplate {
                display: Some(Display {
                    name: String::new(),
                    logo: Some(Logo {
                        uri: logo.clone(),
                        alt_text: None,
                    }),
                }),
                ..new_template("Diploma")
            },
        )
        .await;
    assert!(matches!(
        refused,
        Err(LibraryError::Template(TemplateError::TemplateTooLarge))
    ));
    assert!(events_of(&database, "/library/template").await.is_empty());
    assert!(library.templates(&access).await.unwrap().is_empty());

    let refused = library
        .create_catalog(
            &access,
            CatalogDisplay {
                icon: Some(logo),
                ..display("Diplomas")
            },
            CatalogVisibility::Private,
        )
        .await;
    assert!(matches!(
        refused,
        Err(LibraryError::Catalog(CatalogError::CatalogTooLarge))
    ));
    assert!(library.catalogs(&access).await.unwrap().is_empty());

    // Just within the limit, the database takes it.
    let fitting = "A".repeat(62 * 1024);
    library
        .create_template(
            &access,
            NewTemplate {
                description: Some(fitting),
                schema: None,
                ..new_template("Diploma")
            },
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn observes_the_template_events() {
    let database = Database::start().await;
    let library = start(&database).await;
    let access = public();
    let first = library.create_template(&access, new_template("Diploma")).await.unwrap();

    let mut events = library.observe_template_events(None);
    let second = library.create_template(&access, new_template("Badge")).await.unwrap();
    library
        .update_template(
            &access,
            &first.template_id,
            TemplateChanges {
                title: Some("Master diploma".to_string()),
                ..TemplateChanges::default()
            },
        )
        .await
        .unwrap();

    let observed: Vec<_> = tokio::time::timeout(Duration::from_secs(10), (&mut events).take(3).collect::<Vec<_>>())
        .await
        .unwrap();
    let seen: Vec<(String, &str)> = observed
        .iter()
        .map(|event| (event.subject.as_str().to_string(), event.event_type.as_str()))
        .collect();
    assert_eq!(
        seen,
        [
            (
                format!("/library/template/{}", first.template_id),
                "com.impierce.unicore.library.template.created"
            ),
            (
                format!("/library/template/{}", second.template_id),
                "com.impierce.unicore.library.template.created"
            ),
            (
                format!("/library/template/{}", first.template_id),
                "com.impierce.unicore.library.template.title-updated"
            ),
        ]
    );
    assert!(matches!(&observed[2].data, TemplateEvent::TitleUpdated(updated) if updated.title == "Master diploma"));

    let mut later = library.observe_template_events(Some(observed[1].id));
    let next = tokio::time::timeout(Duration::from_secs(10), later.next())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(next.id, observed[2].id);
    drop(events);
    drop(later);
}

#[tokio::test]
async fn commands_answer_without_waiting_for_a_read_model_that_lags() {
    let database = Database::start().await;
    let library = start(&database).await;
    let access = public();
    library.stop().await;
    let template = library.create_template(&access, new_template("Diploma")).await.unwrap();
    assert_eq!(template.title, "Diploma");
    assert!(library
        .template(&access, &template.template_id)
        .await
        .unwrap()
        .is_none());
}

/// Records every request it is asked, and allows it.
struct Capturing(Arc<Mutex<Vec<AuthorizationRequest>>>);

#[async_trait]
impl AuthorizationChecker for Capturing {
    async fn is_authorized(&self, request: &AuthorizationRequest) -> Result<(), AuthorizationError> {
        self.0.lock().unwrap().push(request.clone());
        Ok(())
    }
}

/// Allows every command and every query of an actor, refuses every query of [`Caller::Internal`].
struct RefusingInternalReads;

#[async_trait]
impl AuthorizationChecker for RefusingInternalReads {
    async fn is_authorized(&self, request: &AuthorizationRequest) -> Result<(), AuthorizationError> {
        match (&request.caller, &request.operation) {
            (Caller::Internal, AuthorizationOperation::Query { .. }) => Err(AuthorizationError::Forbidden),
            _ => Ok(()),
        }
    }
}

/// A checker that allows a creation but refuses the read of its answer refuses the creation before anything is
/// written, so that a committed creation is never answered with an authorization error.
#[tokio::test]
async fn a_refused_read_of_the_answer_refuses_a_creation_before_it_is_written() {
    let database = Database::start().await;
    let library = start(&database).await;
    let access = Access::new(Arc::new(RefusingInternalReads), Caller::Actor(actor()));

    let template = library.create_template(&access, new_template("Diploma")).await;
    assert!(
        matches!(
            template,
            Err(LibraryError::Authorization(AuthorizationError::Forbidden))
        ),
        "{template:?}"
    );
    let catalog = library
        .create_catalog(&access, display("Diplomas"), CatalogVisibility::Private)
        .await;
    assert!(
        matches!(catalog, Err(LibraryError::Authorization(AuthorizationError::Forbidden))),
        "{catalog:?}"
    );

    let stored: Vec<StoredEvent> = database
        .client()
        .read_events(
            "/library",
            Some(architecturekit::eventsourcingdb::request_options::ReadEventsOptions {
                recursive: true,
                ..Default::default()
            }),
        )
        .await
        .unwrap()
        .try_collect()
        .await
        .unwrap();
    assert!(stored.is_empty(), "{stored:?}");
}

/// The HTTP API of `agent_library` on the in-memory event store, with a checker that records what it is asked.
async fn handlers() -> (axum::Router, Arc<Mutex<Vec<AuthorizationRequest>>>) {
    let requests = Arc::new(Mutex::new(Vec::new()));
    let mut state = agent_library::library_state(
        &agent_store::in_memory::InMemory,
        &shared_kernel::event_bus::EventBusHandle::default(),
        vec![],
    )
    .await;
    state.authorization_checker = Arc::new(Capturing(Arc::clone(&requests)));
    let state = Arc::new(state);
    let app =
        agent_api_http::v0::library::router(Arc::clone(&state)).merge(agent_api_http::public::router(Some(state)));
    (app, requests)
}

fn actor() -> Actor {
    Actor::user("user@example.test")
}

async fn call(app: &axum::Router, request: Request<Body>) -> (StatusCode, Value) {
    let mut request = request;
    request.extensions_mut().insert(actor());
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

async fn send(app: &axum::Router, path: &str, body: Value) -> (StatusCode, Value) {
    call(
        app,
        Request::post(path)
            .header(axum::http::header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap(),
    )
    .await
}

async fn get(app: &axum::Router, path: &str) -> (StatusCode, Value) {
    call(app, Request::get(path).body(Body::empty()).unwrap()).await
}

/// A request, with the IDs of the template and catalog it concerns and every newly generated ID replaced, so that
/// the requests of both implementations compare.
fn normalized(request: &AuthorizationRequest, template_id: &str, catalog_id: &str) -> String {
    let id = |id: &str| {
        if id == template_id {
            "<template>".to_string()
        } else if id == catalog_id {
            "<catalog>".to_string()
        } else {
            "<new>".to_string()
        }
    };
    let caller = match &request.caller {
        Caller::Actor(_) => "actor",
        Caller::Internal => "internal",
        Caller::Anonymous => "anonymous",
    };
    match &request.operation {
        AuthorizationOperation::Command {
            aggregate_id,
            operation_name,
            ..
        } => format!("{caller} command {operation_name} {}", id(aggregate_id)),
        AuthorizationOperation::Query {
            resource_id,
            operation_name,
        } => format!(
            "{caller} query {operation_name} {}",
            resource_id.as_deref().map_or_else(|| "-".to_string(), id)
        ),
    }
}

/// Every use case asks the authorization checker the same questions, in the same order, as the HTTP handler of
/// `agent_library` asks today.
#[tokio::test]
#[allow(clippy::too_many_lines, reason = "one call per use case on both implementations")]
async fn asks_the_authorization_checker_as_the_handlers_do() {
    let database = Database::start().await;
    let library = start(&database).await;
    let (app, theirs) = handlers().await;
    let ours = Arc::new(Mutex::new(Vec::new()));
    let access = Access::new(Arc::new(Capturing(Arc::clone(&ours))), Caller::Actor(actor()));

    let (_, template) = send(&app, "/v0/create-new-template", json!({ "title": "Diploma" })).await;
    let their_template = template["id"].as_str().unwrap().to_string();
    let (_, catalog) = send(
        &app,
        "/v0/create-new-catalog",
        json!({ "display": { "name": "Diplomas", "description": "" } }),
    )
    .await;
    let their_catalog = catalog["id"].as_str().unwrap().to_string();
    let our_template = library
        .create_template(&public(), new_template("Diploma"))
        .await
        .unwrap()
        .template_id;
    let our_catalog = library
        .create_catalog(&public(), display("Diplomas"), CatalogVisibility::Private)
        .await
        .unwrap()
        .catalog_id;

    let mut use_cases = Vec::new();
    macro_rules! compare {
        ($name:literal, $theirs:expr, $ours:expr) => {{
            theirs.lock().unwrap().clear();
            ours.lock().unwrap().clear();
            let _ = $theirs;
            let _ = $ours;
            let their_requests: Vec<String> = theirs
                .lock()
                .unwrap()
                .iter()
                .map(|request| normalized(request, &their_template, &their_catalog))
                .collect();
            let our_requests: Vec<String> = ours
                .lock()
                .unwrap()
                .iter()
                .map(|request| normalized(request, &our_template, &our_catalog))
                .collect();
            assert_eq!(our_requests, their_requests, "{}", $name);
            assert!(!their_requests.is_empty() || $name == "public templates", "{}", $name);
            use_cases.push($name);
        }};
    }

    compare!(
        "create template",
        send(&app, "/v0/create-new-template", json!({ "title": "Badge" })).await,
        library.create_template(&access, new_template("Badge")).await.unwrap()
    );
    compare!(
        "duplicate template",
        send(
            &app,
            "/v0/duplicate-template",
            json!({ "sourceTemplateId": their_template })
        )
        .await,
        library.duplicate_template(&access, &our_template).await.unwrap()
    );
    compare!(
        "update template",
        send(
            &app,
            "/v0/update-template",
            json!({ "id": their_template, "title": "Master diploma", "tags": ["degree"], "status": "published" })
        )
        .await,
        library
            .update_template(
                &access,
                &our_template,
                TemplateChanges {
                    title: Some("Master diploma".to_string()),
                    tags: Some(vec!["degree".to_string()]),
                    status: Some(Status::Published),
                    ..TemplateChanges::default()
                }
            )
            .await
            .unwrap()
    );
    compare!(
        "get template",
        get(&app, &format!("/v0/get-template-by-id/{their_template}")).await,
        library.template(&access, &our_template).await.unwrap()
    );
    compare!(
        "list templates",
        get(&app, "/v0/list-all-templates").await,
        library.templates(&access).await.unwrap()
    );
    compare!(
        "public templates",
        get(&app, "/public/templates").await,
        library.public_templates().await
    );
    compare!(
        "add templates to catalog",
        send(
            &app,
            "/v0/add-templates-to-catalog",
            json!({ "catalogId": their_catalog, "templateIds": [their_template] })
        )
        .await,
        library
            .add_templates_to_catalog(&access, &our_catalog, vec![our_template.clone()])
            .await
            .unwrap()
    );
    compare!(
        "remove templates from catalog",
        send(
            &app,
            "/v0/remove-templates-from-catalog",
            json!({ "catalogId": their_catalog, "templateIds": [their_template] })
        )
        .await,
        library
            .remove_templates_from_catalog(&access, &our_catalog, vec![our_template.clone()])
            .await
            .unwrap()
    );
    compare!(
        "change catalog appearance",
        send(
            &app,
            "/v0/change-catalog-appearance",
            json!({ "catalogId": their_catalog, "display": { "name": "Degrees", "description": "" } })
        )
        .await,
        library
            .change_catalog_appearance(&access, &our_catalog, display("Degrees"))
            .await
            .unwrap()
    );
    compare!(
        "make catalog public",
        send(&app, "/v0/make-catalog-public", json!({ "catalogId": their_catalog })).await,
        library.make_catalog_public(&access, &our_catalog).await.unwrap()
    );
    compare!(
        "make catalog private",
        send(&app, "/v0/make-catalog-private", json!({ "catalogId": their_catalog })).await,
        library.make_catalog_private(&access, &our_catalog).await.unwrap()
    );
    compare!(
        "get catalog",
        get(&app, &format!("/v0/get-catalog-by-id/{their_catalog}")).await,
        library.catalog(&access, &our_catalog).await.unwrap()
    );
    compare!(
        "list catalogs",
        get(&app, "/v0/get-all-catalogs").await,
        library.catalogs(&access).await.unwrap()
    );
    compare!(
        "create catalog",
        send(
            &app,
            "/v0/create-new-catalog",
            json!({ "display": { "name": "Badges", "description": "" } })
        )
        .await,
        library
            .create_catalog(&access, display("Badges"), CatalogVisibility::Private)
            .await
            .unwrap()
    );
    compare!(
        "delete catalog",
        send(&app, "/v0/delete-catalog", json!({ "catalogId": their_catalog })).await,
        library.delete_catalog(&access, &our_catalog).await.unwrap()
    );
    compare!(
        "delete template",
        send(&app, "/v0/delete-template", json!({ "id": their_template })).await,
        {
            library
                .update_template(
                    &public(),
                    &our_template,
                    TemplateChanges {
                        status: Some(Status::Archived),
                        ..TemplateChanges::default()
                    },
                )
                .await
                .unwrap();
            library.delete_template(&access, &our_template).await
        }
    );
    assert_eq!(use_cases.len(), 16);
}
