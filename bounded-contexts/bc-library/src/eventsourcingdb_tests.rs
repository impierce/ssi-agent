//! The facade against a real `EventSourcingDB`. Every test starts a database of its own, see
//! [`crate::test_database`]: the binary that `EVENTSOURCINGDB_BINARY` names, or else a container.

use crate::access::Access;
use crate::catalog::{add_template_ids, AddTemplateIds};
use crate::conformance::size;
use crate::error::{CatalogError, TemplateError};
use crate::facade::{Library, LibraryError, NewTemplate};
use crate::origin::TemplateOrigin;
use crate::subjects::TEMPLATES;
use crate::template::{
    CreateNewTemplate, ReplaceContent, TemplateChanges, TemplateCreated, TemplateEvent, TemplateState,
};
use crate::test_database::Database;
use crate::values::{
    CatalogDisplay, CatalogVisibility, DataModel, Display, Expiration, HolderType, Logo, Status, Visibility,
};
use crate::Id;
use architecturekit::eventsourcingdb::Event as StoredEvent;
use architecturekit::{Decider, EventOn, Precondition, Store};
use eventsourcingdb::StoreFailure;
use futures::TryStreamExt as _;
use serde_json::json;
use shared_kernel::async_trait;
use shared_kernel::authorization::{
    Actor, AuthorizationChecker, AuthorizationError, AuthorizationOperation, AuthorizationRequest, Caller,
};
use std::sync::{Arc, Mutex};
use std::time::Duration;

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
        .unwrap()
        .into_answer();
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

    let copy = library
        .duplicate_template(&access, &template_id)
        .await
        .unwrap()
        .into_answer();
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
    let template = library
        .create_template(&access, new_template("Diploma"))
        .await
        .unwrap()
        .into_answer();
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
}

/// `replace-content` asks for its command only, writes the changed fields and the origin in one write, and writes
/// nothing when one field is refused.
#[tokio::test]
async fn replace_template_content_writes_all_fields_or_none() {
    let database = Database::start().await;
    let library = start(&database).await;
    let asked = Arc::new(Mutex::new(Vec::new()));
    let access = Access::new(Arc::new(Capturing(Arc::clone(&asked))), Caller::Actor(actor()));
    let template = library
        .create_template(&public(), new_template("Diploma"))
        .await
        .unwrap()
        .into_answer();
    let template_id = template.template_id.clone();
    let subject = format!("/library/template/{template_id}");
    let origin = TemplateOrigin {
        publisher_uri: "https://issuer.example".to_string(),
        source_template_id: "0b7c".to_string(),
        digest: format!("sha256-{}", "a".repeat(64)),
        check_for_updates: true,
    };

    let mut content = template.public_content();
    content.title = "Master diploma".to_string();
    content.description = Some("Awarded after two more years".to_string());
    library
        .replace_template_content(&access, &template_id, content.clone(), Some(origin.clone()))
        .await
        .unwrap();
    let requests: Vec<String> = asked
        .lock()
        .unwrap()
        .iter()
        .map(|request| normalized(request, &template_id, ""))
        .collect();
    assert_eq!(
        requests,
        [format!("actor command {} <template>", ReplaceContent::OPERATION)]
    );
    // The display is written too: the public content names the title where the template has no display name.
    let types: Vec<String> = events_of(&database, &subject)
        .await
        .iter()
        .map(|event| {
            event
                .ty()
                .trim_start_matches("com.impierce.unicore.library.template.")
                .to_string()
        })
        .collect();
    assert_eq!(
        types,
        [
            "created",
            "title-updated",
            "display-updated",
            "description-updated",
            "origin-updated"
        ]
    );
    let replaced = library.template(&public(), &template_id).await.unwrap().unwrap();
    assert_eq!(replaced.public_content(), content);
    assert_eq!(replaced.origin, Some(origin.clone()));

    // A blank title is refused after the description is decided: nothing is written.
    let mut refused = content.clone();
    refused.description = Some("Awarded on request".to_string());
    refused.title = " ".to_string();
    assert!(matches!(
        library
            .replace_template_content(&access, &template_id, refused, Some(origin))
            .await,
        Err(LibraryError::Template(TemplateError::MissingTitle))
    ));
    assert_eq!(events_of(&database, &subject).await.len(), 5);

    assert!(matches!(
        library
            .replace_template_content(&access, "", content.clone(), None)
            .await,
        Err(LibraryError::Template(TemplateError::TemplateIdMissing))
    ));
    assert!(matches!(
        library
            .replace_template_content(&access, Id::generate().as_str(), content, None)
            .await,
        Err(LibraryError::Template(TemplateError::TemplateNotFound(_)))
    ));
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
        data_model: DataModel::default(),
        holder_type: HolderType::default(),
        tags: None,
        status: Status::Draft,
        visibility: Visibility::Private,
        credential_expiration: Expiration::Never,
        description: None,
        r#type: vec!["VerifiableCredential".to_string()],
        schema: Box::new(None),
        schema_properties_attributes: None,
        holder_authorization: agent_shared::config::Authorization::default(),
        signing_algorithm: None,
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
        data_model: DataModel::default(),
        holder_type: HolderType::default(),
        tags: None,
        status: Status::Draft,
        visibility: Visibility::Private,
        credential_expiration: None,
        description: None,
        r#type: vec![],
        schema: None,
        schema_properties_attributes: None,
        holder_authorization: agent_shared::config::Authorization::default(),
        signing_algorithm: None,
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
    let template = library
        .create_template(&access, new_template("Diploma"))
        .await
        .unwrap()
        .into_answer();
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
        let template = library
            .create_template(&access, new_template("Diploma"))
            .await
            .unwrap()
            .into_answer();
        library
            .create_template(&access, new_template("Badge"))
            .await
            .unwrap()
            .into_answer();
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
        .unwrap()
        .into_answer();
}

/// Records the template events it applies, as a consumer of another context would get them.
#[derive(Default)]
struct Recorded(std::sync::Mutex<Vec<architecturekit::Envelope<TemplateEvent>>>);

impl architecturekit::Projection for Recorded {
    type Event = TemplateEvent;
    type Error = std::convert::Infallible;

    async fn apply(&self, event: architecturekit::Envelope<TemplateEvent>) -> Result<(), std::convert::Infallible> {
        self.0.lock().unwrap().push(event);
        Ok(())
    }
}

/// A projection started on the template events gets every one of them from the first on, with its envelope, also
/// those written before it started, and stops with its token.
#[tokio::test]
async fn starts_projections_on_the_template_events() {
    let database = Database::start().await;
    let library = start(&database).await;
    let access = public();
    let first = library
        .create_template(&access, new_template("Diploma"))
        .await
        .unwrap()
        .into_answer();

    let recorded = Arc::new(Recorded::default());
    let token = library.child_token();
    let run = library.start_template_projection(Arc::clone(&recorded), "test-recorded", token.clone());
    let second = library
        .create_template(&access, new_template("Badge"))
        .await
        .unwrap()
        .into_answer();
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

    tokio::time::timeout(Duration::from_secs(10), async {
        while recorded.0.lock().unwrap().len() < 3 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    let observed = recorded.0.lock().unwrap().clone();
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
    assert_eq!(run.name(), Some("test-recorded"));

    library.stop().await;
    tokio::time::timeout(Duration::from_secs(10), run.done()).await.unwrap();
    assert!(run.error().is_none());
}

#[tokio::test]
async fn commands_answer_without_waiting_for_a_read_model_that_lags() {
    let database = Database::start().await;
    let library = start(&database).await;
    let access = public();
    library.stop().await;
    let template = library
        .create_template(&access, new_template("Diploma"))
        .await
        .unwrap()
        .into_answer();
    assert_eq!(template.title, "Diploma");
    assert!(library
        .template(&access, &template.template_id)
        .await
        .unwrap()
        .is_none());
}

/// How long the read models may take to show an event written after the database answers again: the longest delay
/// after which `ArchitectureKit` reads again, one minute, and a margin. The delay doubles from one second with every
/// failed attempt; the outage of the test is shorter than the first one.
const CATCH_UP_AFTER_OUTAGE: Duration = Duration::from_secs(75);

/// Runs only with `EVENTSOURCINGDB_BINARY`: a database in a container cannot be started again on its data. While the
/// database is stopped, a command fails as unavailable and the queries answer from the read models as they were; once
/// it runs again, on the same data, a command succeeds and the read models follow again, without a new start of the
/// context.
#[tokio::test]
async fn the_read_models_follow_again_after_the_database_was_stopped_and_started_again() {
    let mut database = Database::start().await;
    if !database.is_process() {
        return;
    }
    let library = start(&database).await;
    let access = public();
    let before = library
        .create_template(&access, new_template("Before"))
        .await
        .unwrap()
        .into_answer();
    let catalog = library
        .create_catalog(&access, display("Before"), CatalogVisibility::Private)
        .await
        .unwrap();
    assert_eq!(library.templates(&access).await.unwrap().len(), 1);

    database.stop();
    let refused = library.create_template(&access, new_template("During")).await;
    assert!(
        matches!(refused, Err(LibraryError::Store(StoreFailure::Unavailable(_)))),
        "{refused:?}"
    );
    let titles = |templates: Vec<crate::views::Template>| -> Vec<String> {
        let mut titles: Vec<String> = templates.into_iter().map(|template| template.title).collect();
        titles.sort();
        titles
    };
    assert_eq!(titles(library.templates(&access).await.unwrap()), ["Before"]);
    assert_eq!(
        library
            .template(&access, &before.template_id)
            .await
            .unwrap()
            .map(|template| template.title),
        Some("Before".to_string())
    );
    let catalog_ids = |catalogs: Vec<crate::views::CatalogView>| -> Vec<String> {
        let mut ids: Vec<String> = catalogs.into_iter().map(|catalog| catalog.catalog_id).collect();
        ids.sort();
        ids
    };
    assert_eq!(
        catalog_ids(library.catalogs(&access).await.unwrap()),
        std::slice::from_ref(&catalog.catalog_id)
    );

    database.start_again().await;
    let after = library
        .create_template(&access, new_template("After"))
        .await
        .unwrap()
        .into_answer();
    let later = library
        .create_catalog(&access, display("After"), CatalogVisibility::Private)
        .await
        .unwrap();
    let shown = async {
        loop {
            let template = library.template(&access, &after.template_id).await.unwrap();
            let catalogs = library.catalogs(&access).await.unwrap();
            if template.is_some() && catalogs.len() == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(CATCH_UP_AFTER_OUTAGE, shown)
        .await
        .expect("the read models show what was written after the database answers again");

    assert_eq!(titles(library.templates(&access).await.unwrap()), ["After", "Before"]);
    let mut expected = vec![catalog.catalog_id, later.catalog_id];
    expected.sort();
    assert_eq!(catalog_ids(library.catalogs(&access).await.unwrap()), expected);
    for run in library.supervision().runs() {
        assert_ne!(run.status().phase, architecturekit::Phase::Stopped, "{:?}", run.name());
    }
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

fn actor() -> Actor {
    Actor::user("user@example.test")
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

/// Every use case asks the authorization checker the questions, in the order, the HTTP handlers on `cqrs-es` asked
/// before the cut-over, which a comparison with them showed until then (`L-B-17` moved the read of an answer before
/// the write, keeping the order).
#[tokio::test]
#[allow(clippy::too_many_lines, reason = "one call per use case")]
async fn asks_the_authorization_checker_as_the_handlers_did() {
    let database = Database::start().await;
    let library = start(&database).await;
    let ours = Arc::new(Mutex::new(Vec::new()));
    let access = Access::new(Arc::new(Capturing(Arc::clone(&ours))), Caller::Actor(actor()));

    let our_template = library
        .create_template(&public(), new_template("Diploma"))
        .await
        .unwrap()
        .into_answer()
        .template_id;
    let our_catalog = library
        .create_catalog(&public(), display("Diplomas"), CatalogVisibility::Private)
        .await
        .unwrap()
        .catalog_id;

    let mut use_cases = Vec::new();
    macro_rules! asks {
        ($name:literal, $ours:expr, [$($expected:literal),* $(,)?]) => {{
            ours.lock().unwrap().clear();
            let _ = $ours;
            let our_requests: Vec<String> = ours
                .lock()
                .unwrap()
                .iter()
                .map(|request| normalized(request, &our_template, &our_catalog))
                .collect();
            let expected: Vec<&str> = vec![$($expected),*];
            assert_eq!(our_requests, expected, "{}", $name);
            use_cases.push($name);
        }};
    }

    asks!(
        "create template",
        library
            .create_template(&access, new_template("Badge"))
            .await
            .unwrap()
            .into_answer(),
        [
            "actor command library.templates.create <new>",
            "internal query library.templates.get <new>",
        ]
    );
    asks!(
        "duplicate template",
        library
            .duplicate_template(&access, &our_template)
            .await
            .unwrap()
            .into_answer(),
        [
            "actor query library.templates.get <template>",
            "actor command library.templates.create <new>",
            "internal query library.templates.get <new>",
        ]
    );
    asks!(
        "update template",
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
            .unwrap(),
        [
            "actor query library.templates.get <template>",
            "actor command library.templates.title.update <template>",
            "actor command library.templates.tags.update <template>",
            "actor command library.templates.status.update <template>",
        ]
    );
    asks!(
        "get template",
        library.template(&access, &our_template).await.unwrap(),
        ["actor query library.templates.get <template>",]
    );
    asks!(
        "list templates",
        library.templates(&access).await.unwrap(),
        ["actor query library.templates.list -",]
    );
    asks!("public templates", library.public_templates().await, []);
    asks!(
        "add templates to catalog",
        library
            .add_templates_to_catalog(&access, &our_catalog, vec![our_template.clone()])
            .await
            .unwrap(),
        [
            "actor query library.catalogs.get <catalog>",
            "actor command library.catalogs.templates.add <catalog>",
            "internal query library.catalogs.get <catalog>",
        ]
    );
    asks!(
        "remove templates from catalog",
        library
            .remove_templates_from_catalog(&access, &our_catalog, vec![our_template.clone()])
            .await
            .unwrap(),
        [
            "actor query library.catalogs.get <catalog>",
            "actor command library.catalogs.templates.remove <catalog>",
            "internal query library.catalogs.get <catalog>",
        ]
    );
    asks!(
        "change catalog appearance",
        library
            .change_catalog_appearance(&access, &our_catalog, display("Degrees"))
            .await
            .unwrap(),
        [
            "actor query library.catalogs.get <catalog>",
            "actor command library.catalogs.appearance.update <catalog>",
            "actor query library.catalogs.get <catalog>",
        ]
    );
    asks!(
        "make catalog public",
        library.make_catalog_public(&access, &our_catalog).await.unwrap(),
        [
            "actor query library.catalogs.get <catalog>",
            "actor command library.catalogs.visibility.make_public <catalog>",
            "actor query library.catalogs.get <catalog>",
        ]
    );
    asks!(
        "make catalog private",
        library.make_catalog_private(&access, &our_catalog).await.unwrap(),
        [
            "actor query library.catalogs.get <catalog>",
            "actor command library.catalogs.visibility.make_private <catalog>",
            "actor query library.catalogs.get <catalog>",
        ]
    );
    asks!(
        "get catalog",
        library.catalog(&access, &our_catalog).await.unwrap(),
        ["actor query library.catalogs.get <catalog>",]
    );
    asks!(
        "list catalogs",
        library.catalogs(&access).await.unwrap(),
        ["actor query library.catalogs.list -",]
    );
    asks!(
        "create catalog",
        library
            .create_catalog(&access, display("Badges"), CatalogVisibility::Private)
            .await
            .unwrap(),
        [
            "actor command library.catalogs.create <new>",
            "internal query library.catalogs.get <new>",
        ]
    );
    asks!(
        "delete catalog",
        library.delete_catalog(&access, &our_catalog).await.unwrap(),
        [
            "actor query library.catalogs.get <catalog>",
            "actor command library.catalogs.delete <catalog>",
        ]
    );
    asks!(
        "delete template",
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
        },
        [
            "actor query library.templates.get <template>",
            "actor command library.templates.delete <template>",
        ]
    );
    assert_eq!(use_cases.len(), 16);
}

/// The container path of the test database (feature `docker-tests`): the library context starts on a database in a
/// Docker container, whatever `EVENTSOURCINGDB_BINARY` names, and keeps a template it creates.
#[cfg(feature = "docker-tests")]
#[tokio::test]
async fn runs_on_a_database_in_a_container() {
    let database = Database::start_in_container().await;
    let library = start(&database).await;
    let template = library
        .create_template(&public(), new_template("Diploma"))
        .await
        .unwrap()
        .into_answer();
    let read = library.template(&public(), &template.template_id).await.unwrap();
    assert_eq!(read.map(|template| template.title), Some("Diploma".to_string()));
}

/// `add-templates-to-catalog` with more IDs than its event can hold is refused before a single template is read, so
/// that a large request costs no read per ID. Every ID names no template: had the templates been read and the command
/// decided, the refusal would be `TemplateNotFound`, which the decider checks before the size.
#[tokio::test]
async fn adding_more_template_ids_than_an_event_holds_is_refused_before_reading_them() {
    let database = Database::start().await;
    let library = start(&database).await;
    let access = public();
    let catalog = library
        .create_catalog(&access, display("Diplomas"), CatalogVisibility::Public)
        .await
        .unwrap();
    let template_ids: Vec<String> = (0..20_000).map(|index| format!("unknown-template-{index}")).collect();

    let refused = library
        .add_templates_to_catalog(&access, &catalog.catalog_id, template_ids)
        .await;
    assert!(
        matches!(refused, Err(LibraryError::Catalog(CatalogError::CatalogTooLarge))),
        "{refused:?}"
    );
}

/// A database that accepts no further events may pass, as `ArchitectureKit` sorts it, like a conflict.
#[test]
fn a_database_that_accepts_no_further_events_is_a_failure_that_may_pass() {
    use architecturekit::{Categorized as _, Category};
    use eventsourcingdb::WriteRefusal;

    for cause in [WriteRefusal::CapacityExceeded, WriteRefusal::LicenseInvalid] {
        let refused = LibraryError::Store(StoreFailure::WritesRefused {
            cause,
            source: "the database refused the write".into(),
        });
        assert_eq!(refused.category(), Some(Category::Transient));
    }
    assert_eq!(
        LibraryError::Store(StoreFailure::Conflict).category(),
        Some(Category::Transient)
    );
}
