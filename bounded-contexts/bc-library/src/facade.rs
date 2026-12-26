//! The application facade of the library context: executes its commands through an `ArchitectureKit` [`Store`], keeps
//! the read models up to date with projections, and offers one method per use case of the HTTP handlers and of the
//! issuance context, with the authorization those handlers ask for today.
//!
//! - **Answers:** a command answers from what it wrote, never from a read model: a template or catalog it returns is
//!   folded from the events of its subject in the database.
//! - **Read your writes:** a command then waits until the read model shows the events it wrote, up to
//!   [`READ_YOUR_WRITES`], so that a query after it sees it. A read model that does not catch up in time is logged,
//!   and the command answers as carried out, which it was.
//! - **IDs:** an ID that is not a subject segment cannot name anything stored, so a command on it is refused as one
//!   on an unknown ID.
//! - **Conflicts:** no command is decided again after a conflict; the store has no conflict retries.
//! - **Authorization:** every question of a use case is asked before its command is written, the read of the answer
//!   included, so that a command written is never answered with a refusal.

use crate::access::Access;
use crate::catalog::{
    add_template_ids, change_catalog_appearance, create_catalog, delete_catalog, make_catalog_private,
    make_catalog_public, remove_template_ids, template_ids_added_fit, AddTemplateIds, CatalogDecider, CatalogEvent,
    ChangeCatalogAppearance, CreateCatalog, DeleteCatalog, ExistingTemplates, MakeCatalogPrivate, MakeCatalogPublic,
    RemoveTemplateIds,
};
use crate::error::{CatalogError, TemplateError};
use crate::origin::TemplateOrigin;
use crate::projections::{CatalogItem, Catalogs, TemplateItem, Templates};
use crate::public_content::PublicTemplateContent;
use crate::subjects::{CATALOGS, TEMPLATES};
use crate::template::{
    create_new_template, delete_template, replace_content, update_template, CreateNewTemplate, DeleteTemplate,
    ReplaceContent, TemplateChanges, TemplateDecider, TemplateEvent, UpdateTemplate,
};
use crate::values::{
    CatalogDisplay, CatalogVisibility, DataModel, Display, Expiration, HolderType, PropertyAttribute, Status,
    Visibility,
};
use crate::views::{AllCatalogsView, AllTemplatesView, CatalogView, Template};
use crate::{queries, Id};
use agent_shared::config::Authorization;
use architecturekit::eventsourcingdb::Event as StoredEvent;
use architecturekit::{
    step_stored, wait_caught_up, CancellationToken, Categorized, Category, CaughtUpError, Command, EventSchema, Events,
    ExecuteError, InMemoryView, Permanent, Projection, ProjectionOptions, ProjectionRun, ReadError, ReadOptions,
    Reconnect, RegisterSchemasError, Revision, Revisioned, State, Store, Subject, Subjects,
};
use chrono::{DateTime, Utc};
use eventsourcingdb::{classify, error_chain, EventSize, StoreFailure, Supervision};
use futures::StreamExt as _;
use identity_kit::jose::JwsAlgorithm;
use serde_json::Value;
use shared_kernel::authorization::{AuthorizationError, CommandOperation};
use std::collections::HashMap;
use std::convert::Infallible;
use std::fmt;
use std::sync::Arc;
use tracing::warn;

/// The client of the database the library context runs on.
pub use architecturekit::eventsourcingdb::Client;
/// How long a command waits for its read model to show what it wrote.
pub use eventsourcingdb::read_your_writes::READ_YOUR_WRITES;

/// The schemas of every event type of the library context, to register with `EventSourcingDB`.
#[must_use]
pub fn schemas() -> Vec<EventSchema> {
    [CatalogEvent::schemas(), TemplateEvent::schemas()].concat()
}

/// Why the library context did not start. The cause is its [`std::error::Error::source`].
#[derive(Debug, thiserror::Error)]
pub enum StartError {
    #[error("the schemas of the library's event types could not be registered")]
    RegisterSchemas(#[source] RegisterSchemasError),
    #[error("a read model of the library context could not be built")]
    CaughtUp(#[source] CaughtUpError),
}

/// Why a use case of the library context failed.
#[derive(Debug, thiserror::Error)]
pub enum LibraryError {
    #[error(transparent)]
    Authorization(AuthorizationError),
    #[error(transparent)]
    Template(TemplateError),
    #[error(transparent)]
    Catalog(CatalogError),
    #[error(transparent)]
    Store(StoreFailure),
}

impl LibraryError {
    pub(crate) fn store<D>(error: ExecuteError<D>, decider: impl FnOnce(D) -> Self) -> Self
    where
        D: std::error::Error + 'static,
    {
        match classify(error) {
            Ok(refusal) => decider(refusal),
            Err(failure) => Self::Store(failure),
        }
    }

    fn read(error: ReadError) -> Self {
        Self::Store(match error {
            ReadError::Transient(error) => StoreFailure::Unavailable(error),
            ReadError::Permanent(error @ Permanent::Unverified(_)) => StoreFailure::Unverified(error),
            ReadError::Permanent(error) => StoreFailure::Unexpected(Box::new(error)),
            ReadError::EmptyRange(range) => StoreFailure::OutcomeUnknown(range.to_string()),
        })
    }
}

/// A refusal is `Domain`; a failure of the store has the category of its kind, none if its outcome is unknown.
impl Categorized for LibraryError {
    fn category(&self) -> Option<Category> {
        match self {
            Self::Authorization(_) | Self::Template(_) | Self::Catalog(_) => Some(Category::Domain),
            Self::Store(StoreFailure::Conflict | StoreFailure::Unavailable(_) | StoreFailure::WritesRefused { .. }) => {
                Some(Category::Transient)
            }
            Self::Store(StoreFailure::Unverified(_) | StoreFailure::Unexpected(_)) => Some(Category::Permanent),
            Self::Store(StoreFailure::OutcomeUnknown(_)) => None,
        }
    }
}

/// A new template, as `POST /v0/create-new-template` takes it.
#[derive(Clone, Debug, Default)]
pub struct NewTemplate {
    pub title: String,
    pub display: Option<Display>,
    pub data_model: DataModel,
    pub holder_type: HolderType,
    pub tags: Option<Vec<String>>,
    pub status: Status,
    pub visibility: Visibility,
    pub credential_expiration: Option<Expiration>,
    pub description: Option<String>,
    pub r#type: Vec<String>,
    pub schema: Option<Value>,
    pub schema_properties_attributes: Option<HashMap<String, PropertyAttribute>>,
    pub holder_authorization: Authorization,
    pub signing_algorithm: Option<JwsAlgorithm>,
    pub origin: Option<TemplateOrigin>,
}

/// Logs a projection that reads again after reading failed, at `warn`: it may pass, and needs attention if it repeats.
fn log_reconnect(reconnect: &Reconnect) {
    warn!(
        projection = reconnect.projection.as_deref().unwrap_or_default(),
        attempt = reconnect.attempt,
        delay_ms = u64::try_from(reconnect.delay.as_millis()).unwrap_or(u64::MAX),
        error = error_chain(&*reconnect.error),
        "Library projection reconnects"
    );
}

/// Waits until `view` shows `written`, so that a query after the command sees it. A view that does not show it in
/// time is no failure: the command was carried out, and its answer does not come from the view.
async fn read_your_writes<V: Revisioned<Error = Infallible>>(view: &V, written: &[StoredEvent], read_model: &str) {
    if let Err(error) = eventsourcingdb::read_your_writes::wait_for(view, written).await {
        warn!(read_model, error = %error, "Library read model behind a command");
    }
}

/// [`read_your_writes`], until `deadline` at the latest.
async fn read_your_writes_until<V: Revisioned<Error = Infallible>>(
    view: &V,
    revision: Option<Revision>,
    deadline: tokio::time::Instant,
    read_model: &str,
) {
    if let Err(error) = eventsourcingdb::read_your_writes::wait_until(view, revision, deadline).await {
        warn!(read_model, error = %error, "Library read model behind a command");
    }
}

/// What a command on a template answered with, with the revision of the events it wrote and the deadline of the
/// request: the read model of templates has been waited for until the deadline, and a caller that waits for more, such
/// as the reactions of other contexts, waits until the same deadline, so that every wait of one request together
/// takes at most [`READ_YOUR_WRITES`]. It dereferences to the answer.
#[derive(Debug)]
pub struct Written<T> {
    pub answer: T,
    /// The ID of the last event the command wrote, `None` if it wrote none.
    pub revision: Option<Revision>,
    /// [`READ_YOUR_WRITES`] after the command was written.
    pub deadline: tokio::time::Instant,
}

impl<T> std::ops::Deref for Written<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.answer
    }
}

impl<T> Written<T> {
    /// The answer, without the revision and the deadline.
    pub fn into_answer(self) -> T {
        self.answer
    }
}

/// Waits for the read model of templates to show `written`, until [`READ_YOUR_WRITES`] from now, and returns the
/// revision and the deadline for [`Written`].
async fn templates_show(templates: &Templates, written: &[StoredEvent]) -> (Option<Revision>, tokio::time::Instant) {
    let deadline = tokio::time::Instant::now() + READ_YOUR_WRITES;
    let revision = architecturekit::revision_of(written);
    read_your_writes_until(&templates.view, revision, deadline, "templates").await;
    (revision, deadline)
}

/// The ID of `value`, or `not_found` if it is no subject segment and so cannot name anything stored.
fn id_or<E>(value: &str, not_found: impl FnOnce() -> E) -> Result<Id, E> {
    Id::new(value).map_err(|_| not_found())
}

/// Authorizes reading the catalog a command answers with, as the handler read it after the command, before the
/// command is written: a committed command is never answered with a refusal.
async fn authorize_answer(access: &Access, catalog_id: &Id) -> Result<(), LibraryError> {
    access.authorize_query::<CatalogView>(Some(catalog_id.as_str())).await
}

struct Deciders {
    create_catalog: CatalogDecider<CreateCatalog>,
    change_catalog_appearance: CatalogDecider<ChangeCatalogAppearance>,
    make_catalog_public: CatalogDecider<MakeCatalogPublic>,
    make_catalog_private: CatalogDecider<MakeCatalogPrivate>,
    add_template_ids: CatalogDecider<AddTemplateIds>,
    remove_template_ids: CatalogDecider<RemoveTemplateIds>,
    delete_catalog: CatalogDecider<DeleteCatalog>,
    create_new_template: TemplateDecider<CreateNewTemplate>,
    update_template: TemplateDecider<UpdateTemplate>,
    replace_content: TemplateDecider<ReplaceContent>,
    delete_template: TemplateDecider<DeleteTemplate>,
}

/// The library context, running.
pub struct Library {
    store: Store,
    deciders: Deciders,
    pub(crate) templates: Arc<Templates>,
    pub(crate) catalogs: Arc<Catalogs>,
    token: CancellationToken,
    supervision: Supervision,
    size: EventSize,
}

impl fmt::Debug for Library {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Library")
            .field("runs", &self.supervision.runs())
            .finish_non_exhaustive()
    }
}

impl Library {
    /// Starts the library context on the database of `client`: registers the schemas of the events, starts the
    /// projections, which rebuild the read models from the first event on, and returns once they have caught up.
    /// Every event is written with `source`, the public URL of the `UniCore` instance. The store has no conflict
    /// retries, as the store of the holder context.
    ///
    /// # Errors
    ///
    /// If the schemas cannot be registered, or a projection fails before it has caught up. Wrap the call in
    /// `tokio::time::timeout` to wait for a limited time only.
    pub async fn start(client: Client, source: impl Into<String>) -> Result<Self, StartError> {
        let source = source.into();
        let size = EventSize::new(&source);
        let store = Store::builder(client, source).reconnect_observer(log_reconnect).build();
        store
            .register_schemas(schemas())
            .await
            .map_err(StartError::RegisterSchemas)?;

        let token = CancellationToken::new();
        let templates = Arc::new(Templates::default());
        let catalogs = Arc::new(Catalogs::default());
        let runs: Vec<ProjectionRun> = vec![
            store.start_projection(
                Subjects::tree(TEMPLATES.root()),
                Arc::clone(&templates),
                token.clone(),
                ProjectionOptions::named("library-templates"),
            ),
            store.start_projection(
                Subjects::tree(CATALOGS.root()),
                Arc::clone(&catalogs),
                token.clone(),
                ProjectionOptions::named("library-catalogs"),
            ),
        ];
        let library = Self {
            store,
            deciders: Deciders {
                create_catalog: create_catalog(size.clone()),
                change_catalog_appearance: change_catalog_appearance(size.clone()),
                make_catalog_public: make_catalog_public(),
                make_catalog_private: make_catalog_private(),
                add_template_ids: add_template_ids(size.clone()),
                remove_template_ids: remove_template_ids(size.clone()),
                delete_catalog: delete_catalog(),
                create_new_template: create_new_template(size.clone()),
                update_template: update_template(size.clone()),
                replace_content: replace_content(size.clone()),
                delete_template: delete_template(),
            },
            templates,
            catalogs,
            token,
            supervision: Supervision::start("library", runs),
            size,
        };
        wait_caught_up(&library.supervision.runs().iter().collect::<Vec<_>>())
            .await
            .map_err(StartError::CaughtUp)?;
        Ok(library)
    }

    /// The view of `templates`, to read with the functions of [`crate::queries`].
    #[must_use]
    pub fn templates_view(&self) -> &InMemoryView<String, TemplateItem> {
        &self.templates.view
    }

    /// The view of `catalogs`, to read with the functions of [`crate::queries`].
    #[must_use]
    pub fn catalogs_view(&self) -> &InMemoryView<String, CatalogItem> {
        &self.catalogs.view
    }

    /// The runs of the projections, for health checks.
    #[must_use]
    pub fn runs(&self) -> &[ProjectionRun] {
        self.supervision.runs()
    }

    /// The projections of the read models, watched since the start: a run that ends with a failure has been logged at
    /// `error`, and [`Supervision::is_ready`] tells the readiness probe whether the read models can be relied on.
    #[must_use]
    pub fn supervision(&self) -> &Supervision {
        &self.supervision
    }

    /// Stops the projections and waits until they have stopped. A projection that stopped with a failure was logged
    /// when it stopped (see [`Library::supervision`]).
    pub async fn stop(&self) {
        self.token.cancel();
        for run in self.supervision.runs() {
            run.done().await;
        }
    }

    /// Executes `command` with `decider`, logged as the command handler of `cqrs-es` logged it.
    pub(crate) async fn execute<C, S, D>(
        &self,
        decider: &architecturekit::Decider<C, S, D>,
        command: C,
    ) -> Result<Vec<StoredEvent>, ExecuteError<D>>
    where
        C: Command + CommandOperation + Clone,
        S: State,
        D: std::error::Error + 'static,
    {
        eventsourcingdb::execute(&self.store, decider, command).await
    }

    /// Folds the events of `subject` into `item` with `apply`, which gets the time of each event, and returns it with
    /// the ID of its last event, or `None` for a subject without events.
    async fn fold<E: Events + Clone + Send + 'static, I>(
        &self,
        subject: &Subject,
        mut item: I,
        apply: impl Fn(&mut I, &E, DateTime<Utc>),
    ) -> Result<(I, Option<Revision>), LibraryError> {
        let subjects = Subjects::exact(subject.clone());
        let options = ReadOptions::default();
        let events = self.store.read(&subjects, &options).await.map_err(LibraryError::read)?;
        let mut events = std::pin::pin!(events);
        let mut last = None;
        while let Some(stored) = events.next().await {
            let stored = stored.map_err(LibraryError::read)?;
            let decoded =
                step_stored(&Decoded::<E>(None), &stored).map_err(|error| LibraryError::read(error.into()))?;
            if let Some(event) = decoded.0 {
                apply(&mut item, &event, *stored.time());
            }
            last = stored.id().parse::<Revision>().ok();
        }
        Ok((item, last))
    }

    /// The template `template_id` as its events say, with the time of its last change: `None` if it was never created
    /// or is deleted.
    pub(crate) async fn load_template(&self, template_id: &Id) -> Result<Option<(Template, Revision)>, LibraryError> {
        let (item, last) = self
            .fold(
                &TEMPLATES.build(&[template_id]),
                TemplateItem::default(),
                |item, event, time| {
                    item.apply(event, time);
                },
            )
            .await?;
        let created = item.changed_at.is_some();
        Ok(match last {
            Some(revision) if created && !item.is_deleted() => {
                let mut template = item.template;
                template_id.as_str().clone_into(&mut template.template_id);
                Some((template, revision))
            }
            _ => None,
        })
    }

    /// The catalog `catalog_id` as its events say: `None` if it was never created or is deleted.
    async fn load_catalog(&self, catalog_id: &Id) -> Result<Option<CatalogView>, LibraryError> {
        let (item, last) = self
            .fold(
                &CATALOGS.build(&[catalog_id]),
                CatalogItem::default(),
                |item, event, time| {
                    item.apply(event, time);
                },
            )
            .await?;
        Ok((last.is_some() && !item.catalog.deleted).then(|| {
            let mut catalog = item.catalog;
            catalog_id.as_str().clone_into(&mut catalog.catalog_id);
            catalog
        }))
    }

    // Templates.

    /// `POST /v0/create-new-template`: `create-new-template` under a new ID, with `nonRemovable` of every attribute
    /// set to `false`. Answers with the template.
    ///
    /// # Errors
    ///
    /// If the caller may not, the command is refused, or the store fails.
    pub async fn create_template(
        &self,
        access: &Access,
        template: NewTemplate,
    ) -> Result<Written<Template>, LibraryError> {
        let NewTemplate {
            title,
            display,
            data_model,
            holder_type,
            tags,
            status,
            visibility,
            credential_expiration,
            description,
            r#type,
            schema,
            schema_properties_attributes,
            holder_authorization,
            signing_algorithm,
            origin,
        } = template;
        self.create(
            access,
            CreateNewTemplate {
                template_id: Id::generate(),
                source_template_id: None,
                title,
                display,
                data_model,
                holder_type,
                tags,
                status,
                visibility,
                credential_expiration,
                description,
                r#type,
                schema,
                schema_properties_attributes: schema_properties_attributes.map(|attributes| {
                    attributes
                        .into_iter()
                        .map(|(key, attribute)| (key, attribute.strip_non_removable()))
                        .collect()
                }),
                holder_authorization,
                signing_algorithm,
                origin,
            },
        )
        .await
    }

    /// [`Library::create_template`] under the ID `template_id` instead of a new one, for tests of other contexts that
    /// name their templates (feature `test_utils`).
    ///
    /// # Errors
    ///
    /// As [`Library::create_template`]; [`TemplateError::TemplateNotFound`] for an ID that is no subject segment.
    #[cfg(feature = "test_utils")]
    pub async fn create_template_with_id(
        &self,
        access: &Access,
        template_id: &str,
        template: NewTemplate,
    ) -> Result<Written<Template>, LibraryError> {
        let id = id_or(template_id, || {
            LibraryError::Template(TemplateError::TemplateNotFound(template_id.to_string()))
        })?;
        let NewTemplate {
            title,
            display,
            data_model,
            holder_type,
            tags,
            status,
            visibility,
            credential_expiration,
            description,
            r#type,
            schema,
            schema_properties_attributes,
            holder_authorization,
            signing_algorithm,
            origin,
        } = template;
        self.create(
            access,
            CreateNewTemplate {
                template_id: id,
                source_template_id: None,
                title,
                display,
                data_model,
                holder_type,
                tags,
                status,
                visibility,
                credential_expiration,
                description,
                r#type,
                schema,
                schema_properties_attributes,
                holder_authorization,
                signing_algorithm,
                origin,
            },
        )
        .await
    }

    /// `POST /v0/duplicate-template`: a copy of the template `source_template_id`, as its events say, under a new ID:
    /// its title followed by ` Copy`, a private draft, without origin. Answers with the copy.
    ///
    /// # Errors
    ///
    /// [`TemplateError::SourceTemplateNotFound`] if the source was never created or is deleted; if the caller may
    /// not, the command is refused, or the store fails.
    pub async fn duplicate_template(
        &self,
        access: &Access,
        source_template_id: &str,
    ) -> Result<Written<Template>, LibraryError> {
        let not_found =
            || LibraryError::Template(TemplateError::SourceTemplateNotFound(source_template_id.to_string()));
        access.authorize_query::<Template>(Some(source_template_id)).await?;
        let source_id = id_or(source_template_id, not_found)?;
        let (source, _) = self.load_template(&source_id).await?.ok_or_else(not_found)?;
        self.create(
            access,
            CreateNewTemplate {
                template_id: Id::generate(),
                source_template_id: Some(source_template_id.to_string()),
                title: format!("{} Copy", source.title),
                display: source.display,
                data_model: source.data_model,
                holder_type: source.holder_type,
                tags: source.tags,
                status: Status::Draft,
                visibility: Visibility::Private,
                credential_expiration: Some(source.credential_expiration),
                description: source.description,
                r#type: source.r#type,
                schema: *source.schema,
                schema_properties_attributes: source.schema_properties_attributes,
                holder_authorization: source.holder_authorization,
                signing_algorithm: source.signing_algorithm,
                origin: None,
            },
        )
        .await
    }

    /// Authorizes the command and the read of its answer before anything is written, so that a committed creation
    /// is never answered with a refusal.
    async fn create(&self, access: &Access, command: CreateNewTemplate) -> Result<Written<Template>, LibraryError> {
        let template_id = command.template_id.clone();
        access
            .authorize_command(template_id.as_str(), CreateNewTemplate::OPERATION)
            .await?;
        access
            .internal()
            .authorize_query::<Template>(Some(template_id.as_str()))
            .await?;
        let written = self
            .execute(&self.deciders.create_new_template, command)
            .await
            .map_err(|error| LibraryError::store(error, LibraryError::Template))?;
        let (revision, deadline) = templates_show(&self.templates, &written).await;
        // The answer is the template as its events say, which does not lag behind as the read model may.
        let answer = self
            .load_template(&template_id)
            .await?
            .map(|(template, _)| template)
            .ok_or_else(|| LibraryError::Template(TemplateError::TemplateNotFound(template_id.to_string())))?;
        Ok(Written {
            answer,
            revision,
            deadline,
        })
    }

    /// `POST /v0/update-template`: `update-template` with the given fields, after authorizing the command of each
    /// field, in the order in which they are decided.
    ///
    /// # Errors
    ///
    /// [`TemplateError::TemplateIdMissing`] for an empty ID; if the caller may not, the command is refused, or the
    /// store fails.
    pub async fn update_template(
        &self,
        access: &Access,
        template_id: &str,
        mut changes: TemplateChanges,
    ) -> Result<Written<()>, LibraryError> {
        if template_id.is_empty() {
            return Err(LibraryError::Template(TemplateError::TemplateIdMissing));
        }
        access.authorize_query::<Template>(Some(template_id)).await?;
        let id = id_or(template_id, || {
            LibraryError::Template(TemplateError::TemplateNotFound(template_id.to_string()))
        })?;
        // As the handler did: a malformed origin is refused before any command is authorized.
        if let Some(Some(origin)) = &changes.origin {
            origin.validate().map_err(LibraryError::Template)?;
        }
        for operation in changes.operations() {
            access.authorize_command(template_id, operation).await?;
        }
        changes.schema_properties_attributes = changes.schema_properties_attributes.map(|attributes| {
            attributes
                .into_iter()
                .map(|(key, attribute)| (key, attribute.strip_non_removable()))
                .collect()
        });
        let written = self
            .execute(
                &self.deciders.update_template,
                UpdateTemplate {
                    template_id: id,
                    changes,
                },
            )
            .await
            .map_err(|error| LibraryError::store(error, LibraryError::Template))?;
        let (revision, deadline) = templates_show(&self.templates, &written).await;
        Ok(Written {
            answer: (),
            revision,
            deadline,
        })
    }

    /// `replace-content`: the public content and the origin of a template in one step, all or nothing. No route
    /// sends it; it is for an application built on this crate, which keeps a copy of a template in line with its
    /// source. `non_removable` of the schema property attributes is the library's to set, as for `update-template`.
    ///
    /// # Errors
    ///
    /// [`TemplateError::TemplateIdMissing`] for an empty ID; if the caller may not, the command is refused, or the
    /// store fails.
    pub async fn replace_template_content(
        &self,
        access: &Access,
        template_id: &str,
        mut content: PublicTemplateContent,
        origin: Option<TemplateOrigin>,
    ) -> Result<Written<()>, LibraryError> {
        if template_id.is_empty() {
            return Err(LibraryError::Template(TemplateError::TemplateIdMissing));
        }
        let id = id_or(template_id, || {
            LibraryError::Template(TemplateError::TemplateNotFound(template_id.to_string()))
        })?;
        access.authorize_command(template_id, ReplaceContent::OPERATION).await?;
        content.schema_properties_attributes = content.schema_properties_attributes.map(|attributes| {
            attributes
                .into_iter()
                .map(|(key, attribute)| (key, attribute.strip_non_removable()))
                .collect()
        });
        let written = self
            .execute(
                &self.deciders.replace_content,
                ReplaceContent {
                    template_id: id,
                    content: Box::new(content),
                    origin,
                },
            )
            .await
            .map_err(|error| LibraryError::store(error, LibraryError::Template))?;
        let (revision, deadline) = templates_show(&self.templates, &written).await;
        Ok(Written {
            answer: (),
            revision,
            deadline,
        })
    }

    /// `POST /v0/delete-template`: `delete-template`.
    ///
    /// # Errors
    ///
    /// [`TemplateError::TemplateIdMissing`] for an empty ID; if the caller may not, the command is refused, or the
    /// store fails.
    pub async fn delete_template(&self, access: &Access, template_id: &str) -> Result<Written<()>, LibraryError> {
        if template_id.is_empty() {
            return Err(LibraryError::Template(TemplateError::TemplateIdMissing));
        }
        access.authorize_query::<Template>(Some(template_id)).await?;
        access.authorize_command(template_id, DeleteTemplate::OPERATION).await?;
        let id = id_or(template_id, || {
            LibraryError::Template(TemplateError::TemplateNotFound(template_id.to_string()))
        })?;
        let written = self
            .execute(&self.deciders.delete_template, DeleteTemplate { template_id: id })
            .await
            .map_err(|error| LibraryError::store(error, LibraryError::Template))?;
        let (revision, deadline) = templates_show(&self.templates, &written).await;
        Ok(Written {
            answer: (),
            revision,
            deadline,
        })
    }

    /// `get-template-by-id`, for `GET /v0/get-template-by-id/{id}` and for issuing and reissuing credentials:
    /// `None` for a template that was never created or is deleted.
    ///
    /// # Errors
    ///
    /// If the caller may not.
    pub async fn template(&self, access: &Access, template_id: &str) -> Result<Option<Template>, LibraryError> {
        access.authorize_query::<Template>(Some(template_id)).await?;
        let Ok(template) = queries::template(&self.templates.view, template_id).await;
        Ok(template)
    }

    /// `get-all-templates`, newest change first.
    ///
    /// # Errors
    ///
    /// If the caller may not.
    pub async fn templates(&self, access: &Access) -> Result<Vec<Template>, LibraryError> {
        access.authorize_query::<AllTemplatesView>(None).await?;
        let Ok(templates) = queries::templates(&self.templates.view).await;
        Ok(templates)
    }

    /// `get-public-templates`, newest change first, without authorization.
    pub async fn public_templates(&self) -> Vec<Template> {
        let Ok(templates) = queries::public_templates(&self.templates.view).await;
        templates
    }

    // Catalogs.

    /// `POST /v0/create-new-catalog`: `create-catalog` under a new ID. Answers with the catalog.
    ///
    /// # Errors
    ///
    /// If the caller may not, the command is refused, or the store fails.
    pub async fn create_catalog(
        &self,
        access: &Access,
        display: CatalogDisplay,
        visibility: CatalogVisibility,
    ) -> Result<CatalogView, LibraryError> {
        let catalog_id = Id::generate();
        access
            .authorize_command(catalog_id.as_str(), CreateCatalog::OPERATION)
            .await?;
        authorize_answer(&access.internal(), &catalog_id).await?;
        let written = self
            .execute(
                &self.deciders.create_catalog,
                CreateCatalog {
                    catalog_id: catalog_id.clone(),
                    display,
                    visibility,
                },
            )
            .await
            .map_err(|error| LibraryError::store(error, LibraryError::Catalog))?;
        read_your_writes(&self.catalogs.view, &written, "catalogs").await;
        self.answer_catalog(&catalog_id).await
    }

    /// The catalog as its events say, or [`CatalogError::CatalogNotFound`] if it was deleted meanwhile. Reading it is
    /// authorized before the command is written (see [`authorize_answer`]).
    async fn answer_catalog(&self, catalog_id: &Id) -> Result<CatalogView, LibraryError> {
        self.load_catalog(catalog_id)
            .await?
            .ok_or_else(|| LibraryError::Catalog(CatalogError::CatalogNotFound(catalog_id.to_string())))
    }

    /// Authorizes the read of the catalog that the handler made first, and the command, and returns the ID.
    async fn authorize_catalog_command(
        &self,
        access: &Access,
        catalog_id: &str,
        operation: &'static str,
    ) -> Result<Id, LibraryError> {
        access.authorize_query::<CatalogView>(Some(catalog_id)).await?;
        access.authorize_command(catalog_id, operation).await?;
        id_or(catalog_id, || {
            LibraryError::Catalog(CatalogError::CatalogNotFound(catalog_id.to_string()))
        })
    }

    async fn execute_on_catalog<C>(&self, decider: &CatalogDecider<C>, command: C) -> Result<(), LibraryError>
    where
        C: Command + CommandOperation + Clone,
    {
        let written = self
            .execute(decider, command)
            .await
            .map_err(|error| LibraryError::store(error, LibraryError::Catalog))?;
        read_your_writes(&self.catalogs.view, &written, "catalogs").await;
        Ok(())
    }

    /// `POST /v0/add-templates-to-catalog`: `add-template-ids`. Which of the templates exist is read from their events
    /// first, and the command is written only if none of them has changed since. Answers with the catalog.
    ///
    /// # Errors
    ///
    /// If the caller may not, the command is refused, a template changed meanwhile (a conflict), or the store fails.
    pub async fn add_templates_to_catalog(
        &self,
        access: &Access,
        catalog_id: &str,
        template_ids: Vec<String>,
    ) -> Result<CatalogView, LibraryError> {
        let catalog_id = self
            .authorize_catalog_command(access, catalog_id, AddTemplateIds::OPERATION)
            .await?;
        authorize_answer(&access.internal(), &catalog_id).await?;
        // An event that cannot be written is refused before the templates are read, one subject each.
        if !template_ids_added_fit(&self.size, &catalog_id, &[], &template_ids) {
            let listed = self
                .load_catalog(&catalog_id)
                .await?
                .map(|catalog| catalog.template_ids)
                .unwrap_or_default();
            if !template_ids_added_fit(&self.size, &catalog_id, &listed, &template_ids) {
                return Err(LibraryError::Catalog(CatalogError::CatalogTooLarge));
            }
        }
        let mut existing_templates = ExistingTemplates::new();
        for template_id in &template_ids {
            let Ok(id) = Id::new(template_id.as_str()) else {
                continue;
            };
            if existing_templates.contains_key(&id) {
                continue;
            }
            if let Some((_, revision)) = self.load_template(&id).await? {
                existing_templates.insert(id, revision);
            }
        }
        self.execute_on_catalog(
            &self.deciders.add_template_ids,
            AddTemplateIds {
                catalog_id: catalog_id.clone(),
                template_ids,
                existing_templates,
            },
        )
        .await?;
        self.answer_catalog(&catalog_id).await
    }

    /// `POST /v0/remove-templates-from-catalog`: `remove-template-ids`. Answers with the catalog.
    ///
    /// # Errors
    ///
    /// If the caller may not, the command is refused, or the store fails.
    pub async fn remove_templates_from_catalog(
        &self,
        access: &Access,
        catalog_id: &str,
        template_ids: Vec<String>,
    ) -> Result<CatalogView, LibraryError> {
        let catalog_id = self
            .authorize_catalog_command(access, catalog_id, RemoveTemplateIds::OPERATION)
            .await?;
        authorize_answer(&access.internal(), &catalog_id).await?;
        self.execute_on_catalog(
            &self.deciders.remove_template_ids,
            RemoveTemplateIds {
                catalog_id: catalog_id.clone(),
                template_ids,
            },
        )
        .await?;
        self.answer_catalog(&catalog_id).await
    }

    /// `POST /v0/change-catalog-appearance`: `change-catalog-appearance`. Answers with the catalog, read as the
    /// caller, as the handler did.
    ///
    /// # Errors
    ///
    /// If the caller may not, the command is refused, or the store fails.
    pub async fn change_catalog_appearance(
        &self,
        access: &Access,
        catalog_id: &str,
        display: CatalogDisplay,
    ) -> Result<CatalogView, LibraryError> {
        let catalog_id = self
            .authorize_catalog_command(access, catalog_id, ChangeCatalogAppearance::OPERATION)
            .await?;
        authorize_answer(access, &catalog_id).await?;
        self.execute_on_catalog(
            &self.deciders.change_catalog_appearance,
            ChangeCatalogAppearance {
                catalog_id: catalog_id.clone(),
                display,
            },
        )
        .await?;
        self.answer_catalog(&catalog_id).await
    }

    /// `POST /v0/make-catalog-public`: `make-catalog-public`. Answers with the catalog, read as the caller.
    ///
    /// # Errors
    ///
    /// If the caller may not, the command is refused, or the store fails.
    pub async fn make_catalog_public(&self, access: &Access, catalog_id: &str) -> Result<CatalogView, LibraryError> {
        let catalog_id = self
            .authorize_catalog_command(access, catalog_id, MakeCatalogPublic::OPERATION)
            .await?;
        authorize_answer(access, &catalog_id).await?;
        self.execute_on_catalog(
            &self.deciders.make_catalog_public,
            MakeCatalogPublic {
                catalog_id: catalog_id.clone(),
            },
        )
        .await?;
        self.answer_catalog(&catalog_id).await
    }

    /// `POST /v0/make-catalog-private`: `make-catalog-private`. Answers with the catalog, read as the caller.
    ///
    /// # Errors
    ///
    /// If the caller may not, the command is refused, or the store fails.
    pub async fn make_catalog_private(&self, access: &Access, catalog_id: &str) -> Result<CatalogView, LibraryError> {
        let catalog_id = self
            .authorize_catalog_command(access, catalog_id, MakeCatalogPrivate::OPERATION)
            .await?;
        authorize_answer(access, &catalog_id).await?;
        self.execute_on_catalog(
            &self.deciders.make_catalog_private,
            MakeCatalogPrivate {
                catalog_id: catalog_id.clone(),
            },
        )
        .await?;
        self.answer_catalog(&catalog_id).await
    }

    /// `POST /v0/delete-catalog`: `delete-catalog`.
    ///
    /// # Errors
    ///
    /// If the caller may not, the command is refused, or the store fails.
    pub async fn delete_catalog(&self, access: &Access, catalog_id: &str) -> Result<(), LibraryError> {
        let catalog_id = self
            .authorize_catalog_command(access, catalog_id, DeleteCatalog::OPERATION)
            .await?;
        self.execute_on_catalog(&self.deciders.delete_catalog, DeleteCatalog { catalog_id })
            .await
    }

    /// `get-catalog-by-id`: `None` for a catalog that was never created or is deleted.
    ///
    /// # Errors
    ///
    /// If the caller may not.
    pub async fn catalog(&self, access: &Access, catalog_id: &str) -> Result<Option<CatalogView>, LibraryError> {
        access.authorize_query::<CatalogView>(Some(catalog_id)).await?;
        let Ok(catalog) = queries::catalog(&self.catalogs.view, catalog_id).await;
        Ok(catalog)
    }

    /// `get-all-catalogs`, newest first.
    ///
    /// # Errors
    ///
    /// If the caller may not.
    pub async fn catalogs(&self, access: &Access) -> Result<Vec<CatalogView>, LibraryError> {
        access.authorize_query::<AllCatalogsView>(None).await?;
        let Ok(catalogs) = queries::catalogs(&self.catalogs.view).await;
        Ok(catalogs)
    }

    // Template events for other contexts.

    /// Starts `projection` on the template events of the context, from the first one on, as a projection of the store
    /// of the context named `name`: the kit verifies every event, reconnects after a failure that may pass, from the
    /// last event applied, and ends the run after one that will not. It stops when `token` is cancelled; take it from
    /// [`Library::child_token`] to stop it with the context too. A consumer of another context, such as the reaction
    /// of issuance, is such a projection.
    pub fn start_template_projection<P: Projection>(
        &self,
        projection: Arc<P>,
        name: &str,
        token: CancellationToken,
    ) -> ProjectionRun {
        self.store.start_projection(
            Subjects::tree(TEMPLATES.root()),
            projection,
            token,
            ProjectionOptions::named(name),
        )
    }

    /// A token that is cancelled when the context stops, for what runs on the context, such as the projections of
    /// [`Library::start_template_projection`].
    #[must_use]
    pub fn child_token(&self) -> CancellationToken {
        self.token.child_token()
    }
}

impl Drop for Library {
    fn drop(&mut self) {
        self.token.cancel();
    }
}

/// One event of `E`, decoded from a stored event as a state decodes it, with its verification and upcasters.
#[derive(Clone)]
struct Decoded<E>(Option<E>);

impl<E> Default for Decoded<E> {
    fn default() -> Self {
        Self(None)
    }
}

impl<E: Events + Clone + Send + 'static> State for Decoded<E> {
    type Event = E;

    fn evolve(self, event: &E) -> Self {
        Self(Some(event.clone()))
    }
}
