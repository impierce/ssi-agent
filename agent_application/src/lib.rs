mod document_keys;
pub mod event_verification;
mod identity;
mod library;
mod metadata;
pub mod openapi;
mod probes;
pub mod telemetry;

use agent_api_http::v0::identity::IdentityState as IdentityRoutesState;
use agent_api_http::{app, metrics::track_metrics, ApiState, API_VERSION};
use agent_authorization::services::{AuthorizationServices, OAuth2AuthorizationRequestDomainServices};
use agent_issuance::services::IssuanceServices;
use agent_secret_manager::{service::Service as _, subject::Subject};
use agent_shared::{
    config::{config, EventStoreType},
    profile::ApplicationProfile,
};
use agent_store::{in_memory::InMemory, mongodb::MongoDB, postgres::Postgres};
use agent_verification::services::VerificationServices;
use bc_event_publishing::{
    application::{
        builder::EventPublishingContextBuilder, service::EventPublishingContext, views::EventPublisherViewRepositories,
    },
    domain::event_publisher::services::KnownEventTypes,
};
use bc_holder::{access::Access, services::HolderServices};
use bc_identity::key_source::{KeySource, NoKeys};
use bc_identity::services::{IdentityServices, LinkedVerifiablePresentationSource};
use bc_key_management::facade::KeyManagement;
use bc_key_management::usage::KeyUsage;
use bc_key_management::values::{InMemoryKeyStore, KeyProviderAdapter, KeyProviderAdapters, KeyProviderType};
use document_keys::{DocumentKeyUsage, KmsKeySource};
pub use event_verification::{core_event_verifiers, EventVerificationError, EventVerificationReport, EventVerifier};
use eventsourcingdb::Connection;
use kms_aws::AwsKmsAmbientKeyProvider;
use kms_stackit::StackitKmsFactory;
use probes::{
    liveness::{healthz, livez},
    readiness::{readyz, ReadinessState},
};
use shared_kernel::{
    authorization::{ActorExtractor, NoActorExtractor},
    command_handler::CommandHandlerFactory,
    view_repository::ViewRepositoryFactory,
};
use std::sync::Arc;
use tokio::io;
use tower_http::cors::CorsLayer;
use tracing::{error, info, warn};
use verification_authorization::VerificationAuthorizationAdapter;

// Re-export states
pub use agent_api_http::v0::identity::IdentityState;
pub use agent_api_http::v0::kms::KmsState;
pub use agent_api_http::v0::library::state::LibraryState;
pub use agent_authorization::state::AuthorizationState;
pub use agent_issuance::state::{IssuanceState, SERVER_CONFIG_ID};
pub use agent_verification::state::VerificationState;
pub use bc_holder::state::HolderState;

use agent_authorization::authorization_state;
use agent_issuance::issuance_state;
use agent_verification::verification_state;
pub mod integration_projector;
pub use identity::IdentityTasks;
pub use integration_projector::{
    core_event_projectors, core_integration_event_docs, EventProjector, IntegrationEventGroupDoc,
};
pub use library::LibraryTasks;

pub struct ApplicationState {
    pub api: ApiState,
    pub event_bus: shared_kernel::event_bus::EventBusHandle,
    mongo_event_source: Option<agent_store::MongoEventSource>,
    known_event_types: KnownEventTypes,
    pub event_verification: EventVerification,
    readiness: ReadinessState,
    /// The tasks that consume the template events of the library context. The router keeps them running; they stop
    /// when it is dropped, or with [`LibraryTasks::stop`].
    pub library_tasks: Arc<LibraryTasks>,
    /// The tasks that run on the identity context: its maintenance, the retry of signing keys and the bridge of the
    /// connection integration events. The router keeps them running; they stop when it is dropped, or with
    /// [`IdentityTasks::stop`].
    pub identity_tasks: Arc<IdentityTasks>,
}

/// Publishes the holder's own signed presentations as Linked Verifiable Presentations.
struct HolderPresentations(Arc<HolderState>);

#[async_trait::async_trait]
impl LinkedVerifiablePresentationSource for HolderPresentations {
    async fn signed_presentation(&self, presentation_id: &str) -> anyhow::Result<Option<identity_kit::vc::Jwt>> {
        Ok(self
            .0
            .holder
            .signed_presentation(&Access::public(), presentation_id)
            .await?)
    }
}

impl ApplicationState {
    #[must_use]
    pub fn event_bus(&self) -> shared_kernel::event_bus::EventBusHandle {
        self.event_bus.clone()
    }

    pub fn register_event_projectors(&self, projectors: &[EventProjector]) {
        self.known_event_types.extend_from_projectors(projectors);
        if let Some(source) = &self.mongo_event_source {
            source.register_projectors(projectors);
        }
    }

    pub async fn verify_persisted_events(&self) {
        verify_persisted_events(self.event_verification.verify_events().await, &self.readiness);
    }

    pub async fn verify_persisted_events_with(&self, verifiers: &[EventVerifier]) {
        verify_persisted_events(
            self.event_verification.verify_events_with(verifiers).await,
            &self.readiness,
        );
    }

    pub fn mark_ready(&self) {
        self.readiness.mark_ready();
    }
}

pub enum EventVerification {
    Postgres(Postgres),
    MongoDb(MongoDB),
    InMemory,
}

impl EventVerification {
    pub async fn verify_events(&self) -> Result<EventVerificationReport, EventVerificationError> {
        self.verify_events_with(core_event_verifiers()).await
    }

    pub async fn verify_events_with(
        &self,
        verifiers: &[EventVerifier],
    ) -> Result<EventVerificationReport, EventVerificationError> {
        match self {
            Self::Postgres(store) => store.verify_events_with(verifiers).await,
            Self::MongoDb(store) => store.verify_events_with(verifiers).await,
            Self::InMemory => Ok(EventVerificationReport::default()),
        }
    }
}

pub async fn run() -> io::Result<()> {
    // Initialize the tracing subscriber before anything else so that all subsequent log output is captured.
    // Reading the log format triggers the configuration to be loaded first.
    let log_format = config().log_format.clone();
    let _telemetry_guard = telemetry::init_telemetry(&log_format);

    info!("Configuration loaded successfully");

    let subject = Arc::new(Subject::new().await);
    let state = state(subject).await?;
    state.verify_persisted_events().await;

    serve(router(state)).await
}

pub async fn state(subject: Arc<Subject>) -> io::Result<ApplicationState> {
    let holder_services = Arc::new(HolderServices::new(subject.clone()));
    state_with_holder_services(subject, holder_services).await
}

/// [`state`], with the holder context on `holder_services`, for tests whose credential issuers run on `127.0.0.1` over
/// plain `http`, which the wallet of [`HolderServices::new`] refuses.
#[doc(hidden)]
pub async fn state_with_holder_services(
    subject: Arc<Subject>,
    holder_services: Arc<HolderServices>,
) -> io::Result<ApplicationState> {
    agent_shared::config::warn_deprecated_settings();
    let identity_services = |holder_state: &Arc<HolderState>| {
        Arc::new(IdentityServices {
            linked_verifiable_presentations: Arc::new(HolderPresentations(holder_state.clone())),
            ..IdentityServices::new(subject.clone(), config().public_url.clone())
        })
    };
    let authorization_services = Arc::new(AuthorizationServices::new(subject.clone()));
    let issuance_services = Arc::new(IssuanceServices::new(subject.clone()));
    let verification_services = Arc::new(VerificationServices::new(subject.clone()));

    let event_bus = shared_kernel::event_bus::EventBusHandle::default();
    let known_event_types = KnownEventTypes::from_projectors(core_event_projectors());
    let mut mongo_event_source = None;

    let event_store_type = config().event_store.type_.clone();
    let event_verification;
    let readiness = ReadinessState::default();

    // TODO: Refactor this to reduce code duplication.
    let (authorization_state, issuance_state, holder_state, verification_state, event_publishing_context) =
        match event_store_type {
            EventStoreType::Postgres => {
                let builder = Postgres::new().await;

                let issuance_state = Arc::new(issuance_state(&builder, issuance_services, &event_bus).await);

                let verification_state =
                    Arc::new(verification_state(&builder, verification_services, &event_bus).await);

                let oauth2_authorization_request_domain_services = OAuth2AuthorizationRequestDomainServices::new(
                    Box::new(VerificationAuthorizationAdapter::new(verification_state.clone())),
                );

                let holder_state = Arc::new(holder_state(holder_services).await?);
                let event_publishing_context =
                    build_event_publishing_context(&builder, &event_bus, known_event_types.clone()).await?;

                let states = (
                    Arc::new(
                        authorization_state(
                            &builder,
                            authorization_services,
                            &event_bus,
                            oauth2_authorization_request_domain_services,
                        )
                        .await,
                    ),
                    issuance_state,
                    holder_state,
                    verification_state,
                    event_publishing_context,
                );
                event_verification = EventVerification::Postgres(builder);
                states
            }
            EventStoreType::MongoDb => {
                let builder = MongoDB::new().await;
                let mongo_source =
                    agent_store::MongoEventSource::new(builder.client.clone()).with_projectors(core_event_projectors());
                // 1. Stream live database writes from MongoDB Change Stream into the local EventBus.
                event_bus.attach_source(mongo_source.clone());
                // 2. Register MongoDB as the persistent history reader for complete historical catch-up queries.
                event_bus.set_history_reader(Arc::new(mongo_source.clone()));
                mongo_event_source = Some(mongo_source);

                let issuance_state = Arc::new(issuance_state(&builder, issuance_services, &event_bus).await);

                let verification_state =
                    Arc::new(verification_state(&builder, verification_services, &event_bus).await);

                let oauth2_authorization_request_domain_services = OAuth2AuthorizationRequestDomainServices::new(
                    Box::new(VerificationAuthorizationAdapter::new(verification_state.clone())),
                );

                let holder_state = Arc::new(holder_state(holder_services).await?);
                let event_publishing_context =
                    build_event_publishing_context(&builder, &event_bus, known_event_types.clone()).await?;

                let states = (
                    Arc::new(
                        authorization_state(
                            &builder,
                            authorization_services,
                            &event_bus,
                            oauth2_authorization_request_domain_services,
                        )
                        .await,
                    ),
                    issuance_state,
                    holder_state,
                    verification_state,
                    event_publishing_context,
                );
                event_verification = EventVerification::MongoDb(builder);
                states
            }
            EventStoreType::InMemory => {
                let issuance_state = Arc::new(issuance_state(&InMemory, issuance_services, &event_bus).await);

                let verification_state =
                    Arc::new(verification_state(&InMemory, verification_services, &event_bus).await);

                let oauth2_authorization_request_domain_services = OAuth2AuthorizationRequestDomainServices::new(
                    Box::new(VerificationAuthorizationAdapter::new(verification_state.clone())),
                );

                let holder_state = Arc::new(holder_state(holder_services).await?);
                let event_publishing_context =
                    build_event_publishing_context(&InMemory, &event_bus, known_event_types.clone()).await?;

                let states = (
                    Arc::new(
                        authorization_state(
                            &InMemory,
                            authorization_services,
                            &event_bus,
                            oauth2_authorization_request_domain_services,
                        )
                        .await,
                    ),
                    issuance_state,
                    holder_state,
                    verification_state,
                    event_publishing_context,
                );
                event_verification = EventVerification::InMemory;
                states
            }
        };

    info!(configuration = %config().redacted(), "Configuration");
    if agent_shared::config::log_sensitive_values() {
        warn!("`dev.log_sensitive_values` is enabled: tokens, codes, credential offers and personal data are logged at `debug`");
    }

    agent_authorization::state::initialize(&authorization_state)
        .await
        .unwrap();
    // The key management context starts after the holder and identity contexts, on the same EventSourcingDB, and
    // before the identity context loads the keys of its documents from it.
    // The identity context starts after the holder context, whose presentations it publishes, on the same
    // EventSourcingDB.
    let identity = identity::start_identity(identity_services(&holder_state)).await?;
    let key_management = key_management_if_enabled(Arc::new(DocumentKeyUsage(Arc::clone(&identity)))).await?;
    let kms_keys = key_management
        .clone()
        .map(|key_management| Arc::new(KmsKeySource(key_management)) as Arc<dyn KeySource>);
    let key_source = kms_keys.clone().unwrap_or_else(|| Arc::new(NoKeys));
    let configuration = config().clone();
    identity::ensure(&identity, key_source.as_ref(), &configuration).await?;
    let identity_tasks = IdentityTasks::start(Arc::clone(&identity), key_source, event_bus.clone()).await;
    agent_issuance::state::initialize(&issuance_state).await.unwrap();
    // Issuance reacts to template events from here on; it first advertises the templates published under an earlier
    // version as this version derives them.
    // The library context starts after the holder context, both on EventSourcingDB.
    let library = library::start_library().await?;
    let (library_tasks, template_reaction) =
        LibraryTasks::start(Arc::clone(&library), issuance_state.clone(), event_bus.clone()).await;
    let mut readiness = readiness
        .with_projections(holder_state.holder.supervision().clone())
        .with_projections(identity.supervision().clone())
        .with_projections(identity_tasks.supervision().clone())
        .with_projections(library.supervision().clone())
        .with_projections(library_tasks.supervision().clone());
    if let Some(key_management) = &key_management {
        readiness = readiness.with_projections(key_management.supervision().clone());
    }
    let mut library_state = LibraryState::new(library);
    library_state.template_reactions.push(template_reaction);
    let library_state = Arc::new(library_state);

    Ok(ApplicationState {
        api: ApiState {
            identity_state: Some(Arc::new(IdentityRoutesState::new(identity))),
            library_state: Some(library_state),
            authorization_state: Some(authorization_state),
            issuance_state: Some(issuance_state),
            holder_state: Some(holder_state),
            verification_state: Some(verification_state),
            events_state: Some(Arc::new(
                agent_api_http::v0::events::EventsState::from(event_bus.clone())
                    .with_event_publishing(event_publishing_context),
            )),
            kms_state: key_management.map(|key_management| Arc::new(KmsState::new(key_management))),
            key_source: kms_keys,
        },
        event_bus,
        mongo_event_source,
        known_event_types,
        event_verification,
        readiness,
        library_tasks: Arc::new(library_tasks),
        identity_tasks: Arc::new(identity_tasks),
    })
}

/// The holder context, on the EventSourcingDB of the configuration (`eventsourcingdb`), which it requires.
async fn holder_state(services: Arc<HolderServices>) -> io::Result<HolderState> {
    let Some(eventsourcingdb) = config().eventsourcingdb.clone() else {
        return Err(io::Error::other(
            "Failed to start the holder context: the configuration has no `eventsourcingdb` section. UniCore requires \
             EventSourcingDB; set `eventsourcingdb.url` and `eventsourcingdb.api_token` \
             (`UNICORE__EVENTSOURCINGDB__URL`, `UNICORE__EVENTSOURCINGDB__API_TOKEN`)",
        ));
    };
    if eventsourcingdb.api_token.is_empty() {
        return Err(io::Error::other(
            "Failed to start the holder context: the `eventsourcingdb` section has no API token. UniCore requires \
             EventSourcingDB; set `eventsourcingdb.api_token` (`UNICORE__EVENTSOURCINGDB__API_TOKEN`)",
        ));
    }
    info!(
        host = eventsourcingdb.url.host_str(),
        "Holder context runs on EventSourcingDB"
    );
    let Connection {
        client,
        source,
        start_timeout,
    } = Connection::from_config(&eventsourcingdb, &config().public_url);
    let holder = tokio::time::timeout(
        start_timeout,
        bc_holder::facade::Holder::start(client, source, services),
    )
    .await
    .map_err(|_| {
        io::Error::other(format!(
            "Failed to start the holder context on EventSourcingDB: its read models did not catch up within \
             {start_timeout:?} (`eventsourcingdb.start_timeout_ms`)"
        ))
    })?
    .map_err(|error| {
        io::Error::other(format!(
            "Failed to start the holder context on EventSourcingDB: {}",
            bc_holder::facade::error_chain(&error)
        ))
    })?;
    Ok(HolderState::new(Arc::new(holder)))
}

async fn build_event_publishing_context<F>(
    store: &F,
    event_bus: &shared_kernel::event_bus::EventBusHandle,
    known_event_types: KnownEventTypes,
) -> io::Result<Arc<EventPublishingContext>>
where
    F: ViewRepositoryFactory + CommandHandlerFactory,
{
    let views = EventPublisherViewRepositories::from_factory(store);
    EventPublishingContextBuilder::new()
        .with_views(views)
        .with_event_bus(event_bus.clone())
        .with_known_event_types(known_event_types)
        .build(store)
        .await
        .map(Arc::new)
        .map_err(|err| io::Error::other(format!("Failed to build EventPublishingContext: {err}")))
}

/// Starts the key management context on the EventSourcingDB of the configuration, which stays hidden unless the `kms`
/// feature flag is enabled. `key_usage`, the identity's documents, keeps a key from being deleted while it signs for
/// them.
///
/// Fails when the deployment alias cannot scope keys in AWS KMS, so that keys are never created outside it, and when
/// the context cannot start on EventSourcingDB.
async fn key_management_if_enabled(key_usage: Arc<dyn KeyUsage>) -> io::Result<Option<Arc<KeyManagement>>> {
    let (enabled, deployment_alias, stackit_federated_token_file, eventsourcingdb, public_url) = {
        let config = config();
        (
            config.feature.kms,
            config.deployment_alias.clone(),
            config.stackit_federated_token_file.clone(),
            config.eventsourcingdb.clone(),
            config.public_url.clone(),
        )
    };
    if !enabled {
        return Ok(None);
    }

    info!("Key Management System enabled");

    let aws_kms = match deployment_alias {
        Some(alias) => AwsKmsAmbientKeyProvider::new()
            .with_deployment_alias(&alias)
            .map_err(io::Error::other)?,
        None => AwsKmsAmbientKeyProvider::new(),
    };
    let adapters = KeyProviderAdapters::from([
        (
            KeyProviderType::InMemory,
            Arc::new(InMemoryKeyStore::new()) as Arc<dyn KeyProviderAdapter>,
        ),
        (KeyProviderType::AwsKmsAmbient, Arc::new(aws_kms)),
    ])
    .with_factory(
        KeyProviderType::StackitKms,
        StackitKmsFactory::new(stackit_federated_token_file),
    );
    let development_providers_allowed = matches!(ApplicationProfile::load(), ApplicationProfile::Development);

    let Some(eventsourcingdb) = eventsourcingdb else {
        return Err(io::Error::other(
            "Failed to start the key management context: the configuration has no `eventsourcingdb` section. UniCore \
             requires EventSourcingDB; set `eventsourcingdb.url` and `eventsourcingdb.api_token` \
             (`UNICORE__EVENTSOURCINGDB__URL`, `UNICORE__EVENTSOURCINGDB__API_TOKEN`)",
        ));
    };
    info!(
        host = eventsourcingdb.url.host_str(),
        "Key management context runs on EventSourcingDB"
    );
    let Connection {
        client,
        source,
        start_timeout,
    } = Connection::from_config(&eventsourcingdb, &public_url);
    let settings = bc_key_management::facade::Settings {
        development_providers_allowed,
        adapters,
        key_usage,
    };
    let key_management = tokio::time::timeout(start_timeout, KeyManagement::start(client, source, settings))
        .await
        .map_err(|_| {
            io::Error::other(format!(
                "Failed to start the key management context on EventSourcingDB: its read models did not catch up \
                 within {start_timeout:?} (`eventsourcingdb.start_timeout_ms`)"
            ))
        })?
        .map_err(|error| {
            io::Error::other(format!(
                "Failed to start the key management context on EventSourcingDB: {}",
                eventsourcingdb::error_chain(&error)
            ))
        })?;
    Ok(Some(Arc::new(key_management)))
}

/// Builds the full core SSI agent Router (app + metadata + probes).
pub fn router(application_state: ApplicationState) -> axum::Router {
    router_with_actor_extractor(application_state, NoActorExtractor)
        .merge(axum::Router::new().nest(API_VERSION, configuration_router()))
}

/// Builds the full core SSI agent Router with a custom actor extractor.
pub fn router_with_actor_extractor<E>(application_state: ApplicationState, actor_extractor: E) -> axum::Router
where
    E: ActorExtractor,
{
    let ApplicationState {
        api,
        event_bus: _,
        mongo_event_source: _,
        known_event_types: _,
        event_verification: _,
        readiness,
        library_tasks,
        identity_tasks,
    } = application_state;
    let actor_extractor = Arc::new(actor_extractor);
    let app = app(api, actor_extractor);

    let metadata_state = metadata::MetadataState {
        startup_instant: std::time::Instant::now(),
    };

    // Add metadata routes
    let metadata_router = axum::Router::new()
        .route("/version", axum::routing::get(metadata::version::version))
        .route("/info", axum::routing::get(metadata::info::info))
        .with_state(metadata_state);

    let app = metadata_router.merge(app);

    // Add probes routes
    let probes_router = axum::Router::new()
        .route("/healthz", axum::routing::get(healthz))
        .route("/livez", axum::routing::get(livez))
        .route("/readyz", axum::routing::get(readyz))
        .with_state(readiness);
    let app = probes_router.merge(app);

    let app = openapi::router(config().serve_openapi_enabled).merge(app);

    // Record the OpenTelemetry HTTP request metrics (a no-op when OpenTelemetry is not enabled).
    app.route_layer(axum::middleware::from_fn(track_metrics))
        // Keeps the tasks of the library and identity contexts running as long as the router serves.
        .layer(axum::Extension(library_tasks))
        .layer(axum::Extension(identity_tasks))
}

/// Builds the application configuration router without the API version prefix.
pub fn configuration_router() -> axum::Router {
    axum::Router::new().route(
        "/configuration",
        axum::routing::get(agent_api_http::v0::configuration::configuration),
    )
}

fn verify_persisted_events(
    result: Result<EventVerificationReport, EventVerificationError>,
    readiness: &ReadinessState,
) {
    match result {
        Ok(report) if report.is_compatible() => {
            info!(checked = report.checked, "Persisted event verification succeeded");
            readiness.mark_ready();
        }
        Ok(report) => {
            for event in report.incompatible {
                error!(
                    aggregate_type = %event.aggregate_type,
                    aggregate_id = %event.aggregate_id,
                    sequence = event.sequence,
                    event_type = %event.event_type,
                    event_version = %event.event_version,
                    reason = %event.reason,
                    "Incompatible persisted event"
                );
            }
        }
        Err(error) => {
            error!(%error, "Failed to verify persisted events");
        }
    }
}

async fn serve(app: axum::Router) -> io::Result<()> {
    let port = config().application_url.port().unwrap_or(3033);

    start_server("HTTP API".to_string(), app, port).await;

    Ok(())
}

/// Start a server for a given `Router` on a given port.
pub async fn start_server(alias: String, router: axum::Router, port: u16) {
    let listener = tokio::net::TcpListener::bind(format!("0.0.0.0:{port}")).await.unwrap();
    // Log the URL defined in the config for the HTTP API
    if alias == "HTTP API" {
        info!("HTTP API served at {}", config().application_url);
    } else {
        info!("{alias} served at {}", listener.local_addr().unwrap());
    }

    // CORS
    let router = if config().cors_enabled {
        info!("CORS (permissive) enabled for all routes");
        router.layer(CorsLayer::permissive())
    } else {
        router
    };

    axum::serve(listener, router).await.unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_shared::config::set_config;
    use bc_key_management::usage::Unused;
    use serial_test::serial;

    /// Publishes the signed presentations of the holder as the identity context reads them: a presentation the
    /// holder created, and none for an unknown ID, without asking the checker of the holder routes.
    #[tokio::test]
    async fn publishes_signed_presentations_of_the_holder() {
        let database = bc_holder::test_database::Database::start().await;
        let services = HolderServices::default().await;
        let holder = bc_holder::facade::Holder::start(database.client(), "https://unicore.test", services.clone())
            .await
            .unwrap();
        let credential = bc_holder::test_utils::credential_jwt(&services.holder, None).await;
        let added = holder
            .add_credential(&Access::public(), credential.parse().unwrap())
            .await
            .unwrap();
        let presentation = holder
            .create_presentation(&Access::public(), vec![added.holder_credential_id])
            .await
            .unwrap();

        let mut state = HolderState::new(Arc::new(holder));
        state.authorization_checker = Arc::new(RefuseAll);
        let source = HolderPresentations(Arc::new(state));
        assert_eq!(
            source.signed_presentation(&presentation.presentation_id).await.unwrap(),
            presentation.signed
        );
        assert!(presentation.signed.is_some());
        assert_eq!(source.signed_presentation("unknown").await.unwrap(), None);
    }

    struct RefuseAll;

    #[async_trait::async_trait]
    impl shared_kernel::authorization::AuthorizationChecker for RefuseAll {
        async fn is_authorized(
            &self,
            _: &shared_kernel::authorization::AuthorizationRequest,
        ) -> Result<(), shared_kernel::authorization::AuthorizationError> {
            Err(shared_kernel::authorization::AuthorizationError::Forbidden)
        }
    }

    #[tokio::test]
    #[serial]
    async fn builds_the_kms_only_when_its_feature_flag_is_enabled() {
        let _database = bc_holder::test_utils::configure_test_database().await;

        set_config().feature.kms = false;
        assert!(key_management_if_enabled(Arc::new(Unused)).await.unwrap().is_none());

        set_config().feature.kms = true;
        let enabled = key_management_if_enabled(Arc::new(Unused)).await;
        set_config().feature.kms = false;
        assert!(enabled.unwrap().is_some());
    }

    #[tokio::test]
    #[serial]
    async fn refuses_to_build_the_kms_under_a_deployment_alias_aws_kms_cannot_scope_keys_to() {
        set_config().feature.kms = true;
        set_config().deployment_alias = Some("eridani/eu".to_string());

        let result = key_management_if_enabled(Arc::new(Unused)).await;
        set_config().feature.kms = false;
        set_config().deployment_alias = None;

        assert!(result.is_err());
    }
}
