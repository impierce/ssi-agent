mod document_keys;
pub mod event_verification;
mod metadata;
pub mod openapi;
mod probes;
pub mod telemetry;

use agent_api_http::{app, metrics::track_metrics, ApiState, API_VERSION};
use agent_authorization::services::{AuthorizationServices, OAuth2AuthorizationRequestDomainServices};
use agent_holder::{port::Access, services::HolderServices};
use agent_identity::document::key_source::{KeySource, NoKeys};
use agent_identity::services::{IdentityServices, LinkedVerifiablePresentationSource};
use agent_issuance::{
    application::credential_configuration_projection::{
        resync_credential_configurations, CredentialConfigurationProjection,
    },
    services::IssuanceServices,
};
use agent_kms::{
    adapter::{InMemoryKeyStore, KeyProviderAdapter, KeyProviderAdapters},
    key::usage::KeyUsage,
    key_provider::aggregate::KeyProviderType,
    kms_state, KmsState,
};
use agent_secret_manager::{service::Service as _, subject::Subject};
use agent_shared::{
    config::{config, EventStoreType},
    profile::ApplicationProfile,
};
use agent_store::{in_memory::InMemory, mongodb::MongoDB, postgres::Postgres, CqrsComponentBuilder};
use agent_verification::services::VerificationServices;
use bc_event_publishing::{
    application::{
        builder::EventPublishingContextBuilder, service::EventPublishingContext, views::EventPublisherViewRepositories,
    },
    domain::event_publisher::services::KnownEventTypes,
};
use document_keys::{DocumentKeyUsage, KmsKeySource};
pub use event_verification::{core_event_verifiers, EventVerificationError, EventVerificationReport, EventVerifier};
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
use std::time::Duration;
use tokio::io;
use tower_http::cors::CorsLayer;
use tracing::{error, info, warn};
use verification_authorization::VerificationAuthorizationAdapter;

// Re-export states
pub use agent_authorization::state::AuthorizationState;
pub use agent_holder::state::HolderState;
pub use agent_identity::state::IdentityState;
pub use agent_issuance::state::{IssuanceState, SERVER_CONFIG_ID};
pub use agent_library::state::LibraryState;
pub use agent_verification::state::VerificationState;

use agent_authorization::authorization_state;
use agent_identity::identity_state;
use agent_issuance::issuance_state;
use agent_library::library_state;
use agent_verification::verification_state;
pub mod integration_projector;
pub use integration_projector::{
    core_event_projectors, core_integration_event_docs, EventProjector, IntegrationEventGroupDoc,
};

pub struct ApplicationState {
    pub api: ApiState,
    pub event_bus: shared_kernel::event_bus::EventBusHandle,
    mongo_event_source: Option<agent_store::MongoEventSource>,
    known_event_types: KnownEventTypes,
    pub event_verification: EventVerification,
    readiness: ReadinessState,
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
    let kms_state;
    let readiness = ReadinessState::default();

    // TODO: Refactor this to reduce code duplication.
    let (
        identity_state,
        library_state,
        authorization_state,
        issuance_state,
        holder_state,
        verification_state,
        event_publishing_context,
    ) = match event_store_type {
        EventStoreType::Postgres => {
            let builder = Postgres::new().await;

            let issuance_state = Arc::new(issuance_state(&builder, issuance_services, &event_bus).await);

            let (credential_configuration_projection, template_view_handle) =
                CredentialConfigurationProjection::new(issuance_state.clone());

            let library_state = Arc::new(
                library_state(
                    &builder,
                    &event_bus,
                    vec![Box::new(credential_configuration_projection)],
                )
                .await,
            );
            assert!(
                template_view_handle.set(library_state.query.template.clone()).is_ok(),
                "template view already initialized"
            );

            let verification_state = Arc::new(verification_state(&builder, verification_services, &event_bus).await);

            let oauth2_authorization_request_domain_services = OAuth2AuthorizationRequestDomainServices::new(Box::new(
                VerificationAuthorizationAdapter::new(verification_state.clone()),
            ));

            let holder_state = Arc::new(holder_state(&builder, holder_services, &event_bus).await?);
            let event_publishing_context =
                build_event_publishing_context(&builder, &event_bus, known_event_types.clone()).await?;

            let states = (
                Arc::new(identity_state(&builder, identity_services(&holder_state), &event_bus).await),
                library_state,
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
            kms_state =
                kms_state_if_enabled(&builder, &event_bus, Arc::new(DocumentKeyUsage(states.0.clone()))).await?;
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

            let (credential_configuration_projection, template_view_handle) =
                CredentialConfigurationProjection::new(issuance_state.clone());

            let library_state = Arc::new(
                library_state(
                    &builder,
                    &event_bus,
                    vec![Box::new(credential_configuration_projection)],
                )
                .await,
            );
            assert!(
                template_view_handle.set(library_state.query.template.clone()).is_ok(),
                "template view already initialized"
            );

            let verification_state = Arc::new(verification_state(&builder, verification_services, &event_bus).await);

            let oauth2_authorization_request_domain_services = OAuth2AuthorizationRequestDomainServices::new(Box::new(
                VerificationAuthorizationAdapter::new(verification_state.clone()),
            ));

            let holder_state = Arc::new(holder_state(&builder, holder_services, &event_bus).await?);
            let event_publishing_context =
                build_event_publishing_context(&builder, &event_bus, known_event_types.clone()).await?;

            let states = (
                Arc::new(identity_state(&builder, identity_services(&holder_state), &event_bus).await),
                library_state,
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
            kms_state =
                kms_state_if_enabled(&builder, &event_bus, Arc::new(DocumentKeyUsage(states.0.clone()))).await?;
            event_verification = EventVerification::MongoDb(builder);
            states
        }
        EventStoreType::InMemory => {
            let issuance_state = Arc::new(issuance_state(&InMemory, issuance_services, &event_bus).await);

            let (credential_configuration_projection, template_view_handle) =
                CredentialConfigurationProjection::new(issuance_state.clone());

            let library_state = Arc::new(
                library_state(
                    &InMemory,
                    &event_bus,
                    vec![Box::new(credential_configuration_projection)],
                )
                .await,
            );
            assert!(
                template_view_handle.set(library_state.query.template.clone()).is_ok(),
                "template view already initialized"
            );

            let verification_state = Arc::new(verification_state(&InMemory, verification_services, &event_bus).await);

            let oauth2_authorization_request_domain_services = OAuth2AuthorizationRequestDomainServices::new(Box::new(
                VerificationAuthorizationAdapter::new(verification_state.clone()),
            ));

            let holder_state = Arc::new(holder_state(&InMemory, holder_services, &event_bus).await?);
            let event_publishing_context =
                build_event_publishing_context(&InMemory, &event_bus, known_event_types.clone()).await?;

            let states = (
                Arc::new(identity_state(&InMemory, identity_services(&holder_state), &event_bus).await),
                library_state,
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
            kms_state =
                kms_state_if_enabled(&InMemory, &event_bus, Arc::new(DocumentKeyUsage(states.0.clone()))).await?;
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
    let kms_keys = kms_state
        .clone()
        .map(|kms_state| Arc::new(KmsKeySource(kms_state)) as Arc<dyn KeySource>);
    let key_source = kms_keys.clone().unwrap_or_else(|| Arc::new(NoKeys));
    agent_identity::state::initialize(&identity_state, key_source.as_ref())
        .await
        .map_err(io::Error::other)?;
    agent_identity::service::lifecycle::spawn_maintenance(&identity_state);
    agent_identity::document::keys::spawn_key_retry(&identity_state, key_source);
    agent_issuance::state::initialize(&issuance_state).await.unwrap();
    // Templates published under an earlier version are advertised as this version derives them.
    resync_credential_configurations(issuance_state.clone(), &library_state).await;

    Ok(ApplicationState {
        api: ApiState {
            identity_state: Some(identity_state),
            library_state: Some(library_state),
            authorization_state: Some(authorization_state),
            issuance_state: Some(issuance_state),
            holder_state: Some(holder_state),
            verification_state: Some(verification_state),
            events_state: Some(Arc::new(
                agent_api_http::v0::events::EventsState::from(event_bus.clone())
                    .with_event_publishing(event_publishing_context),
            )),
            kms_state,
            key_source: kms_keys,
        },
        event_bus,
        mongo_event_source,
        known_event_types,
        event_verification,
        readiness,
    })
}

/// How long startup waits for the holder's read models on EventSourcingDB to catch up, unless the configuration says.
const DEFAULT_HOLDER_START_TIMEOUT_MS: u64 = 300_000;

/// The holder context: on the EventSourcingDB of the configuration, if it names one, or else on `builder`, like every
/// other context.
async fn holder_state<CCB: CqrsComponentBuilder>(
    builder: &CCB,
    services: Arc<HolderServices>,
    event_bus: &shared_kernel::event_bus::EventBusHandle,
) -> io::Result<HolderState> {
    let Some(eventsourcingdb) = config().eventsourcingdb.clone() else {
        return Ok(agent_holder::holder_state(builder, services, event_bus).await);
    };
    let source = eventsourcingdb
        .source
        .unwrap_or_else(|| config().public_url.to_string());
    info!(
        host = eventsourcingdb.url.host_str(),
        "Holder context runs on EventSourcingDB"
    );
    let client = bc_holder::facade::Client::new(eventsourcingdb.url, eventsourcingdb.api_token);
    let start_timeout = Duration::from_millis(
        eventsourcingdb
            .start_timeout_ms
            .unwrap_or(DEFAULT_HOLDER_START_TIMEOUT_MS),
    );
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

/// Builds the Key Management System, which stays hidden unless the `kms` feature flag is enabled. `key_usage`, the
/// identity's documents, keeps a key from being deleted while it signs for them.
///
/// Fails when the deployment alias can't scope keys in AWS KMS, so that keys are never created outside it.
async fn kms_state_if_enabled<CCB: CqrsComponentBuilder>(
    builder: &CCB,
    event_bus: &shared_kernel::event_bus::EventBusHandle,
    key_usage: Arc<dyn KeyUsage>,
) -> io::Result<Option<Arc<KmsState>>> {
    if !config().feature.kms {
        return Ok(None);
    }

    info!("Key Management System enabled");

    let deployment_alias = config().deployment_alias.clone();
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
        StackitKmsFactory::new(config().stackit_federated_token_file.clone()),
    );
    let development_providers_allowed = matches!(ApplicationProfile::load(), ApplicationProfile::Development);

    Ok(Some(Arc::new(
        kms_state(builder, event_bus, development_providers_allowed, adapters, key_usage).await,
    )))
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
    use agent_kms::key::usage::Unused;
    use agent_shared::config::set_config;
    use serial_test::serial;

    /// Publishes the signed presentations of `holder` as the identity context reads them: a presentation the holder
    /// created, and none for an unknown ID, without asking the checker of the holder routes.
    async fn publishes_signed_presentations(
        holder: Arc<dyn agent_holder::port::HolderPort>,
        services: &HolderServices,
    ) {
        let credential = agent_holder::test_utils::credential_jwt(&services.holder, None).await;
        let added = holder
            .add_credential(&Access::public(), credential.parse().unwrap())
            .await
            .unwrap();
        let presentation = holder
            .create_presentation(&Access::public(), vec![added.holder_credential_id])
            .await
            .unwrap();

        let mut state = HolderState::new(holder);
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
    async fn publishes_signed_presentations_of_the_holder_on_cqrs_es() {
        let services = HolderServices::default().await;
        let holder = agent_holder::state::cqrs_holder(&InMemory, services.clone(), &Default::default()).await;
        publishes_signed_presentations(Arc::new(holder), &services).await;
    }

    #[cfg(feature = "docker-tests")]
    #[tokio::test]
    async fn publishes_signed_presentations_of_the_holder_on_eventsourcingdb() {
        let database = bc_holder::test_database::Database::start().await;
        let services = HolderServices::default().await;
        let holder = bc_holder::facade::Holder::start(database.client(), "https://unicore.test", services.clone())
            .await
            .unwrap();
        publishes_signed_presentations(Arc::new(holder), &services).await;
    }

    #[tokio::test]
    #[serial]
    async fn builds_the_kms_only_when_its_feature_flag_is_enabled() {
        let event_bus = shared_kernel::event_bus::EventBusHandle::default();

        set_config().feature.kms = false;
        assert!(kms_state_if_enabled(&InMemory, &event_bus, Arc::new(Unused))
            .await
            .unwrap()
            .is_none());

        set_config().feature.kms = true;
        let enabled = kms_state_if_enabled(&InMemory, &event_bus, Arc::new(Unused))
            .await
            .unwrap();
        set_config().feature.kms = false;
        assert!(enabled.is_some());
    }

    #[tokio::test]
    #[serial]
    async fn refuses_to_build_the_kms_under_a_deployment_alias_aws_kms_cannot_scope_keys_to() {
        let event_bus = shared_kernel::event_bus::EventBusHandle::default();
        set_config().feature.kms = true;
        set_config().deployment_alias = Some("eridani/eu".to_string());

        let result = kms_state_if_enabled(&InMemory, &event_bus, Arc::new(Unused)).await;
        set_config().feature.kms = false;
        set_config().deployment_alias = None;

        assert!(result.is_err());
    }
}
