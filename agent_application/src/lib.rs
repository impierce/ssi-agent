mod authorization;
mod document_keys;
pub mod event_verification;
mod identity;
mod issuance;
mod library;
mod metadata;
pub mod openapi;
mod probes;
pub mod telemetry;
mod verification;

use agent_api_http::v0::identity::IdentityState as IdentityRoutesState;
use agent_api_http::{app, metrics::track_metrics, ApiState, API_VERSION};
use agent_secret_manager::{service::Service as _, subject::Subject};
use agent_shared::{
    config::{config, EventStoreType},
    profile::ApplicationProfile,
};
use agent_store::{mongodb::MongoDB, postgres::Postgres};
use bc_authorization::signing::ConfiguredSigner;
use bc_event_publishing::stream::IntegrationEventStream;
use bc_event_publishing::workers::PublisherWorkers;
use bc_holder::{access::Access, services::HolderServices};
use bc_identity::key_source::{KeySource, NoKeys};
use bc_identity::services::{IdentityServices, LinkedVerifiablePresentationSource};
use bc_key_management::facade::KeyManagement;
use bc_key_management::usage::KeyUsage;
use bc_key_management::values::{InMemoryKeyStore, KeyProviderAdapter, KeyProviderAdapters, KeyProviderType};
use bc_verification::relying_party::ServicesRelyingParty;
use bc_verification::services::VerificationServices;
use document_keys::{DocumentKeyUsage, KmsKeySource};
pub use event_verification::{core_event_verifiers, EventVerificationError, EventVerificationReport, EventVerifier};
use eventsourcingdb::Connection;
use issuance_authorization::IssuanceOffers;
use kms_aws::AwsKmsAmbientKeyProvider;
use kms_stackit::StackitKmsFactory;
use probes::{
    liveness::{healthz, livez},
    readiness::{readyz, ReadinessState},
};
use shared_kernel::authorization::{ActorExtractor, NoActorExtractor};
use std::sync::Arc;
use tokio::io;
use tower_http::cors::CorsLayer;
use tracing::{error, info, warn};
use verification_authorization::VerificationAuthorizationAdapter;

// Re-export states
pub use agent_api_http::v0::authorization::AuthorizationState;
pub use agent_api_http::v0::identity::IdentityState;
pub use agent_api_http::v0::issuance::IssuanceState;
pub use agent_api_http::v0::kms::KmsState;
pub use agent_api_http::v0::library::state::LibraryState;
pub use agent_api_http::v0::verification::VerificationState;
pub use bc_holder::state::HolderState;

mod event_publishing;
pub mod integration_projector;
pub use identity::IdentityTasks;
pub use integration_projector::{
    core_integration_event_docs, core_integration_events, integration_event_docs, ContextIntegrationEvents,
    IntegrationEventGroupDoc,
};
pub use library::LibraryTasks;

pub struct ApplicationState {
    pub api: ApiState,
    /// The integration event stream, which the server-sent events and the workers of the event publishers read.
    pub integration_events: Arc<IntegrationEventStream>,
    /// The workers of the event publishers. The router keeps them running; they stop when it is dropped.
    pub publisher_workers: Arc<PublisherWorkers>,
    pub event_verification: EventVerification,
    readiness: ReadinessState,
    /// The tasks that consume the template events of the library context. The router keeps them running; they stop
    /// when it is dropped, or with [`LibraryTasks::stop`].
    pub library_tasks: Arc<LibraryTasks>,
    /// The tasks that run on the identity context: its maintenance and the retry of signing keys. The router keeps
    /// them running; they stop when it is dropped, or with [`IdentityTasks::stop`].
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
    /// The integration event stream, to subscribe to the integration events from now on.
    #[must_use]
    pub fn integration_events(&self) -> Arc<IntegrationEventStream> {
        Arc::clone(&self.integration_events)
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
    state_with_integration_events(subject, Vec::new()).await
}

/// [`state`], with the integration events of further contexts besides those of [`core_integration_events`]: the
/// integration event stream turns their stored events into integration events, for the workers of the event publishers
/// and `GET /v0/events`, and the filters of the publishers may name their types. Only events stored in the
/// EventSourcingDB of the configuration reach the stream.
pub async fn state_with_integration_events(
    subject: Arc<Subject>,
    integration_events: Vec<ContextIntegrationEvents>,
) -> io::Result<ApplicationState> {
    let holder_services = Arc::new(HolderServices::new(subject.clone()));
    build_state(subject, holder_services, integration_events).await
}

/// [`state`], with the holder context on `holder_services`, for tests whose credential issuers run on `127.0.0.1` over
/// plain `http`, which the wallet of [`HolderServices::new`] refuses.
#[doc(hidden)]
pub async fn state_with_holder_services(
    subject: Arc<Subject>,
    holder_services: Arc<HolderServices>,
) -> io::Result<ApplicationState> {
    build_state(subject, holder_services, Vec::new()).await
}

async fn build_state(
    subject: Arc<Subject>,
    holder_services: Arc<HolderServices>,
    integration_events: Vec<ContextIntegrationEvents>,
) -> io::Result<ApplicationState> {
    agent_shared::config::warn_deprecated_settings();
    let identity_services = |holder_state: &Arc<HolderState>| {
        Arc::new(IdentityServices {
            linked_verifiable_presentations: Arc::new(HolderPresentations(holder_state.clone())),
            ..IdentityServices::new(subject.clone(), config().public_url.clone())
        })
    };
    let verification_services = Arc::new(VerificationServices::new(subject.clone()));

    let event_store_type = config().event_store.type_.clone();
    let readiness = ReadinessState::default();

    // TODO: Refactor this to reduce code duplication.
    // The event store of `cqrs-es` is no longer read by any context; it is opened only to verify the events left in it,
    // which every context accepts unread (`event_verification`).
    let event_verification = match event_store_type {
        EventStoreType::Postgres => EventVerification::Postgres(Postgres::new().await),
        EventStoreType::MongoDb => EventVerification::MongoDb(MongoDB::new().await),
        EventStoreType::InMemory => EventVerification::InMemory,
    };
    let holder_state = Arc::new(holder_state(holder_services).await?);

    info!(configuration = %config().redacted(), "Configuration");
    if agent_shared::config::log_sensitive_values() {
        warn!("`dev.log_sensitive_values` is enabled: tokens, codes, credential offers and personal data are logged at `debug`");
    }

    // The verification context starts after the holder context, on the same EventSourcingDB, and before the
    // authorization context, which asks it for OpenID4VP requests and their verification.
    let verification =
        verification::start_verification(Arc::new(ServicesRelyingParty(Arc::clone(&verification_services)))).await?;
    // The issuance context starts on the same EventSourcingDB, before the authorization context, which reads its
    // offers; it reads the templates of the library context, which starts after it, through the facade of the library.
    let library = library::start_library().await?;
    let issuance = issuance::start_issuance(subject.clone(), Arc::new(LibraryState::new(Arc::clone(&library)))).await?;
    // The authorization context reads the offers of the issuance context, and asks the verification context for
    // OpenID4VP requests and their verification.
    let authorization = authorization::start_authorization(
        Arc::new(VerificationAuthorizationAdapter::new(Arc::clone(&verification))),
        Arc::new(IssuanceOffers(Arc::clone(&issuance))),
        Arc::new(ConfiguredSigner(subject.clone())),
    )
    .await?;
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
    let identity_tasks = IdentityTasks::start(Arc::clone(&identity), key_source);
    // Issuance reacts to template events from here on; it first advertises the templates published under an earlier
    // version as this version derives them.
    let (library_tasks, template_reaction) = LibraryTasks::start(Arc::clone(&library), Arc::clone(&issuance)).await;
    // The integration event stream starts after every context that publishes integration events, and the event
    // publishing context, whose workers deliver them, after it.
    let contexts = core_integration_events()
        .iter()
        .copied()
        .chain(integration_events)
        .collect();
    let event_publishing = event_publishing::start_event_publishing(contexts).await?;
    let mut readiness = readiness
        .with_projections(holder_state.holder.supervision().clone())
        .with_projections(verification.supervision().clone())
        .with_projections(authorization.supervision().clone())
        .with_projections(identity.supervision().clone())
        .with_projections(library.supervision().clone())
        .with_projections(library_tasks.supervision().clone())
        .with_projections(issuance.supervision().clone())
        .with_projections(event_publishing.stream.supervision().clone())
        .with_projections(event_publishing.context.supervision().clone())
        .with_projections(event_publishing.workers.supervision().clone());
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
            authorization_state: Some(Arc::new(AuthorizationState::new(authorization))),
            issuance_state: Some(Arc::new(IssuanceState::new(issuance))),
            holder_state: Some(holder_state),
            verification_state: Some(Arc::new(VerificationState::new(verification))),
            events_state: Some(Arc::new(
                agent_api_http::v0::events::EventsState::from(Arc::clone(&event_publishing.stream))
                    .with_event_publishing(event_publishing.context),
            )),
            kms_state: key_management.map(|key_management| Arc::new(KmsState::new(key_management))),
            key_source: kms_keys,
        },
        integration_events: event_publishing.stream,
        publisher_workers: Arc::new(event_publishing.workers),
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
        integration_events,
        publisher_workers,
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
        // Keeps the tasks of the library and identity contexts, the integration event stream and the workers of the event
        // publishers running as long as the router serves.
        .layer(axum::Extension(library_tasks))
        .layer(axum::Extension(identity_tasks))
        .layer(axum::Extension(integration_events))
        .layer(axum::Extension(publisher_workers))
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
