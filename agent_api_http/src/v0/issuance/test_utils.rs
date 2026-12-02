//! The issuance context as the tests of the routes run it: on a database of each test's own, reading the templates of
//! the library context the test starts after it ([`crate::v0::issuance::credentials::tests::setup_library_state`]),
//! which runs the reaction of issuance to its template events, as the application does.

use crate::v0::issuance::IssuanceState;
use agent_shared::handlers::QueryHandlerError;
use architecturekit::eventsourcingdb::request_options::ReadEventsOptions;
use async_trait::async_trait;
use bc_issuance::access::Access;
use bc_issuance::facade::{Issuance, Settings};
use bc_issuance::services::Services;
use bc_issuance::signing::InstanceSigner;
use bc_issuance::templates::{NoOpReissuancePolicy, SignOnRedemption, Templates};
use bc_issuance::test_database::Database;
use bc_library::views::Template;
use futures::TryStreamExt as _;
use shared_kernel::authorization::Caller;
use std::sync::{Arc, OnceLock};

/// The templates of the library context a test starts after the issuance context; none before. The issuance context
/// holds them as long as it runs, and with them the databases of the test, which stop when the last of their handles
/// is dropped: a router of the test keeps them running.
#[derive(Default)]
pub(crate) struct LateTemplates {
    templates: OnceLock<Arc<dyn Templates>>,
    databases: std::sync::Mutex<Vec<Arc<Database>>>,
}

impl LateTemplates {
    pub(crate) fn set(&self, templates: Arc<dyn Templates>) {
        assert!(
            self.templates.set(templates).is_ok(),
            "the templates of a test are set once"
        );
    }

    /// Keeps `database` running as long as the issuance context.
    pub(crate) fn keep(&self, database: Arc<Database>) {
        self.databases.lock().unwrap().push(database);
    }
}

#[async_trait]
impl Templates for LateTemplates {
    async fn template(&self, caller: Caller, template_id: &str) -> Result<Option<Template>, QueryHandlerError> {
        match self.templates.get() {
            Some(templates) => templates.template(caller, template_id).await,
            None => Ok(None),
        }
    }
}

/// The issuance context of a test, on a database of its own, which stops when the test drops it. It derefs to the
/// state the routes serve.
pub(crate) struct TestIssuance {
    pub(crate) state: Arc<IssuanceState>,
    pub(crate) templates: Arc<LateTemplates>,
    pub(crate) database: Arc<Database>,
}

impl std::ops::Deref for TestIssuance {
    type Target = Arc<IssuanceState>;

    fn deref(&self) -> &Self::Target {
        &self.state
    }
}

impl TestIssuance {
    /// The routes with `authorization_checker` for the management routes.
    pub(crate) fn with_checker(
        mut self,
        authorization_checker: Arc<dyn shared_kernel::authorization::AuthorizationChecker>,
    ) -> Self {
        self.state = Arc::new(IssuanceState {
            issuance: Arc::clone(&self.state.issuance),
            authorization_checker,
        });
        self
    }

    /// The facade.
    pub(crate) fn issuance(&self) -> &Arc<Issuance> {
        &self.state.issuance
    }
}

/// The settings of the issuance context in the tests of the routes: the machine's clock, IDs and randomness, the test
/// subject of the secret manager as the instance, the templates the test starts later, signing on redemption, and
/// every reissuance allowed.
pub(crate) async fn settings(templates: Arc<LateTemplates>) -> Settings {
    let subject = Arc::new(agent_secret_manager::subject::Subject::test_subject().await);
    Settings {
        services: Services::system(),
        status_list_signer: Arc::new(InstanceSigner::new(Arc::clone(&subject))),
        issuer: subject,
        templates,
        signing_at_creation: Arc::new(SignOnRedemption),
        reissuance_policy: Arc::new(NoOpReissuancePolicy),
    }
}

/// The issuance context with [`settings`].
pub(crate) async fn issuance_state() -> TestIssuance {
    issuance_state_with(|_| {}).await
}

/// The issuance context with [`settings`], changed by `change`.
pub(crate) async fn issuance_state_with(change: impl FnOnce(&mut Settings)) -> TestIssuance {
    let database = Arc::new(Database::start().await);
    let templates = Arc::new(LateTemplates::default());
    templates.keep(Arc::clone(&database));
    let mut settings = settings(Arc::clone(&templates)).await;
    change(&mut settings);
    let issuance = Issuance::start(database.client(), "https://unicore.test", settings)
        .await
        .unwrap();
    TestIssuance {
        state: Arc::new(IssuanceState::new(Arc::new(issuance))),
        templates,
        database,
    }
}

/// The start of the application: initializes the server config, which the metadata routes read.
pub(crate) async fn initialize(issuance: &TestIssuance) {
    issuance
        .issuance()
        .prepare_server_config(&Access::internal())
        .await
        .unwrap();
}

/// A fresh nonce for a key proof, from the nonce endpoint's use case: each credential request redeems its own.
pub(crate) async fn generate_nonce(issuance: &TestIssuance) -> String {
    issuance.issuance().generate_nonce(&Access::public()).await.unwrap()
}

/// The claims of a credential signed by the instance without the values that differ from one issuance to the next: the
/// times, the IDs of the credential and its status list entry.
pub(crate) fn stable_claims(mut claims: serde_json::Value) -> serde_json::Value {
    for pointer in ["/iat", "/nbf", "/jti", "/vc/id", "/vc/issuanceDate", "/vc/validFrom"] {
        if let Some(value) = claims.pointer_mut(pointer) {
            *value = serde_json::json!("<varies>");
        }
    }
    for pointer in ["/vc/credentialStatus", "/status"] {
        if let Some(value) = claims.pointer_mut(pointer) {
            *value = serde_json::json!("<status list entry>");
        }
    }
    claims
}

/// The number of indices the instance has taken into use on its status lists.
pub(crate) async fn indices_added(issuance: &TestIssuance) -> usize {
    let events: Vec<_> = issuance
        .database
        .client()
        .read_events(
            "/issuance/status-list",
            Some(ReadEventsOptions {
                recursive: true,
                ..Default::default()
            }),
        )
        .await
        .unwrap()
        .try_collect()
        .await
        .unwrap();
    events
        .iter()
        .filter(|event| event.ty() == "com.impierce.unicore.issuance.status-list.index-added")
        .count()
}

/// Publishes the integration events of the offers of `issuance` to `event_bus`, as the bridge of the application does,
/// from the first event on, until the test drops the returned token.
pub(crate) fn bridge_offer_events(
    issuance: &TestIssuance,
    event_bus: shared_kernel::event_bus::EventBusHandle,
) -> architecturekit::CancellationToken {
    use architecturekit::{Envelope, Projection};
    use bc_issuance::integration_events::IntegrationEvents;
    use bc_issuance::offer::OfferEvent;

    struct Bridge {
        event_bus: shared_kernel::event_bus::EventBusHandle,
        numbering: std::sync::Mutex<IntegrationEvents>,
    }

    impl Projection for Bridge {
        type Event = OfferEvent;
        type Error = std::convert::Infallible;

        async fn apply(&self, event: Envelope<OfferEvent>) -> Result<(), std::convert::Infallible> {
            let cloud_event = self
                .numbering
                .lock()
                .unwrap()
                .next(event.subject.as_str(), &event.data, event.time);
            if let Some(cloud_event) = cloud_event {
                self.event_bus.publish(cloud_event);
            }
            Ok(())
        }
    }

    let token = issuance.issuance().child_token();
    let _run = issuance.issuance().start_projection_of(
        bc_issuance::subjects::Aggregate::Offer,
        Arc::new(Bridge {
            event_bus,
            numbering: std::sync::Mutex::default(),
        }),
        "test-offer-bridge",
        token.clone(),
    );
    token
}
