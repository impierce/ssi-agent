//! The credential configurations of the issuer follow the events of templates, fed to the reaction of issuance as
//! the library context writes them (`TemplateReaction`), each event decided on the template as its events say after it.

use agent_issuance::application::template_reaction::TemplateReaction;
use agent_issuance::issuance_state;
use agent_issuance::server_config::command::ServerConfigCommand;
use agent_issuance::server_config::views::ServerConfigView;
use agent_issuance::services::IssuanceServices;
use agent_issuance::state::{IssuanceState, SERVER_CONFIG_ID};
use agent_secret_manager::service::Service;
use agent_shared::config::Authorization;
use agent_shared::handlers::{public_command_handler as command_handler, public_query_handler as query_handler};
use agent_store::in_memory::InMemory;
use architecturekit::testing::{project, StoredEvent as TestEvent};
use architecturekit::{Envelope, Revision, Subject};
use bc_library::origin::TemplateOrigin;
use bc_library::subjects::TEMPLATES;
use bc_library::template::{
    DisplayUpdated, SchemaPropertiesAttributesUpdated, SchemaUpdated, StatusUpdated, TemplateCreated, TemplateDeleted,
    TemplateEvent, TitleUpdated,
};
use bc_library::values::{
    DataModel, Display, Expiration, FormFieldType, HolderType, Logo, PropertyAttribute, Status, Visibility,
};
use eventsourcingdb::Progress;
use std::collections::HashMap;
use std::sync::Arc;

/// The reaction of issuance, fed one event after the other, as if the library context had just written them.
struct Templates {
    issuance: Arc<IssuanceState>,
    reaction: TemplateReaction,
    next: u32,
}

impl Templates {
    async fn new(start: Option<Revision>) -> (Self, Progress) {
        let bus = shared_kernel::event_bus::EventBusHandle::default();
        let issuance = Arc::new(issuance_state(&InMemory, IssuanceServices::default().await, &bus).await);
        let reaction = TemplateReaction::new(issuance.clone(), start);
        reaction.begin().await;
        let processed = reaction.progress();
        (
            Self {
                issuance,
                reaction,
                next: 0,
            },
            processed,
        )
    }

    async fn feed(&mut self, template_id: &str, event: TemplateEvent) {
        let envelope = Envelope::new(TEMPLATES.build(&[template_id]), self.next, event);
        self.next += 1;
        self.reaction.handle(envelope).await;
    }

    async fn server_config(&self) -> Option<ServerConfigView> {
        query_handler(SERVER_CONFIG_ID, &self.issuance.query.server_config)
            .await
            .unwrap()
    }

    async fn advertises(&self, template_id: &str) -> bool {
        self.server_config()
            .await
            .is_some_and(|server_config| server_config.credential_configurations.contains_key(template_id))
    }

    async fn display(
        &self,
        template_id: &str,
    ) -> oid4vci::credential_issuer::credential_configurations_supported::CredentialConfigurationsSupportedDisplay {
        let server_config = self.server_config().await.unwrap();
        let (_, configuration, _) = server_config.credential_configurations.get(template_id).unwrap();
        configuration
            .credential_metadata
            .as_ref()
            .unwrap()
            .display
            .as_ref()
            .unwrap()
            .first()
            .unwrap()
            .clone()
    }

    /// Drops `template_id` from the server config view, as a view write that lost against a concurrent one.
    async fn lose_view_write(&self, template_id: &str) {
        let (mut view, context) = self
            .issuance
            .query
            .server_config
            .load_with_context(SERVER_CONFIG_ID)
            .await
            .unwrap()
            .unwrap();
        view.credential_configurations.remove(template_id);
        self.issuance
            .query
            .server_config
            .update_view(view, context)
            .await
            .unwrap();
    }
}

fn created(template_id: &str, title: &str, display: Option<Display>, status: Status) -> TemplateEvent {
    TemplateEvent::Created(TemplateCreated {
        template_id: template_id.to_string(),
        source_template_id: None,
        title: title.to_string(),
        display: Box::new(display),
        data_model: DataModel::W3CVcDataModelV2_0,
        holder_type: HolderType::Individual,
        tags: None,
        status,
        visibility: Visibility::Private,
        credential_expiration: Expiration::Never,
        description: None,
        r#type: vec!["VerifiableCredential".to_string()],
        schema: Box::new(None),
        schema_properties_attributes: None,
        holder_authorization: Authorization::default(),
        origin: None,
    })
}

fn with_schema(event: TemplateEvent, schema: serde_json::Value) -> TemplateEvent {
    let TemplateEvent::Created(mut created) = event else {
        unreachable!()
    };
    created.schema = Box::new(Some(schema));
    TemplateEvent::Created(created)
}

fn status_updated(template_id: &str, status: Status) -> TemplateEvent {
    TemplateEvent::StatusUpdated(StatusUpdated {
        template_id: template_id.to_string(),
        status,
    })
}

fn title_updated(template_id: &str, title: &str) -> TemplateEvent {
    TemplateEvent::TitleUpdated(TitleUpdated {
        template_id: template_id.to_string(),
        title: title.to_string(),
    })
}

fn display_updated(template_id: &str, display: Display) -> TemplateEvent {
    TemplateEvent::DisplayUpdated(DisplayUpdated {
        template_id: template_id.to_string(),
        display,
    })
}

fn named(name: &str) -> Option<Display> {
    Some(Display {
        name: name.to_string(),
        logo: None,
    })
}

#[tokio::test]
async fn test_template_created_registers_credential_configuration() {
    let (mut templates, _) = Templates::new(None).await;
    templates
        .feed(
            "my-template",
            created("my-template", "My Credential", None, Status::Published),
        )
        .await;
    assert!(templates.advertises("my-template").await);
}

#[tokio::test]
async fn test_template_created_with_an_origin_registers_credential_configuration() {
    let (mut templates, _) = Templates::new(None).await;
    let TemplateEvent::Created(mut event) =
        created("imported-template", "Imported Credential", None, Status::Published)
    else {
        unreachable!()
    };
    event.origin = Some(Box::new(TemplateOrigin {
        publisher_uri: "https://issuer.example".to_string(),
        source_template_id: "0b7c".to_string(),
        digest: format!("sha256-{}", "a".repeat(64)),
        check_for_updates: true,
    }));
    templates.feed("imported-template", TemplateEvent::Created(event)).await;
    assert!(templates.advertises("imported-template").await);
}

#[tokio::test]
async fn test_unchanged_credential_configuration_repairs_a_server_config_view_that_lacks_it() {
    let (mut templates, _) = Templates::new(None).await;
    let template_id = "my-template";
    templates
        .feed(
            template_id,
            created(template_id, "My Credential", None, Status::Published),
        )
        .await;
    templates.lose_view_write(template_id).await;

    templates
        .feed(
            template_id,
            created(template_id, "My Credential", None, Status::Published),
        )
        .await;
    assert!(templates.advertises(template_id).await);
}

#[tokio::test]
async fn test_unchanged_credential_configuration_repairs_metadata_replaced_by_a_late_initialization() {
    let (mut templates, _) = Templates::new(None).await;
    let template_id = "my-template";
    templates
        .feed(
            template_id,
            created(template_id, "My Credential", None, Status::Published),
        )
        .await;

    // A second instance starting on the same fresh event store initializes after the publish: the
    // metadata no longer advertises the configuration, while the configurations still hold it.
    let server_config = templates.server_config().await.unwrap();
    let mut credential_issuer_metadata = server_config.credential_issuer_metadata.clone();
    credential_issuer_metadata.credential_configurations_supported.clear();
    command_handler(
        SERVER_CONFIG_ID,
        &templates.issuance.command.server_config,
        ServerConfigCommand::InitializeServerMetadata {
            authorization_server_metadata: Box::new(server_config.authorization_server_metadata.clone()),
            credential_issuer_metadata: Box::new(credential_issuer_metadata),
            cryptographic_binding_methods_supported: server_config.cryptographic_binding_methods_supported.clone(),
            signing_algorithms_supported: server_config.signing_algorithms_supported.clone(),
        },
    )
    .await
    .unwrap();
    let server_config = templates.server_config().await.unwrap();
    assert!(server_config.credential_configurations.contains_key(template_id));
    assert!(!server_config.advertises_credential_configurations());

    templates
        .feed(template_id, title_updated(template_id, "My Credential"))
        .await;
    let server_config = templates.server_config().await.unwrap();
    assert!(server_config
        .credential_issuer_metadata
        .credential_configurations_supported
        .contains_key(template_id));
    assert!(server_config.advertises_credential_configurations());
}

#[tokio::test]
async fn test_archiving_removes_a_credential_configuration_that_the_server_config_view_lacks() {
    let (mut templates, _) = Templates::new(None).await;
    let template_id = "archived-right-after-publish";
    templates
        .feed(
            template_id,
            created(template_id, "My Credential", None, Status::Published),
        )
        .await;
    // The view write of the publish has not landed yet when the archive is handled.
    templates.lose_view_write(template_id).await;
    templates
        .feed(template_id, status_updated(template_id, Status::Archived))
        .await;
    // Every server config event carries all credential configurations of the aggregate.
    templates
        .feed(
            "other-template",
            created("other-template", "My Credential", None, Status::Published),
        )
        .await;

    let server_config = templates.server_config().await.unwrap();
    assert!(server_config.credential_configurations.contains_key("other-template"));
    assert!(!server_config.credential_configurations.contains_key(template_id));
}

#[tokio::test]
async fn test_template_created_with_v2_data_model_uses_vc_sd_jwt_format() {
    let (mut templates, _) = Templates::new(None).await;
    templates
        .feed(
            "v2-template",
            created("v2-template", "My Credential", None, Status::Published),
        )
        .await;
    let server_config = templates.server_config().await.unwrap();
    let (_, configuration, _) = server_config.credential_configurations.get("v2-template").unwrap();
    assert!(matches!(
        &configuration.credential_format,
        oid4vci::credential_format_profiles::CredentialFormats::VcSdJwt(_)
    ));
}

#[tokio::test]
async fn test_template_created_in_another_status_than_published_skips_registration() {
    for status in [Status::Draft, Status::Archived, Status::Deleted] {
        let (mut templates, _) = Templates::new(None).await;
        templates
            .feed("template", created("template", "Credential", None, status.clone()))
            .await;
        assert!(!templates.advertises("template").await, "{status:?}");
    }
}

#[tokio::test]
async fn test_display_updated_reflects_in_credential_configuration() {
    let (mut templates, _) = Templates::new(None).await;
    let template_id = "display-update-template";
    templates
        .feed(
            template_id,
            created(
                template_id,
                "Display Update Test",
                named("Original Display"),
                Status::Published,
            ),
        )
        .await;
    templates
        .feed(
            template_id,
            display_updated(template_id, named("Updated Display").unwrap()),
        )
        .await;
    assert_eq!(templates.display(template_id).await.name, "Updated Display");
}

#[tokio::test]
async fn test_title_updated_while_in_draft_skips_sync() {
    let (mut templates, _) = Templates::new(None).await;
    let template_id = "draft-title-template";
    templates
        .feed(template_id, created(template_id, "Draft Title", None, Status::Draft))
        .await;
    templates
        .feed(template_id, title_updated(template_id, "New Draft Title"))
        .await;
    assert!(!templates.advertises(template_id).await);
}

#[tokio::test]
async fn test_title_updated_refreshes_credential_configuration() {
    let (mut templates, _) = Templates::new(None).await;
    let template_id = "title-update-template";
    templates
        .feed(
            template_id,
            created(template_id, "Original Title", None, Status::Published),
        )
        .await;
    templates
        .feed(template_id, title_updated(template_id, "Updated Title"))
        .await;
    assert_eq!(templates.display(template_id).await.name, "Updated Title");
}

#[tokio::test]
async fn test_template_deleted_removes_credential_configuration() {
    let (mut templates, _) = Templates::new(None).await;
    let template_id = "deleted-template";
    templates
        .feed(
            template_id,
            created(template_id, "My Credential", None, Status::Published),
        )
        .await;
    assert!(templates.advertises(template_id).await);
    templates
        .feed(
            template_id,
            TemplateEvent::Deleted(TemplateDeleted {
                template_id: template_id.to_string(),
            }),
        )
        .await;
    assert!(!templates.advertises(template_id).await);
}

#[tokio::test]
async fn test_status_updated_to_published_creates_credential_configuration() {
    let (mut templates, _) = Templates::new(None).await;
    let template_id = "draft-then-published";
    templates
        .feed(template_id, created(template_id, "My Credential", None, Status::Draft))
        .await;
    assert!(!templates.advertises(template_id).await);
    templates
        .feed(template_id, status_updated(template_id, Status::Published))
        .await;
    assert!(templates.advertises(template_id).await);
}

#[tokio::test]
async fn test_status_updated_to_deleted_or_archived_removes_credential_configuration() {
    for status in [Status::Deleted, Status::Archived] {
        let (mut templates, _) = Templates::new(None).await;
        let template_id = "temp";
        templates
            .feed(template_id, created(template_id, "Temp", None, Status::Published))
            .await;
        assert!(templates.advertises(template_id).await);
        templates
            .feed(template_id, status_updated(template_id, status.clone()))
            .await;
        assert!(!templates.advertises(template_id).await, "{status:?}");
    }
}

#[tokio::test]
async fn test_schema_updated_refreshes_credential_configuration() {
    let (mut templates, _) = Templates::new(None).await;
    let template_id = "schema-update-template";
    templates
        .feed(
            template_id,
            created(template_id, "Schema Update Test", None, Status::Published),
        )
        .await;
    templates
        .feed(
            template_id,
            TemplateEvent::SchemaUpdated(SchemaUpdated {
                template_id: template_id.to_string(),
                schema: serde_json::json!({
                    "type": "object",
                    "properties": { "name": { "type": "string" } }
                }),
            }),
        )
        .await;
    let server_config = templates.server_config().await.unwrap();
    let (_, configuration, _) = server_config.credential_configurations.get(template_id).unwrap();
    let claim_count = configuration
        .credential_metadata
        .as_ref()
        .and_then(|metadata| metadata.claims.as_ref())
        .map(Vec::len)
        .unwrap_or_default();
    assert_eq!(claim_count, 1);
}

/// A `country` attribute gives a claim the `country` format, so setting or removing one refreshes the credential
/// configuration.
#[tokio::test]
async fn test_schema_properties_attributes_updated_refreshes_credential_configuration() {
    let (mut templates, _) = Templates::new(None).await;
    let template_id = "schema-attributes-update-template";
    let schema = serde_json::json!({ "type": "object", "properties": { "name": { "type": "string" } } });
    templates
        .feed(
            template_id,
            with_schema(
                created(template_id, "Schema Attributes Update Test", None, Status::Published),
                schema,
            ),
        )
        .await;
    assert!(templates.advertises(template_id).await);

    let mut name_display = async |attributes: HashMap<String, PropertyAttribute>| {
        templates
            .feed(
                template_id,
                TemplateEvent::SchemaPropertiesAttributesUpdated(SchemaPropertiesAttributesUpdated {
                    template_id: template_id.to_string(),
                    schema_properties_attributes: attributes,
                }),
            )
            .await;
        let server_config = templates.server_config().await.unwrap();
        let claims = server_config.credential_configurations[template_id]
            .1
            .credential_metadata
            .as_ref()
            .and_then(|metadata| metadata.claims.clone())
            .unwrap();
        serde_json::json!(claims[0].display)
    };

    let country = PropertyAttribute {
        r#type: Some(FormFieldType::Country),
        ..PropertyAttribute::new(true, false)
    };
    assert_eq!(
        name_display(HashMap::from([("/name".to_string(), country)])).await,
        serde_json::json!([{ "format": "country" }])
    );
    assert_eq!(
        name_display(HashMap::from([(
            "/name".to_string(),
            PropertyAttribute::new(true, false)
        )]))
        .await,
        serde_json::json!([])
    );
}

/// At start the configuration of every published template is derived again: one that is missing or was derived
/// differently is replaced, a draft gets none, and a second start changes nothing. The events up to the start were
/// reacted to before; they are folded, not reacted to again.
#[tokio::test]
async fn test_resync_derives_configurations_of_published_templates() {
    let schema = serde_json::json!({
        "type": "object",
        "properties": { "name": { "type": "string" } },
        "required": ["name"]
    });
    // The events up to the start: their configurations were derived by an earlier version, or lost.
    let (mut templates, processed) = Templates::new(Some(Revision::from(1))).await;
    templates
        .feed(
            "published-template",
            with_schema(
                created("published-template", "Resync Test", None, Status::Published),
                schema.clone(),
            ),
        )
        .await;
    assert!(!templates.advertises("published-template").await);
    assert_eq!(processed.current(), None);
    templates
        .feed(
            "draft-template",
            with_schema(
                created("draft-template", "Resync Test", None, Status::Draft),
                schema.clone(),
            ),
        )
        .await;
    assert_eq!(processed.current(), Some(Revision::from(1)));

    let derived = templates.server_config().await.unwrap().credential_configurations;
    let (_, published, _) = derived
        .get("published-template")
        .expect("published template is advertised");
    let claim = published
        .credential_metadata
        .as_ref()
        .and_then(|metadata| metadata.claims.as_ref())
        .and_then(|claims| claims.first())
        .expect("claim should be present");
    assert!(claim.mandatory);
    assert!(!derived.contains_key("draft-template"));

    // A later start on the same issuer: nothing changes, and no command of the server config is sent, neither for the
    // events up to the start nor by the resync.
    let commands = Arc::new(CountingCommands::default());
    let mut counted = (*templates.issuance).clone();
    counted.authorization_checker = commands.clone();
    let again = TemplateReaction::new(Arc::new(counted), Some(Revision::from(1)));
    for (index, (template_id, event)) in [
        (
            "published-template",
            with_schema(
                created("published-template", "Resync Test", None, Status::Published),
                schema.clone(),
            ),
        ),
        (
            "draft-template",
            with_schema(
                created("draft-template", "Resync Test", None, Status::Draft),
                schema.clone(),
            ),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        again
            .handle(Envelope::new(
                TEMPLATES.build(&[template_id]),
                u32::try_from(index).unwrap(),
                event,
            ))
            .await;
    }
    assert_eq!(
        templates.server_config().await.unwrap().credential_configurations,
        derived
    );
    assert_eq!(commands.count(), 0);
    // An event after the start is reacted to, with a command.
    again
        .handle(Envelope::new(
            TEMPLATES.build(&["draft-template"]),
            2u32,
            status_updated("draft-template", Status::Published),
        ))
        .await;
    assert_eq!(commands.count(), 1);
}

/// Counts the commands an issuance state sends, by the authorization each asks for, and allows all of them.
#[derive(Default)]
struct CountingCommands(std::sync::atomic::AtomicUsize);

impl CountingCommands {
    fn count(&self) -> usize {
        self.0.load(std::sync::atomic::Ordering::SeqCst)
    }
}

#[async_trait::async_trait]
impl shared_kernel::authorization::AuthorizationChecker for CountingCommands {
    async fn is_authorized(
        &self,
        request: &shared_kernel::authorization::AuthorizationRequest,
    ) -> Result<(), shared_kernel::authorization::AuthorizationError> {
        if matches!(
            request.operation,
            shared_kernel::authorization::AuthorizationOperation::Command { .. }
        ) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        Ok(())
    }
}

/// Puts a configuration under `credential_configuration_id` into the server config, as a template of an earlier start
/// derived it (`provisioned: false`), or as the deployment provisioned it.
async fn configure(issuance: &IssuanceState, credential_configuration_id: &str, provisioned: bool) {
    let credential_configuration = serde_json::from_value(serde_json::json!({
        "credential_configuration_id": credential_configuration_id,
        "format": "jwt_vc_json",
        "type": ["VerifiableCredential"],
        "display": [{ "name": credential_configuration_id }]
    }))
    .unwrap();
    command_handler(
        SERVER_CONFIG_ID,
        &issuance.command.server_config,
        ServerConfigCommand::UpdateCredentialConfiguration {
            credential_configuration,
            provisioned,
        },
    )
    .await
    .unwrap();
}

/// At start, the configurations converge to the published templates: the configuration of a template archived or
/// deleted before the start, whose events were folded but whose removal was lost, is removed. A provisioned one is
/// kept, also under the ID of a template, and so is one whose ID is no template, which the server config cannot tell
/// from one created otherwise.
#[tokio::test]
async fn test_resync_removes_configurations_of_templates_that_are_not_published() {
    let (mut templates, processed) = Templates::new(Some(Revision::from(4))).await;
    for (credential_configuration_id, provisioned) in [
        ("archived", false),
        ("deleted", false),
        ("draft", false),
        ("provisioned-draft", true),
        ("of-no-template", false),
    ] {
        configure(&templates.issuance, credential_configuration_id, provisioned).await;
    }

    templates
        .feed("archived", created("archived", "Archived", None, Status::Published))
        .await;
    templates
        .feed("archived", status_updated("archived", Status::Archived))
        .await;
    templates
        .feed("deleted", created("deleted", "Deleted", None, Status::Published))
        .await;
    templates
        .feed("draft", created("draft", "Draft", None, Status::Draft))
        .await;
    assert!(
        templates.advertises("archived").await,
        "events up to the start are folded only"
    );
    templates
        .feed(
            "deleted",
            TemplateEvent::Deleted(TemplateDeleted {
                template_id: "deleted".to_string(),
            }),
        )
        .await;
    assert_eq!(processed.current(), Some(Revision::from(4)));

    assert!(!templates.advertises("archived").await);
    assert!(!templates.advertises("deleted").await);
    assert!(!templates.advertises("draft").await);
    assert!(templates.advertises("of-no-template").await);

    // A provisioned configuration under the ID of a template that is not published stays.
    let again = TemplateReaction::new(templates.issuance.clone(), Some(Revision::from(0)));
    again
        .handle(Envelope::new(
            TEMPLATES.build(&["provisioned-draft"]),
            0u32,
            created("provisioned-draft", "Provisioned", None, Status::Draft),
        ))
        .await;
    assert!(templates.advertises("provisioned-draft").await);
}

/// Events after the start are reacted to, each once, and the progress shows the last of them.
#[tokio::test]
async fn test_events_after_the_start_are_reacted_to() {
    let (mut templates, processed) = Templates::new(Some(Revision::from(0))).await;
    templates
        .feed("draft", created("draft", "Draft", None, Status::Draft))
        .await;
    assert_eq!(processed.current(), Some(Revision::from(0)));
    templates
        .feed("draft", status_updated("draft", Status::Published))
        .await;
    assert!(templates.advertises("draft").await);
    assert_eq!(processed.current(), Some(Revision::from(1)));
}

#[tokio::test]
async fn test_logo_first_draft_then_title_then_publish_uses_title_as_display_name() {
    let (mut templates, _) = Templates::new(None).await;
    let template_id = "logo-first";
    let logo = Logo {
        uri: "https://example.com/logo.png".to_string(),
        alt_text: None,
    };
    // 1. Uploading the logo creates a Draft template with an as-yet-unknown display name.
    templates
        .feed(
            template_id,
            created(
                template_id,
                "Placeholder",
                Some(Display {
                    name: String::new(),
                    logo: Some(logo),
                }),
                Status::Draft,
            ),
        )
        .await;
    // 2. The user enters the actual title. `display.name` is left untouched by the UI.
    templates
        .feed(template_id, title_updated(template_id, "Cooking Course 101"))
        .await;
    // 3. Publishing registers the credential configuration in the issuer metadata.
    templates
        .feed(template_id, status_updated(template_id, Status::Published))
        .await;

    let display = templates.display(template_id).await;
    assert_eq!(display.name, "Cooking Course 101");
    assert_eq!(
        display.logo.map(|logo| logo.uri.to_string()),
        Some("https://example.com/logo.png".to_string())
    );
}

/// `display-updated` with an empty name does not bake the title into the stored display: a later title-only edit
/// keeps flowing into the issuer metadata.
#[tokio::test]
async fn test_display_update_with_empty_name_then_title_update_uses_new_title() {
    let (mut templates, _) = Templates::new(None).await;
    let template_id = "empty-display-name";
    // 1. A published template titled `Diploma`, without an explicit display name.
    templates
        .feed(template_id, created(template_id, "Diploma", None, Status::Published))
        .await;
    // 2. Uploading a logo submits a display without a name.
    templates
        .feed(
            template_id,
            display_updated(
                template_id,
                Display {
                    name: String::new(),
                    logo: Some(Logo {
                        uri: "https://example.com/logo.png".to_string(),
                        alt_text: None,
                    }),
                },
            ),
        )
        .await;
    // 3. Renaming the template reaches the issuer metadata.
    templates
        .feed(template_id, title_updated(template_id, "Bachelor Diploma"))
        .await;

    let display = templates.display(template_id).await;
    assert_eq!(display.name, "Bachelor Diploma");
    assert_eq!(
        display.logo.map(|logo| logo.uri.to_string()),
        Some("https://example.com/logo.png".to_string())
    );
}

/// Applies one stored event to the reaction, as its run does.
trait ProjectOne {
    async fn project(&self, event: TestEvent) -> Result<(), architecturekit::ProjectionError>;
}

impl ProjectOne for TemplateReaction {
    async fn project(&self, event: TestEvent) -> Result<(), architecturekit::ProjectionError> {
        project(self, [event]).await
    }
}

/// A stored event of `event_type` with `data`, as the projection of the reaction reads it.
fn stored(id: u32, subject: &str, event_type: &str, data: serde_json::Value) -> TestEvent {
    TestEvent::raw(Subject::new(subject), id, event_type, data)
}

/// An event at the start that the reaction does not know, or on a subject that names no template, still resyncs and
/// moves the progress on, so that nobody waits for it.
#[tokio::test]
async fn test_events_the_reaction_skips_move_its_progress_on() {
    let bus = shared_kernel::event_bus::EventBusHandle::default();
    let issuance = Arc::new(issuance_state(&InMemory, IssuanceServices::default().await, &bus).await);
    configure(&issuance, "archived", false).await;
    let reaction = TemplateReaction::new(issuance.clone(), Some(Revision::from(1)));
    reaction.begin().await;
    let progress = reaction.progress();

    reaction
        .handle(Envelope::new(
            TEMPLATES.build(&["archived"]),
            0u32,
            created("archived", "Archived", None, Status::Archived),
        ))
        .await;
    assert_eq!(progress.current(), None);
    reaction
        .project(stored(
            1,
            "/library/template/archived",
            "com.impierce.unicore.library.template.renamed-in-a-later-version",
            serde_json::json!({}),
        ))
        .await
        .unwrap();
    assert_eq!(progress.current(), Some(Revision::from(1)));
    let server_config = query_handler(SERVER_CONFIG_ID, &issuance.query.server_config)
        .await
        .unwrap()
        .unwrap();
    assert!(!server_config.credential_configurations.contains_key("archived"));

    reaction
        .project(stored(
            2,
            "/library/template",
            "com.impierce.unicore.library.template.renamed-in-a-later-version",
            serde_json::json!({}),
        ))
        .await
        .unwrap();
    assert_eq!(progress.current(), Some(Revision::from(2)));
}

/// A stored template event whose data does not match its type ends the run of the reaction: the error is permanent,
/// and the progress stays.
#[tokio::test]
async fn test_an_undecodable_template_event_ends_the_reaction() {
    use architecturekit::{Categorized as _, Category};

    let (templates, progress) = Templates::new(None).await;
    let error = templates
        .reaction
        .project(stored(
            0,
            "/library/template/broken",
            "com.impierce.unicore.library.template.title-updated",
            serde_json::json!({ "title": 42 }),
        ))
        .await
        .unwrap_err();
    assert_eq!(error.category(), Some(Category::Permanent));
    assert_eq!(progress.current(), None);
}
