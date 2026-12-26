//! The credential configurations of the issuer follow the events of templates, fed to the reaction of issuance as
//! the library context writes them (`TemplateReaction`), each event decided on the template as its events say after it,
//! against the server config on a real `EventSourcingDB`. Ported from `agent_issuance`
//! (`tests/credential_configuration_projection.rs`); `model/issuance/FINDINGS.md`, section 9, lists what changed.

use crate::access::Access;
use crate::eventsourcingdb_tests::{start, start_with, stored as stored_events, Hold};
use crate::facade::Issuance;
use crate::server_config::ServerConfig;
use crate::template_reaction::TemplateReaction;
use crate::test_database::Database;
use crate::test_utils::{fixed_services, ManualClock};
use agent_shared::config::Authorization;
use architecturekit::testing::{project, StoredEvent as TestEvent};
use architecturekit::{Envelope, Revision, Subject};
use bc_library::origin::TemplateOrigin;
use bc_library::subjects::TEMPLATES;
use bc_library::template::{
    DisplayUpdated, SchemaPropertiesAttributesUpdated, SchemaUpdated, SigningAlgorithmUpdated, StatusUpdated,
    TemplateCreated, TemplateDeleted, TemplateEvent, TitleUpdated,
};
use bc_library::values::{
    DataModel, Display, Expiration, FormFieldType, HolderType, Logo, PropertyAttribute, Status, Visibility,
};
use eventsourcingdb::Progress;
use identity_kit::jose::JwsAlgorithm;
use std::collections::HashMap;
use std::sync::Arc;

/// The reaction of issuance, fed one event after the other, as if the library context had just written them, on a
/// database of its own.
struct Templates {
    database: Database,
    issuance: Arc<Issuance>,
    reaction: TemplateReaction,
    next: u32,
}

impl Templates {
    async fn new(start_at: Option<Revision>) -> (Self, Progress) {
        let database = Database::start().await;
        let issuance = Arc::new(start(&database).await);
        let reaction = TemplateReaction::new(Arc::clone(&issuance), start_at);
        reaction.begin().await;
        let processed = reaction.progress();
        (
            Self {
                database,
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
        self.reaction.handle(envelope).await.unwrap();
    }

    async fn server_config(&self) -> ServerConfig {
        self.issuance.server_config().await.unwrap()
    }

    async fn advertises(&self, template_id: &str) -> bool {
        let server_config = self.server_config().await;
        let advertised = server_config
            .credential_issuer_metadata
            .credential_configurations_supported
            .contains_key(template_id);
        assert_eq!(
            advertised,
            server_config.credential_configurations.contains_key(template_id),
            "the metadata advertise every configuration"
        );
        advertised
    }

    async fn display(
        &self,
        template_id: &str,
    ) -> oid4vci::credential_issuer::credential_configurations_supported::CredentialConfigurationsSupportedDisplay {
        let server_config = self.server_config().await;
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

    /// How many events the server config has.
    async fn written(&self) -> usize {
        stored_events(&self.database).await.len()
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
        signing_algorithm: None,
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

fn named(name: &str) -> Display {
    Display {
        name: name.to_string(),
        logo: None,
    }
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

/// A template archived right after it was published loses its configuration; nothing a read model shows is read.
#[tokio::test]
async fn test_archiving_right_after_publishing_removes_the_credential_configuration() {
    let (mut templates, _) = Templates::new(None).await;
    let template_id = "archived-right-after-publish";
    templates
        .feed(
            template_id,
            created(template_id, "My Credential", None, Status::Published),
        )
        .await;
    templates
        .feed(template_id, status_updated(template_id, Status::Archived))
        .await;
    templates
        .feed(
            "other-template",
            created("other-template", "My Credential", None, Status::Published),
        )
        .await;

    let server_config = templates.server_config().await;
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
    let server_config = templates.server_config().await;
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
                Some(named("Original Display")),
                Status::Published,
            ),
        )
        .await;
    templates
        .feed(template_id, display_updated(template_id, named("Updated Display")))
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
    let server_config = templates.server_config().await;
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
        let server_config = templates.server_config().await;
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

    let derived = templates.server_config().await.credential_configurations;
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

    // A later start on the same issuer: nothing changes, and nothing is written, neither for the events up to the start
    // nor by the resync.
    let written = templates.written().await;
    let again = TemplateReaction::new(Arc::clone(&templates.issuance), Some(Revision::from(1)));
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
            .await
            .unwrap();
    }
    assert_eq!(templates.server_config().await.credential_configurations, derived);
    assert_eq!(templates.written().await, written);
    // An event after the start is reacted to, and writes.
    again
        .handle(Envelope::new(
            TEMPLATES.build(&["draft-template"]),
            2u32,
            status_updated("draft-template", Status::Published),
        ))
        .await
        .unwrap();
    assert_eq!(templates.written().await, written + 1);
}

/// The one algorithm the metadata advertise for the credentials of `template_id`.
async fn advertised_signing_algorithm(templates: &Templates, template_id: &str) -> serde_json::Value {
    serde_json::to_value(
        &templates
            .server_config()
            .await
            .credential_issuer_metadata
            .credential_configurations_supported[template_id]
            .credential_signing_alg_values_supported,
    )
    .unwrap()
}

#[tokio::test]
async fn test_signing_algorithm_updated_refreshes_the_advertised_algorithm() {
    let (mut templates, _) = Templates::new(None).await;
    let template_id = "diploma";
    templates
        .feed(template_id, created(template_id, "Diploma", None, Status::Published))
        .await;
    // The test configuration prefers EdDSA.
    assert_eq!(
        advertised_signing_algorithm(&templates, template_id).await,
        serde_json::json!(["EdDSA"])
    );

    for (signing_algorithm, advertised) in [
        (Some(JwsAlgorithm::MlDsa44), serde_json::json!(["ML-DSA-44"])),
        (None, serde_json::json!(["EdDSA"])),
    ] {
        templates
            .feed(
                template_id,
                TemplateEvent::SigningAlgorithmUpdated(SigningAlgorithmUpdated {
                    template_id: template_id.to_string(),
                    signing_algorithm,
                }),
            )
            .await;
        assert_eq!(advertised_signing_algorithm(&templates, template_id).await, advertised);
    }
}

/// `signing-algorithms-updated` leaves the credential signing algorithm of the configurations as it is, so the resync
/// at start is what makes them follow a changed preferred signing algorithm: a configuration that names an algorithm
/// preferred before is derived again.
#[tokio::test]
async fn test_resync_replaces_an_algorithm_preferred_before() {
    let (mut templates, _) = Templates::new(Some(Revision::from(0))).await;
    let template_id = "diploma";
    let configuration = serde_json::from_value(serde_json::json!({
        "credential_configuration_id": template_id,
        "format": "vc+sd-jwt",
        "type": ["VerifiableCredential"],
        "display": [{ "name": "Diploma" }],
        "signing_algorithm": "ES256"
    }))
    .unwrap();
    templates
        .issuance
        .update_credential_configuration(&Access::internal(), configuration, false)
        .await
        .unwrap();
    assert_eq!(
        advertised_signing_algorithm(&templates, template_id).await,
        serde_json::json!(["ES256"])
    );

    templates
        .feed(template_id, created(template_id, "Diploma", None, Status::Published))
        .await;

    assert_eq!(
        advertised_signing_algorithm(&templates, template_id).await,
        serde_json::json!(["EdDSA"])
    );
}

/// Puts a configuration under `credential_configuration_id` into the server config, as a template of an earlier start
/// derived it (`provisioned: false`), or as the deployment provisioned it.
async fn configure(issuance: &Issuance, credential_configuration_id: &str, provisioned: bool) {
    let credential_configuration = serde_json::from_value(serde_json::json!({
        "credential_configuration_id": credential_configuration_id,
        "format": "jwt_vc_json",
        "type": ["VerifiableCredential"],
        "display": [{ "name": credential_configuration_id }]
    }))
    .unwrap();
    issuance
        .update_credential_configuration(&Access::internal(), credential_configuration, provisioned)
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
    let again = TemplateReaction::new(Arc::clone(&templates.issuance), Some(Revision::from(0)));
    again
        .handle(Envelope::new(
            TEMPLATES.build(&["provisioned-draft"]),
            0u32,
            created("provisioned-draft", "Provisioned", None, Status::Draft),
        ))
        .await
        .unwrap();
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
    let database = Database::start().await;
    let issuance = Arc::new(start(&database).await);
    configure(&issuance, "archived", false).await;
    let reaction = TemplateReaction::new(Arc::clone(&issuance), Some(Revision::from(1)));
    reaction.begin().await;
    let progress = reaction.progress();

    reaction
        .handle(Envelope::new(
            TEMPLATES.build(&["archived"]),
            0u32,
            created("archived", "Archived", None, Status::Archived),
        ))
        .await
        .unwrap();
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
    let server_config = issuance.server_config().await.unwrap();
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

/// Two instances react at the same time, each to the publication of another template: both deciders read the server
/// config before either writes (held at the decision point), so the write of one conflicts. Its reaction fails with a
/// failure that may pass and does not show the event as handled; handling the event again, as the run of the reaction
/// does, changes the server config. `start` at the event makes the resync the change that conflicts.
#[tokio::test]
async fn test_a_reaction_whose_change_conflicts_fails_and_handles_the_event_again() {
    use architecturekit::{Categorized as _, Category};

    for start_at in [None, Some(Revision::from(0))] {
        let database = Database::start().await;
        let hold = Arc::new(Hold::new(2));
        let services = || {
            let mut services = fixed_services(&ManualClock::default());
            services.hold = Some(Arc::clone(&hold));
            services
        };
        let first = Arc::new(start_with(&database, services()).await);
        let second = Arc::new(start_with(&database, services()).await);
        let reactions = [
            TemplateReaction::new(Arc::clone(&first), start_at),
            TemplateReaction::new(second, start_at),
        ];
        let template_ids = ["first-template", "second-template"];
        let event = |index: usize| {
            Envelope::new(
                TEMPLATES.build(&[template_ids[index]]),
                0u32,
                created(template_ids[index], "My Credential", None, Status::Published),
            )
        };
        for reaction in &reactions {
            reaction.begin().await;
        }

        let (first_handled, second_handled) =
            tokio::join!(reactions[0].handle(event(0)), reactions[1].handle(event(1)));
        assert!(hold.all_came(), "both deciders read the server config");

        let handled = [first_handled, second_handled];
        let conflicted: Vec<usize> = (0..2).filter(|index| handled[*index].is_err()).collect();
        assert_eq!(conflicted.len(), 1, "one write conflicts ({start_at:?}): {handled:?}");
        let conflicted = conflicted[0];
        assert_eq!(
            handled[conflicted].as_ref().unwrap_err().category(),
            Some(Category::Transient)
        );
        assert_eq!(reactions[conflicted].progress().current(), None);
        assert_eq!(reactions[1 - conflicted].progress().current(), Some(Revision::from(0)));
        let advertised = first.server_config().await.unwrap().credential_configurations;
        assert!(advertised.contains_key(template_ids[1 - conflicted]));
        assert!(!advertised.contains_key(template_ids[conflicted]));

        reactions[conflicted].handle(event(conflicted)).await.unwrap();
        assert_eq!(reactions[conflicted].progress().current(), Some(Revision::from(0)));
        let advertised = first.server_config().await.unwrap().credential_configurations;
        assert!(advertised.contains_key(template_ids[0]) && advertised.contains_key(template_ids[1]));
    }
}

/// A command the decider refuses, here the update of a provisioned configuration under the ID of the template, is no
/// failure of the reaction: the event counts as handled, and the configuration stays.
#[tokio::test]
async fn test_a_refused_change_is_no_failure_of_the_reaction() {
    let (mut templates, progress) = Templates::new(None).await;
    configure(&templates.issuance, "provisioned", true).await;
    let written = templates.written().await;
    templates
        .feed(
            "provisioned",
            created("provisioned", "Provisioned", None, Status::Published),
        )
        .await;
    assert_eq!(progress.current(), Some(Revision::from(0)));
    assert_eq!(templates.written().await, written);
}

/// The run of the reaction applies an event again after a change of the server config that conflicted. The decider of
/// the reaction has read the server config and is held; another instance changes the server config; the decider goes
/// on and its write conflicts. The run reads again from the event, once, and the configuration of the template is
/// advertised.
#[tokio::test]
async fn test_the_run_of_the_reaction_applies_an_event_again_after_a_conflict() {
    use architecturekit::eventsourcingdb::event::EventCandidate;
    use architecturekit::{CancellationToken, ProjectionOptions, Revisioned as _, Store, Subjects};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    const SOURCE: &str = "https://unicore.test";
    let database = Database::start().await;
    let hold = Arc::new(Hold::new(2));
    let mut services = fixed_services(&ManualClock::default());
    services.hold = Some(Arc::clone(&hold));
    let issuance = Arc::new(start_with(&database, services).await);
    let other = start(&database).await;

    let TemplateEvent::Created(template) = created("my-template", "My Credential", None, Status::Published) else {
        unreachable!()
    };
    let written = database
        .client()
        .write_events(
            vec![EventCandidate::builder()
                .source(SOURCE.to_string())
                .subject("/library/template/my-template".to_string())
                .ty("com.impierce.unicore.library.template.created".to_string())
                .data(serde_json::to_value(&template).unwrap())
                .build()],
            vec![],
        )
        .await
        .unwrap();
    let event_id: Revision = written[0].id().parse().unwrap();

    let reaction = Arc::new(TemplateReaction::new(Arc::clone(&issuance), None));
    reaction.begin().await;
    let progress = reaction.progress();
    let reconnects = Arc::new(AtomicUsize::new(0));
    let store = Store::builder(database.client(), SOURCE)
        .reconnect_delays(Duration::from_millis(10), Duration::from_millis(10))
        .reconnect_observer({
            let reconnects = Arc::clone(&reconnects);
            move |_| {
                reconnects.fetch_add(1, Ordering::SeqCst);
            }
        })
        .build();
    let token = CancellationToken::new();
    let run = store.start_projection(
        Subjects::tree(TEMPLATES.root()),
        reaction,
        token.clone(),
        ProjectionOptions::named(crate::template_reaction::PROJECTION_NAME),
    );

    tokio::time::timeout(Duration::from_secs(10), async {
        while hold.left() > 1 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the decider of the reaction reads the server config");
    configure(&other, "of-no-template", false).await;
    hold.arrive().await;

    tokio::time::timeout(Duration::from_secs(10), progress.wait_for(event_id))
        .await
        .expect("the run applies the event again")
        .unwrap();
    assert_eq!(reconnects.load(Ordering::SeqCst), 1);
    let advertised = issuance.server_config().await.unwrap().credential_configurations;
    assert!(advertised.contains_key("my-template") && advertised.contains_key("of-no-template"));

    token.cancel();
    run.done().await;
    assert!(run.error().is_none());
}
