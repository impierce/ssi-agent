//! Edge cases of the rules a template's deciders apply, ported from the aggregate tests of the `cqrs-es`
//! implementation removed at the cut-over (`model/library/FINDINGS.md`, section 9, "Ported tests of the aggregates").
//! The outcomes a reader of the model should see are scenarios of the model; these are the input-validation edge
//! cases the scenarios do not show: Open Badges 3.0 schemas, attributes of nested objects, lists and tables, origins
//! and the digest a copy keeps. Each asserts what the test it was ported from asserted, the messages included.

use crate::conformance::size;
use crate::error::TemplateError;
use crate::event_types;
use crate::open_badges::open_badges_required_leaf_paths;
use crate::origin::TemplateOrigin;
use crate::public_content::PublicTemplateContent;
use crate::template::{
    apply, create_new_template, replace_content, update_credential_expiration, update_origin, update_schema,
    update_schema_properties_attributes, update_type, Attributes, CreateNewTemplate, OriginUpdated, ReplaceContent,
    TemplateCreated, TemplateDecider, TemplateEvent, UpdateCredentialExpiration, UpdateDescription, UpdateOrigin,
    UpdateSchema, UpdateSchemaPropertiesAttributes, UpdateType,
};
use crate::test_utils::{structured_schema, structured_schema_properties_attributes};
use crate::values::{DataModel, Expiration, FormFieldType, HolderType, PropertyAttribute, Status, Visibility};
use crate::views::Template;
use crate::Id;
use agent_shared::config::Authorization;
use architecturekit::testing::given;
use architecturekit::{Command, Events, ExecuteError};
use rstest::rstest;
use serde_json::{json, Value};
use std::collections::HashMap;

const TEMPLATE_ID: &str = "template-1";

fn id() -> Id {
    Id::new(TEMPLATE_ID).unwrap()
}

/// What `decider` decides on `command`, given `history`: the events, or the refusal.
async fn decided<C: Command>(
    decider: &TemplateDecider<C>,
    history: Vec<TemplateEvent>,
    command: C,
) -> Result<Vec<TemplateEvent>, TemplateError> {
    let decision = given(decider, history).when(command).await;
    match decision.result() {
        Ok(events) => Ok(events.to_vec()),
        Err(ExecuteError::Decider(error)) => Err(error.clone()),
        Err(failure) => panic!("the kit refused the command: {failure:?}"),
    }
}

/// The message of the refusal of `command`, given `history`.
async fn refusal<C: Command>(decider: &TemplateDecider<C>, history: Vec<TemplateEvent>, command: C) -> String {
    match decided(decider, history, command).await {
        Ok(events) => panic!("expected a refusal, got {events:?}"),
        Err(error) => error.to_string(),
    }
}

/// A draft, private template of `data_model` with `schema` and `attributes`, named "Test", with no other field set.
fn create(data_model: DataModel, schema: Option<Value>, attributes: Option<Attributes>) -> CreateNewTemplate {
    CreateNewTemplate {
        template_id: id(),
        source_template_id: None,
        title: "Test".to_string(),
        display: None,
        data_model,
        holder_type: HolderType::Individual,
        tags: None,
        status: Status::Draft,
        visibility: Visibility::Private,
        credential_expiration: None,
        description: None,
        r#type: vec![],
        schema,
        schema_properties_attributes: attributes,
        holder_authorization: Authorization::default(),
        signing_algorithm: None,
        origin: None,
    }
}

/// A W3C VCDM 2.0 template with one `name` claim.
fn create_named(description: Option<&str>, attributes: Option<Attributes>) -> CreateNewTemplate {
    CreateNewTemplate {
        description: description.map(ToString::to_string),
        ..create(
            DataModel::W3CVcDataModelV2_0,
            Some(json!({ "type": "object", "properties": { "name": { "type": "string" } } })),
            attributes,
        )
    }
}

/// The event of a template of `data_model` created with `status`, `schema` and `attributes` as they are.
fn created(
    data_model: DataModel,
    status: Status,
    schema: Option<Value>,
    attributes: Option<Attributes>,
) -> TemplateEvent {
    TemplateEvent::Created(TemplateCreated {
        template_id: TEMPLATE_ID.to_string(),
        source_template_id: None,
        title: "Test".to_string(),
        display: Box::new(None),
        data_model,
        holder_type: HolderType::Individual,
        tags: None,
        status,
        visibility: Visibility::Private,
        credential_expiration: Expiration::default(),
        description: None,
        r#type: vec!["VerifiableCredential".to_string()],
        schema: Box::new(schema),
        schema_properties_attributes: attributes,
        holder_authorization: Authorization::default(),
        signing_algorithm: None,
        origin: None,
    })
}

fn created_with_origin(origin: Option<TemplateOrigin>) -> TemplateEvent {
    let TemplateEvent::Created(event) = created(DataModel::W3CVcDataModelV1_1, Status::Draft, None, None) else {
        unreachable!()
    };
    TemplateEvent::Created(TemplateCreated {
        origin: origin.map(Box::new),
        ..event
    })
}

/// The events of a new template.
async fn creation(command: CreateNewTemplate) -> Vec<TemplateEvent> {
    decided(&create_new_template(size()), vec![], command).await.unwrap()
}

/// The template after `events`.
fn applied(events: &[TemplateEvent]) -> Template {
    let mut template = Template::default();
    for event in events {
        apply(&mut template, event);
    }
    template
}

/// The names of `events`, as the model names them.
fn names(events: &[TemplateEvent]) -> Vec<&str> {
    events
        .iter()
        .map(|event| event_types::name_of(event.event_type()).unwrap().1)
        .collect()
}

fn attribute(selectively_disclosable: bool, non_removable: bool) -> PropertyAttribute {
    PropertyAttribute::new(selectively_disclosable, non_removable)
}

fn disclosable() -> PropertyAttribute {
    attribute(true, false)
}

fn attributes_of(keys: &[&str]) -> Attributes {
    keys.iter().map(|key| ((*key).to_string(), disclosable())).collect()
}

fn origin(digest_byte: char) -> TemplateOrigin {
    TemplateOrigin {
        publisher_uri: "https://issuer.example".to_string(),
        source_template_id: "0b7c".to_string(),
        digest: format!("sha256-{}", digest_byte.to_string().repeat(64)),
        check_for_updates: true,
    }
}

fn update_schema_to(schema: Value) -> UpdateSchema {
    UpdateSchema {
        template_id: id(),
        schema,
    }
}

fn update_attributes_to(attributes: Attributes) -> UpdateSchemaPropertiesAttributes {
    UpdateSchemaPropertiesAttributes {
        template_id: id(),
        schema_properties_attributes: attributes,
    }
}

fn update_origin_to(origin: Option<TemplateOrigin>) -> UpdateOrigin {
    UpdateOrigin {
        template_id: id(),
        origin,
    }
}

/// The attributes an Open Badges 3.0 template is created with for `leaves`: non-removable for the required ones.
fn open_badges_attributes(leaves: &[&str]) -> Attributes {
    let required = open_badges_required_leaf_paths();
    leaves
        .iter()
        .map(|leaf| {
            let non_removable = required.contains(&(*leaf).to_string());
            ((*leaf).to_string(), attribute(false, non_removable))
        })
        .collect()
}

const OPEN_BADGES_REQUIRED_LEAVES: [&str; 3] = [
    "/achievement/name",
    "/achievement/description",
    "/achievement/criteria/narrative",
];

/// An `achievement` with every required property, so that a schema with it fails on something else.
fn valid_achievement() -> Value {
    json!({
        "type": "object",
        "properties": {
            "name": { "type": "string" },
            "description": { "type": "string" },
            "criteria": { "type": "object", "properties": { "narrative": { "type": "string" } } }
        }
    })
}

/// [`valid_achievement`] with the `required` lists the library adds.
fn valid_achievement_with_required_lists() -> Value {
    json!({
        "type": "object",
        "required": ["criteria", "description", "name"],
        "properties": {
            "name": { "type": "string" },
            "description": { "type": "string" },
            "criteria": {
                "type": "object",
                "required": ["narrative"],
                "properties": { "narrative": { "type": "string" } }
            }
        }
    })
}

/// An Open Badges 3.0 template with `schema`.
fn create_open_badges(schema: Value) -> CreateNewTemplate {
    create(DataModel::OpenBadges3_0, Some(schema), None)
}

/// The schema and the attributes of the template a creation of an Open Badges 3.0 template leaves, and its types.
async fn open_badges_creation(command: CreateNewTemplate) -> (Option<Value>, Option<Attributes>, Vec<String>) {
    let template = applied(&creation(command).await);
    (*template.schema, template.schema_properties_attributes, template.r#type)
}

fn open_badges_types() -> Vec<String> {
    vec!["VerifiableCredential".to_string(), "OpenBadgeCredential".to_string()]
}

// Types, expirations and attributes of a template without a schema.

#[tokio::test]
async fn update_type_puts_verifiable_credential_first_and_drops_duplicates() {
    let events = decided(
        &update_type(size()),
        vec![created(DataModel::W3CVcDataModelV2_0, Status::Draft, None, None)],
        UpdateType {
            template_id: id(),
            r#type: ["ExampleCredential", "VerifiableCredential", "ExampleCredential", ""]
                .map(ToString::to_string)
                .to_vec(),
        },
    )
    .await
    .unwrap();

    assert_eq!(
        applied(&events).r#type,
        vec!["VerifiableCredential".to_string(), "ExampleCredential".to_string()]
    );
    assert_eq!(names(&events), ["type-updated"]);
}

#[tokio::test]
async fn update_credential_expiration_refuses_a_duration_not_in_iso_8601() {
    let message = refusal(
        &update_credential_expiration(size()),
        vec![created(DataModel::W3CVcDataModelV1_1, Status::Draft, None, None)],
        UpdateCredentialExpiration {
            template_id: id(),
            credential_expiration: Expiration::Duration("30 days".to_string()),
        },
    )
    .await;

    assert_eq!(
        message,
        "Invalid expiration value: `30 days` is not a valid ISO 8601 duration"
    );
}

#[tokio::test]
async fn update_attributes_of_a_template_without_schema_is_refused() {
    let message = refusal(
        &update_schema_properties_attributes(size()),
        vec![created(DataModel::W3CVcDataModelV2_0, Status::Draft, None, None)],
        update_attributes_to(attributes_of(&["name"])),
    )
    .await;

    assert_eq!(
        message,
        "Invalid schema_properties_attributes key(s): The following keys do not match any field in schema.properties: \
         [name]"
    );
}

#[tokio::test]
async fn creation_keeps_the_type_of_an_attribute() {
    let attributes = HashMap::from([(
        "/nationality".to_string(),
        PropertyAttribute {
            selectively_disclosable: true,
            non_removable: false,
            r#type: Some(FormFieldType::Country),
        },
    )]);
    let schema = json!({ "type": "object", "properties": { "nationality": { "type": "string" } } });

    let template = applied(
        &creation(create(
            DataModel::W3CVcDataModelV2_0,
            Some(schema.clone()),
            Some(attributes.clone()),
        ))
        .await,
    );

    assert_eq!(*template.schema, Some(schema));
    assert_eq!(template.schema_properties_attributes, Some(attributes));
}

/// A copy created with a description, and one whose description is updated to the same input, store and digest the
/// same, so an imported copy updated by a re-import digests like its source.
#[rstest]
#[case::padded("  padded description  ", Some("padded description"))]
#[case::empty("", None)]
#[case::blank("   ", None)]
#[tokio::test]
async fn create_and_update_store_a_description_alike(#[case] description: &str, #[case] expected: Option<&str>) {
    let created = applied(&creation(create_named(Some(description), None)).await);
    let mut events = creation(create_named(None, None)).await;
    events.extend(
        decided(
            &crate::template::update_description(size()),
            events.clone(),
            UpdateDescription {
                template_id: id(),
                description: description.to_string(),
            },
        )
        .await
        .unwrap(),
    );
    let updated = applied(&events);

    assert_eq!(created.description.as_deref(), expected);
    assert_eq!(updated.description.as_deref(), expected);
    assert_eq!(created.public_content().digest(), updated.public_content().digest());
}

/// Attribute keys are trimmed on create as on update, and no attributes are kept as `None` either way.
#[rstest]
#[case::padded_key(attributes_of(&[" /name "]), Some(attributes_of(&["/name"])))]
#[case::empty(HashMap::new(), None)]
#[tokio::test]
async fn create_and_update_store_attributes_alike(
    #[case] attributes: Attributes,
    #[case] expected: Option<Attributes>,
) {
    let created = applied(&creation(create_named(None, Some(attributes.clone()))).await);
    let mut events = creation(create_named(None, None)).await;
    events.extend(
        decided(
            &update_schema_properties_attributes(size()),
            events.clone(),
            update_attributes_to(attributes),
        )
        .await
        .unwrap(),
    );
    let updated = applied(&events);

    assert_eq!(created.schema_properties_attributes, expected);
    assert_eq!(updated.schema_properties_attributes, expected);
    assert_eq!(created.public_content().digest(), updated.public_content().digest());
}

// Schema updates and the attributes they drop.

/// Only the attribute of the removed property is dropped, also of a W3C VCDM 1.1 template, which keeps attributes it
/// was created with.
#[tokio::test]
async fn update_schema_drops_only_the_attributes_of_removed_properties() {
    let given = created(
        DataModel::W3CVcDataModelV1_1,
        Status::Draft,
        Some(json!({ "type": "object", "properties": { "name": { "type": "string" }, "age": { "type": "integer" } } })),
        Some(HashMap::from([
            ("/name".to_string(), attribute(true, false)),
            ("/age".to_string(), attribute(false, false)),
        ])),
    );
    let schema = json!({ "type": "object", "properties": { "name": { "type": "string" } } });

    let events = decided(
        &update_schema(size()),
        vec![given.clone()],
        update_schema_to(schema.clone()),
    )
    .await
    .unwrap();

    assert_eq!(
        names(&events),
        ["schema-updated", "schema-properties-attributes-updated"]
    );
    let template = applied(&[vec![given], events].concat());
    assert_eq!(*template.schema, Some(schema));
    assert_eq!(
        template.schema_properties_attributes,
        Some(HashMap::from([("/name".to_string(), attribute(true, false))]))
    );
}

/// An optional property of an Open Badges 3.0 schema is removed with its attribute; the required ones keep theirs,
/// and the schema gets its `required` lists again.
#[tokio::test]
async fn open_badges_schema_update_drops_the_attribute_of_a_removed_optional_property() {
    let original = json!({
        "type": "object",
        "required": ["achievement"],
        "properties": {
            "achievement": {
                "type": "object",
                "required": ["name", "description", "criteria"],
                "properties": {
                    "name": { "type": "string" },
                    "description": { "type": "string" },
                    "criteria": {
                        "type": "object",
                        "required": ["narrative"],
                        "properties": { "narrative": { "type": "string" } },
                        "additionalProperties": false
                    },
                    "tag": { "type": "string" }
                },
                "additionalProperties": false
            }
        },
        "additionalProperties": false
    });
    let mut attributes = open_badges_attributes(&OPEN_BADGES_REQUIRED_LEAVES);
    attributes.insert("/achievement/tag".to_string(), attribute(false, false));
    let given = created(
        DataModel::OpenBadges3_0,
        Status::Draft,
        Some(original),
        Some(attributes),
    );

    let events = decided(
        &update_schema(size()),
        vec![given.clone()],
        update_schema_to(json!({ "type": "object", "properties": { "achievement": valid_achievement() } })),
    )
    .await
    .unwrap();

    assert_eq!(
        names(&events),
        ["schema-updated", "schema-properties-attributes-updated"]
    );
    let template = applied(&[vec![given], events].concat());
    assert_eq!(
        *template.schema,
        Some(json!({
            "type": "object",
            "required": ["achievement"],
            "properties": { "achievement": valid_achievement_with_required_lists() }
        }))
    );
    assert_eq!(
        template.schema_properties_attributes,
        Some(open_badges_attributes(&OPEN_BADGES_REQUIRED_LEAVES))
    );
}

/// A schema that refers to another document is refused, when a template is created and when its schema is updated,
/// also below its root.
#[tokio::test]
async fn schema_referring_to_another_document_is_refused() {
    let schema = json!({
        "type": "object",
        "properties": { "name": { "$ref": "https://schemas.example.org/name.json" } }
    });
    let assert_refused = |message: String| {
        assert!(message.starts_with("Invalid JSON Schema: "), "{message}");
        assert!(
            message.ends_with("a template schema cannot refer to another document"),
            "{message}"
        );
    };

    assert_refused(
        refusal(
            &create_new_template(size()),
            vec![],
            create(DataModel::W3CVcDataModelV2_0, Some(schema.clone()), None),
        )
        .await,
    );
    assert_refused(
        refusal(
            &update_schema(size()),
            creation(create_named(None, None)).await,
            update_schema_to(schema),
        )
        .await,
    );
}

// Open Badges 3.0 schemas.

/// Every required property that is missing is named, in order.
#[rstest]
#[case::with_types(open_badges_types())]
#[case::without_types(vec![])]
#[tokio::test]
async fn open_badges_creation_names_every_missing_required_property(#[case] r#type: Vec<String>) {
    let schema = json!({
        "type": "object",
        "properties": {
            "achievement": { "type": "object", "properties": { "description": { "type": "string" } } }
        }
    });

    let message = refusal(
        &create_new_template(size()),
        vec![],
        CreateNewTemplate {
            r#type,
            ..create_open_badges(schema)
        },
    )
    .await;

    assert_eq!(
        message,
        "Missing required OpenBadges 3.0 schema properties: The following required fields must be present in the \
         schema for OpenBadges 3.0 templates: [/achievement/criteria, /achievement/name]"
    );
}

/// An array is refused at any depth of an Open Badges 3.0 schema, also in a list of types.
#[rstest]
#[case::array(json!({ "type": "array" }))]
#[case::array_in_type_list(json!({ "type": ["array", "null"] }))]
#[tokio::test]
async fn open_badges_creation_refuses_an_array_below_the_root(#[case] tags: Value) {
    let mut schema = json!({ "type": "object", "properties": { "achievement": valid_achievement() } });
    schema["properties"]["achievement"]["properties"]["criteria"]["properties"]["tags"] = tags;

    let message = refusal(&create_new_template(size()), vec![], create_open_badges(schema)).await;

    assert_eq!(
        message,
        "Invalid JSON Schema: Array types are not supported in Open Badges template schemas. Define only object and \
         scalar fields."
    );
}

/// `AchievementSubject` allows further properties, so a `profile` with the four fields the library supports is taken,
/// with the types it requires. Its leaves get attributes that are removable.
#[tokio::test]
async fn open_badges_creation_takes_a_profile_on_the_subject_root() {
    let profile = json!({
        "type": "object",
        "properties": {
            "givenName": { "type": "string" },
            "familyName": { "type": "string" },
            "email": { "type": "string", "format": "email" },
            "dateOfBirth": { "type": "string", "format": "date" }
        }
    });

    let (schema, attributes, r#type) = open_badges_creation(create_open_badges(json!({
        "type": "object",
        "properties": { "profile": profile, "achievement": valid_achievement() }
    })))
    .await;

    assert_eq!(
        schema,
        Some(json!({
            "type": "object",
            "required": ["achievement"],
            "properties": { "profile": profile, "achievement": valid_achievement_with_required_lists() }
        }))
    );
    assert_eq!(
        attributes,
        Some(open_badges_attributes(&[
            "/achievement/name",
            "/achievement/description",
            "/achievement/criteria/narrative",
            "/profile/givenName",
            "/profile/familyName",
            "/profile/email",
            "/profile/dateOfBirth",
        ]))
    );
    assert_eq!(r#type, open_badges_types());
}

/// The `profile` of an Open Badges 3.0 schema: what is refused, with the message.
#[rstest]
#[case::unknown_property(
    json!({
        "type": "object",
        "properties": { "givenName": { "type": "string" }, "phoneNumber": { "type": "string" } }
    }),
    "Disallowed OpenBadges 3.0 schema properties: The following properties are not allowed for OpenBadges 3.0 \
     templates at path `/profile`: [phoneNumber]"
)]
#[case::field_of_another_type(
    json!({ "type": "object", "properties": { "givenName": { "type": "number" } } }),
    "Invalid type or format for OpenBadges 3.0 schema properties: The following fields do not match the required \
     type/format: [/profile/givenName]"
)]
#[case::declared_as_string(
    json!({ "type": "string" }),
    "Invalid type or format for OpenBadges 3.0 schema properties: The following fields do not match the required \
     type/format: [/profile]"
)]
#[case::type_omitted(
    json!({ "properties": { "givenName": { "type": "string" } } }),
    "Invalid type or format for OpenBadges 3.0 schema properties: The following fields do not match the required \
     type/format: [/profile]"
)]
#[case::format_on_names(
    json!({
        "type": "object",
        "properties": {
            "givenName": { "type": "string", "format": "given-name" },
            "familyName": { "type": "string", "format": "family-name" },
            "email": { "type": "string", "format": "email" }
        }
    }),
    "Invalid type or format for OpenBadges 3.0 schema properties: The following fields do not match the required \
     type/format: [/profile/familyName, /profile/givenName]"
)]
#[tokio::test]
async fn open_badges_creation_refuses_a_profile_out_of_bounds(#[case] profile: Value, #[case] expected: &str) {
    let schema = json!({ "type": "object", "properties": { "profile": profile, "achievement": valid_achievement() } });

    let message = refusal(&create_new_template(size()), vec![], create_open_badges(schema)).await;

    assert_eq!(message, expected);
}

/// A required property may be fixed with `const` instead of a type.
#[tokio::test]
async fn open_badges_creation_takes_a_required_property_fixed_by_const() {
    let mut achievement = valid_achievement();
    achievement["properties"]["name"] = json!({ "const": "Fixed Achievement Name" });
    let mut expected = valid_achievement_with_required_lists();
    expected["properties"]["name"] = json!({ "const": "Fixed Achievement Name" });

    let (schema, attributes, _) = open_badges_creation(create_open_badges(json!({
        "type": "object",
        "properties": { "achievement": achievement }
    })))
    .await;

    assert_eq!(
        schema,
        Some(json!({ "type": "object", "required": ["achievement"], "properties": { "achievement": expected } }))
    );
    assert_eq!(attributes, Some(open_badges_attributes(&OPEN_BADGES_REQUIRED_LEAVES)));
}

/// Optional properties of the standard are taken; every leaf gets an attribute, removable unless required.
#[tokio::test]
async fn open_badges_creation_takes_optional_properties_of_the_standard() {
    let mut achievement = valid_achievement();
    achievement["properties"]["criteria"]["properties"]["id"] = json!({ "type": "string" });
    for optional in ["image", "achievementType", "tag"] {
        achievement["properties"][optional] = json!({ "type": "string" });
    }
    let mut expected = valid_achievement_with_required_lists();
    expected["properties"]["criteria"]["properties"]["id"] = json!({ "type": "string" });
    for optional in ["image", "achievementType", "tag"] {
        expected["properties"][optional] = json!({ "type": "string" });
    }

    let (schema, attributes, _) = open_badges_creation(create_open_badges(json!({
        "type": "object",
        "properties": { "achievement": achievement }
    })))
    .await;

    assert_eq!(
        schema,
        Some(json!({ "type": "object", "required": ["achievement"], "properties": { "achievement": expected } }))
    );
    assert_eq!(
        attributes,
        Some(open_badges_attributes(&[
            "/achievement/name",
            "/achievement/description",
            "/achievement/criteria/narrative",
            "/achievement/criteria/id",
            "/achievement/image",
            "/achievement/achievementType",
            "/achievement/tag",
        ]))
    );
}

/// The `$schema` keyword, with which callers validate their data against the draft, is taken and kept.
#[tokio::test]
async fn open_badges_creation_keeps_the_dollar_schema_keyword() {
    let draft = "https://json-schema.org/draft/2020-12/schema";

    let (schema, attributes, _) = open_badges_creation(create_open_badges(json!({
        "$schema": draft,
        "type": "object",
        "properties": { "achievement": valid_achievement() }
    })))
    .await;

    assert_eq!(
        schema,
        Some(json!({
            "$schema": draft,
            "type": "object",
            "required": ["achievement"],
            "properties": { "achievement": valid_achievement_with_required_lists() }
        }))
    );
    assert_eq!(attributes, Some(open_badges_attributes(&OPEN_BADGES_REQUIRED_LEAVES)));
}

/// An Open Badges template takes an attribute for an object as a whole next to the ones it gets for its leaves, and
/// its required leaves stay non-removable.
#[tokio::test]
async fn open_badges_template_takes_an_attribute_for_a_whole_object() {
    let (_, attributes, _) = open_badges_creation(create(
        DataModel::OpenBadges3_0,
        Some(json!({ "type": "object", "properties": { "achievement": valid_achievement() } })),
        Some(attributes_of(&["/achievement"])),
    ))
    .await;
    let attributes = attributes.unwrap();

    assert_eq!(attributes.get("/achievement"), Some(&disclosable()));
    for required in OPEN_BADGES_REQUIRED_LEAVES {
        assert!(attributes[required].non_removable, "{required}");
    }
}

// Nested objects, lists and tables.

/// A template keeps nested objects, lists and tables as they were written, with the attributes of its top-level
/// properties: an object or an array carries one for the whole of it.
#[tokio::test]
async fn creation_keeps_nested_objects_lists_and_tables() {
    let attributes = structured_schema_properties_attributes();
    assert!(attributes.contains_key("/Address") && attributes.contains_key("/Completed classes"));

    let template = applied(
        &creation(create(
            DataModel::W3CVcDataModelV2_0,
            Some(structured_schema()),
            Some(attributes.clone()),
        ))
        .await,
    );

    assert_eq!(*template.schema, Some(structured_schema()));
    assert_eq!(template.schema_properties_attributes, Some(attributes));
}

/// The leaves of a nested object are addressed by JSON Pointers, and the schema is kept as written.
#[tokio::test]
async fn creation_takes_attributes_of_leaves_of_a_nested_object() {
    let schema = json!({
        "type": "object",
        "properties": {
            "address": {
                "type": "object",
                "properties": { "city": { "type": "string" }, "country": { "type": "string" } }
            }
        }
    });
    let attributes = HashMap::from([
        ("/address/city".to_string(), attribute(true, false)),
        ("/address/country".to_string(), attribute(false, false)),
    ]);

    let template = applied(
        &creation(create(
            DataModel::W3CVcDataModelV2_0,
            Some(schema.clone()),
            Some(attributes.clone()),
        ))
        .await,
    );

    assert_eq!(*template.schema, Some(schema));
    assert_eq!(template.schema_properties_attributes, Some(attributes));
    assert_eq!(template.r#type, vec!["VerifiableCredential".to_string()]);
}

/// Every data model but Open Badges takes arrays, on create and on a later schema update.
#[rstest]
#[case::w3c_vc_1_1(DataModel::W3CVcDataModelV1_1)]
#[case::w3c_vc_2_0(DataModel::W3CVcDataModelV2_0)]
#[case::european_learning_model(DataModel::EuropeanLearningModelV3_3)]
#[tokio::test]
async fn arrays_are_accepted_outside_open_badges(#[case] data_model: DataModel) {
    let events = creation(create(data_model.clone(), Some(structured_schema()), None)).await;
    assert_eq!(*applied(&events).schema, Some(structured_schema()));

    let flat = json!({ "type": "object", "properties": { "name": { "type": "string" } } });
    let mut events = creation(create(data_model, Some(flat), None)).await;
    events.extend(
        decided(
            &update_schema(size()),
            events.clone(),
            update_schema_to(structured_schema()),
        )
        .await
        .unwrap(),
    );
    assert_eq!(names(&events), ["created", "schema-updated"]);
    assert_eq!(*applied(&events).schema, Some(structured_schema()));
}

/// An attribute addresses a property: a leaf, or an object or an array as a whole.
#[rstest]
#[case::leaf("/Full name")]
#[case::object("/Address")]
#[case::leaf_in_object("/Address/Street")]
#[case::object_in_object("/Address/Coordinates")]
#[case::leaf_in_nested_object("/Address/Coordinates/Latitude")]
#[case::list("/Skills")]
#[case::list_of_objects("/Work experience")]
#[case::table("/Completed classes")]
#[tokio::test]
async fn an_attribute_key_addresses_a_property(#[case] key: &str) {
    let attributes = attributes_of(&[key]);

    let template = applied(
        &creation(create(
            DataModel::W3CVcDataModelV2_0,
            Some(structured_schema()),
            Some(attributes.clone()),
        ))
        .await,
    );

    assert_eq!(template.schema_properties_attributes, Some(attributes));
}

/// What is inside an array is not addressable: a key never leads into `items`.
#[rstest]
#[case::property_of_list_item("/Work experience/Employer")]
#[case::indexed_property_of_list_item("/Work experience/0/Employer")]
#[case::column_of_table("/Completed classes/Code")]
#[case::list_item("/Skills/0")]
#[case::items_keyword("/Skills/items")]
#[case::missing_property_of_object("/Address/Postcode")]
#[tokio::test]
async fn an_attribute_key_must_address_a_property(#[case] key: &str) {
    let message = refusal(
        &create_new_template(size()),
        vec![],
        create(
            DataModel::W3CVcDataModelV2_0,
            Some(structured_schema()),
            Some(attributes_of(&[key])),
        ),
    )
    .await;

    assert_eq!(
        message,
        format!(
            "Invalid schema_properties_attributes key(s): The following keys do not match any field in \
             schema.properties: [{key}]"
        )
    );
}

/// The structured schema without its property `key`.
fn structured_schema_without(key: &str) -> Value {
    let mut schema = structured_schema();
    schema["properties"].as_object_mut().unwrap().remove(key);
    schema["required"]
        .as_array_mut()
        .unwrap()
        .retain(|required| required != key);
    schema
}

/// A schema update drops the attribute of an object that is gone, and keeps the one of an object whose inside
/// changed.
#[tokio::test]
async fn update_schema_drops_the_attribute_of_a_removed_object() {
    let attributes = structured_schema_properties_attributes();
    let created = creation(create(
        DataModel::W3CVcDataModelV2_0,
        Some(structured_schema()),
        Some(attributes.clone()),
    ))
    .await;

    let mut changed_inside = structured_schema();
    changed_inside["properties"]["Address"]["properties"]
        .as_object_mut()
        .unwrap()
        .remove("Coordinates");
    let events = decided(
        &update_schema(size()),
        created.clone(),
        update_schema_to(changed_inside),
    )
    .await
    .unwrap();
    assert_eq!(names(&events), ["schema-updated"]);

    let mut events = created;
    events.extend(
        decided(
            &update_schema(size()),
            events.clone(),
            update_schema_to(structured_schema_without("Address")),
        )
        .await
        .unwrap(),
    );
    assert_eq!(
        names(&events),
        ["created", "schema-updated", "schema-properties-attributes-updated"]
    );
    let mut expected = attributes;
    expected.remove("/Address");
    assert_eq!(applied(&events).schema_properties_attributes, Some(expected));
}

/// A non-removable object or array has to stay in the schema, like a non-removable leaf.
#[rstest]
#[case::object("Address")]
#[case::table("Completed classes")]
#[tokio::test]
async fn update_schema_keeps_a_non_removable_object_or_array(#[case] key: &str) {
    let mut attributes = structured_schema_properties_attributes();
    // Only the system sets the flag, so it is set on the event.
    attributes.get_mut(&format!("/{key}")).unwrap().non_removable = true;
    let given = created(
        DataModel::W3CVcDataModelV2_0,
        Status::Draft,
        Some(structured_schema()),
        Some(attributes),
    );

    let message = refusal(
        &update_schema(size()),
        vec![given],
        update_schema_to(structured_schema_without(key)),
    )
    .await;

    assert_eq!(
        message,
        format!(
            "Cannot remove immutable schema properties: The following non-removable properties cannot be removed from \
             the schema: [/{key}]"
        )
    );
}

/// The schema of a template describes the claims, an object: an array is refused at its root, on create and on a
/// schema update, for every data model but Open Badges 3.0, which refuses it on create for the properties it lacks.
#[rstest]
#[tokio::test]
async fn the_root_of_a_schema_cannot_be_an_array(
    #[values(
        json!({ "type": "array", "items": { "type": "string" } }),
        json!({ "type": ["array", "null"], "items": { "type": "string" } })
    )]
    schema: Value,
    #[values(
        DataModel::W3CVcDataModelV1_1,
        DataModel::W3CVcDataModelV2_0,
        DataModel::EuropeanLearningModelV3_3
    )]
    data_model: DataModel,
) {
    let expected = "Invalid JSON Schema: The schema of a template describes an object and cannot be an array. Define \
                    arrays as properties of the schema.";

    let message = refusal(
        &create_new_template(size()),
        vec![],
        create(data_model, Some(schema.clone()), None),
    )
    .await;
    assert_eq!(message, expected);

    let message = refusal(
        &update_schema(size()),
        creation(create_named(None, None)).await,
        update_schema_to(schema),
    )
    .await;
    assert_eq!(message, expected);
}

/// `properties` say nothing about an array, so a key cannot lead through them either.
#[tokio::test]
async fn an_array_with_properties_is_addressed_as_a_whole() {
    let schema = |skills: Value| json!({ "type": "object", "properties": { "Skills": skills } });
    let object = schema(json!({ "type": "object", "properties": { "Label": { "type": "string" } } }));
    let array = schema(json!({
        "type": "array",
        "items": { "type": "string" },
        "properties": { "Label": { "type": "string" } }
    }));
    let create_with = |schema: &Value, key: &str| {
        create(
            DataModel::W3CVcDataModelV2_0,
            Some(schema.clone()),
            Some(attributes_of(&[key])),
        )
    };
    let decider = create_new_template(size());

    assert!(decided(&decider, vec![], create_with(&array, "/Skills")).await.is_ok());
    assert!(decided(&decider, vec![], create_with(&array, "/Skills/Label"))
        .await
        .is_err());

    // An object that becomes such an array loses the attributes of what was inside it.
    let mut events = creation(create_with(&object, "/Skills/Label")).await;
    events.extend(
        decided(&update_schema(size()), events.clone(), update_schema_to(array))
            .await
            .unwrap(),
    );
    assert_eq!(
        names(&events),
        ["created", "schema-updated", "schema-properties-attributes-updated"]
    );
    assert_eq!(applied(&events).schema_properties_attributes, None);
}

/// Attributes are replaced under the same rule as on create: an object or an array as a whole, nothing inside an
/// array.
#[tokio::test]
async fn update_attributes_addresses_objects_and_arrays_as_a_whole() {
    let created = creation(create(DataModel::W3CVcDataModelV2_0, Some(structured_schema()), None)).await;
    let decider = update_schema_properties_attributes(size());

    let keys = ["/Address", "/Address/Coordinates", "/Skills", "/Completed classes"];
    let mut events = created.clone();
    events.extend(
        decided(&decider, created.clone(), update_attributes_to(attributes_of(&keys)))
            .await
            .unwrap(),
    );
    assert_eq!(names(&events), ["created", "schema-properties-attributes-updated"]);
    let mut stored: Vec<String> = applied(&events)
        .schema_properties_attributes
        .unwrap()
        .into_keys()
        .collect();
    stored.sort();
    assert_eq!(
        stored,
        ["/Address", "/Address/Coordinates", "/Completed classes", "/Skills"]
    );

    let message = refusal(
        &decider,
        created,
        update_attributes_to(attributes_of(&["/Address", "/Completed classes/Code"])),
    )
    .await;
    assert_eq!(
        message,
        "Invalid schema_properties_attributes key(s): The following keys do not match any field in schema.properties: \
         [/Completed classes/Code]"
    );
}

/// A property that names no type is read by its `properties`, as an object is, whatever else its schema holds.
#[tokio::test]
async fn an_untyped_property_with_properties_is_addressed_as_an_object() {
    let schema = json!({
        "type": "object",
        "properties": {
            "Mixed": { "properties": { "Label": { "type": "string" } }, "items": { "type": "string" } }
        }
    });

    for key in ["/Mixed", "/Mixed/Label"] {
        let command = create(
            DataModel::W3CVcDataModelV2_0,
            Some(schema.clone()),
            Some(attributes_of(&[key])),
        );
        assert!(
            decided(&create_new_template(size()), vec![], command).await.is_ok(),
            "{key}"
        );
    }
}

// Origins.

/// Whether the importer checks for updates is a field of the origin like the others: changing it alone publishes the
/// origin, both ways.
#[tokio::test]
async fn update_origin_turns_update_checks_off_and_on() {
    let opted_out = TemplateOrigin {
        check_for_updates: false,
        ..origin('a')
    };
    let decider = update_origin(size());
    let origin_updated = |origin: TemplateOrigin| {
        TemplateEvent::OriginUpdated(OriginUpdated {
            template_id: TEMPLATE_ID.to_string(),
            origin: Some(origin),
        })
    };

    let events = decided(
        &decider,
        vec![created_with_origin(Some(origin('a')))],
        update_origin_to(Some(opted_out.clone())),
    )
    .await
    .unwrap();
    assert_eq!(events, [origin_updated(opted_out.clone())]);

    let events = decided(
        &decider,
        vec![created_with_origin(Some(origin('a'))), origin_updated(opted_out)],
        update_origin_to(Some(origin('a'))),
    )
    .await
    .unwrap();
    assert_eq!(events, [origin_updated(origin('a'))]);
}

#[tokio::test]
async fn update_origin_sets_an_origin_on_a_template_without_one() {
    let events = decided(
        &update_origin(size()),
        vec![created_with_origin(None)],
        update_origin_to(Some(origin('a'))),
    )
    .await
    .unwrap();

    assert_eq!(
        events,
        [TemplateEvent::OriginUpdated(OriginUpdated {
            template_id: TEMPLATE_ID.to_string(),
            origin: Some(origin('a')),
        })]
    );
}

#[tokio::test]
async fn removing_the_origin_of_a_template_without_one_publishes_nothing() {
    let events = decided(
        &update_origin(size()),
        vec![created_with_origin(None)],
        update_origin_to(None),
    )
    .await
    .unwrap();

    assert_eq!(events, []);
}

#[test]
fn origin_events_apply_to_the_template() {
    let mut template = applied(&[
        created_with_origin(Some(origin('a'))),
        TemplateEvent::OriginUpdated(OriginUpdated {
            template_id: TEMPLATE_ID.to_string(),
            origin: Some(origin('b')),
        }),
    ]);
    assert_eq!(template.origin, Some(origin('b')));

    apply(
        &mut template,
        &TemplateEvent::OriginUpdated(OriginUpdated {
            template_id: TEMPLATE_ID.to_string(),
            origin: None,
        }),
    );
    assert_eq!(template.origin, None);
}

/// A template created without an origin has no `origin` member in its event's data, and one with an origin has it.
#[test]
fn created_without_origin_has_no_origin_member() {
    let event = created_with_origin(None);
    let mut data = event.to_data().unwrap();
    assert!(data.get("origin").is_none(), "{data}");

    data["origin"] = serde_json::to_value(origin('a')).unwrap();
    let read = TemplateEvent::from_data(event.event_type(), data).unwrap().unwrap();
    assert_eq!(read, created_with_origin(Some(origin('a'))));
}

// Replacing the content of a copy.

fn replace_with(content: PublicTemplateContent) -> ReplaceContent {
    ReplaceContent {
        template_id: id(),
        content: Box::new(content),
        origin: Some(origin('a')),
    }
}

/// The template a copy becomes when its content is replaced with `content`, given its events.
async fn replaced(copy: Vec<TemplateEvent>, content: PublicTemplateContent) -> Template {
    let events = decided(&replace_content(size()), copy.clone(), replace_with(content))
        .await
        .unwrap();
    applied(&[copy, events].concat())
}

/// A copy replaced with a source's content digests like the source, as one re-import must leave it.
#[tokio::test]
async fn replace_content_digests_like_its_source() {
    let source = applied(
        &creation(CreateNewTemplate {
            title: "Source".to_string(),
            tags: Some(vec!["badge".to_string(), "course".to_string()]),
            status: Status::Published,
            visibility: Visibility::Public,
            credential_expiration: Some(Expiration::Duration("P30D".to_string())),
            description: Some("  The source  ".to_string()),
            schema: Some(json!({
                "type": "object",
                "properties": { "name": { "type": "string" }, "score": { "type": "number" } }
            })),
            schema_properties_attributes: Some(attributes_of(&["/score"])),
            ..create(DataModel::W3CVcDataModelV2_0, None, None)
        })
        .await,
    );
    let copy = creation(create_named(None, None)).await;

    let replaced = replaced(copy, source.public_content()).await;

    assert_eq!(replaced.public_content().digest(), source.public_content().digest());
    assert_eq!(replaced.origin, Some(origin('a')));
}

/// A copy whose attributes were dropped locally gets the non-removable flags back with its source's content, so it
/// digests like the source again.
#[tokio::test]
async fn replace_content_restores_the_non_removable_flags_of_open_badges() {
    let open_badges = || CreateNewTemplate {
        title: "Badge".to_string(),
        ..create_open_badges(json!({ "type": "object", "properties": { "achievement": valid_achievement() } }))
    };
    let source = applied(&creation(open_badges()).await);
    let mut copy = creation(open_badges()).await;
    copy.extend(
        decided(
            &update_schema_properties_attributes(size()),
            copy.clone(),
            update_attributes_to(HashMap::new()),
        )
        .await
        .unwrap(),
    );

    let replaced = replaced(copy, source.public_content()).await;

    assert!(replaced.schema_properties_attributes.clone().unwrap()["/achievement/name"].non_removable);
    assert_eq!(replaced.public_content().digest(), source.public_content().digest());
}

/// One invalid field refuses the whole replacement, the valid changes before and after it included.
#[rstest]
#[case::invalid_expiration(|content: &mut PublicTemplateContent| {
    content.credential_expiration = Expiration::Duration("PXD".to_string());
})]
#[case::invalid_schema(|content: &mut PublicTemplateContent| {
    content.schema = Some(json!({ "type": "object", "properties": { "tags": { "type": "list" } } }));
})]
#[case::attribute_of_no_field(|content: &mut PublicTemplateContent| {
    content.schema_properties_attributes = Some(attributes_of(&["/missing"]));
})]
#[tokio::test]
async fn replace_content_is_all_or_nothing(#[case] break_content: fn(&mut PublicTemplateContent)) {
    let copy = creation(create_named(Some("Old"), None)).await;
    let mut content = applied(&copy).public_content();
    content.title = "New title".to_string();
    content.description = Some("New description".to_string());
    break_content(&mut content);

    assert!(decided(&replace_content(size()), copy, replace_with(content))
        .await
        .is_err());
}
