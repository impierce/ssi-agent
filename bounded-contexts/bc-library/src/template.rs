//! The template: a credential template, from its creation as a draft or published template to its deletion. Subject
//! `/library/template/{template_id}`.
//!
//! Every command declares "state as read": each decision depends on the template read, and creating requires a
//! subject without events, which the decider checks (`template-created-once`). The rules of each field are those of
//! the `cqrs-es` implementation before the cut-over; [`decide_field`] applies them, so that the command of one field, `update-template` and
//! `replace-content` decide a field alike.

use crate::error::TemplateError::{
    self, DataModelImmutable, HolderTypeImmutable, InvalidStatusOnCreate, MissingTitle, NonRemovablePropertyViolation,
    SchemaPropertiesAttributesNotAllowed, TemplateAlreadyCreated, TemplateNotFound, TemplateTooLarge,
};
use crate::open_badges::{
    ensure_schema_required_keys, open_badges_required_leaf_paths, validate_open_badges_required_properties,
    validate_open_badges_schema_properties,
};
use crate::origin::TemplateOrigin;
use crate::public_content::PublicTemplateContent;
use crate::rules::{
    collect_leaf_paths, collect_property_paths, enforce_non_removable_flag, ensure_status_transition_allowed,
    ensure_template_can_be_deleted, ensure_template_editable, normalize_and_validate_type, normalize_description,
    normalize_tags, trim_and_deduplicate_attribute_keys, validate_expiration, validate_json_schema,
    validate_open_badges_schema_no_array_types, validate_schema_properties_attributes, validate_signing_algorithm,
};
use crate::schemas::event;
use crate::subjects::TEMPLATES;
use crate::values::{DataModel, Display, Expiration, HolderType, PropertyAttribute, Status, Visibility};
use crate::views::Template;
use crate::Id;
use agent_shared::config::Authorization;
use architecturekit::{Command, Decider, Events, Precondition, State, Subject};
use eventsourcingdb::EventSize;
use identity_kit::jose::JwsAlgorithm;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use shared_kernel::authorization::CommandOperation;
use std::collections::HashMap;

/// The schema properties attributes of a template, by JSON Pointer.
pub type Attributes = HashMap<String, PropertyAttribute>;

// Events. Their data repeats the template ID, which the subject already says, because the model's scenarios expect the
// data the `cqrs-es` events wrote, but for the time of the change, which is the time of the event.

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TemplateCreated {
    pub template_id: String,
    pub source_template_id: Option<String>,
    pub title: String,
    pub display: Box<Option<Display>>,
    pub data_model: DataModel,
    pub holder_type: HolderType,
    pub tags: Option<Vec<String>>,
    pub status: Status,
    pub visibility: Visibility,
    pub credential_expiration: Expiration,
    pub description: Option<String>,
    pub r#type: Vec<String>,
    pub schema: Box<Option<Value>>,
    pub schema_properties_attributes: Option<Attributes>,
    pub holder_authorization: Authorization,
    /// Absent for a template whose credentials are signed with the preferred signing algorithm.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_algorithm: Option<JwsAlgorithm>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<Box<TemplateOrigin>>,
}
event!(TemplateCreated, "com.impierce.unicore.library.template.created");

/// Declares an event that sets one field of a template.
macro_rules! field_event {
    ($name:ident, $field:ident: $ty:ty, $event_type:literal) => {
        #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
        pub struct $name {
            pub template_id: String,
            pub $field: $ty,
        }
        event!($name, $event_type);
    };
}

field_event!(TitleUpdated, title: String, "com.impierce.unicore.library.template.title-updated");
field_event!(DisplayUpdated, display: Display, "com.impierce.unicore.library.template.display-updated");
field_event!(TagsUpdated, tags: Vec<String>, "com.impierce.unicore.library.template.tags-updated");
field_event!(StatusUpdated, status: Status, "com.impierce.unicore.library.template.status-updated");
field_event!(
    VisibilityUpdated,
    visibility: Visibility,
    "com.impierce.unicore.library.template.visibility-updated"
);
field_event!(
    DescriptionUpdated,
    description: String,
    "com.impierce.unicore.library.template.description-updated"
);
field_event!(TypeUpdated, r#type: Vec<String>, "com.impierce.unicore.library.template.type-updated");
field_event!(SchemaUpdated, schema: Value, "com.impierce.unicore.library.template.schema-updated");
field_event!(
    SchemaPropertiesAttributesUpdated,
    schema_properties_attributes: Attributes,
    "com.impierce.unicore.library.template.schema-properties-attributes-updated"
);
field_event!(
    CredentialExpirationUpdated,
    credential_expiration: Expiration,
    "com.impierce.unicore.library.template.credential-expiration-updated"
);
field_event!(
    HolderAuthorizationUpdated,
    holder_authorization: Authorization,
    "com.impierce.unicore.library.template.holder-authorization-updated"
);
field_event!(
    SigningAlgorithmUpdated,
    signing_algorithm: Option<JwsAlgorithm>,
    "com.impierce.unicore.library.template.signing-algorithm-updated"
);
field_event!(
    OriginUpdated,
    origin: Option<TemplateOrigin>,
    "com.impierce.unicore.library.template.origin-updated"
);

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TemplateDeleted {
    pub template_id: String,
}
event!(TemplateDeleted, "com.impierce.unicore.library.template.deleted");

#[derive(Clone, Debug, PartialEq, Events)]
pub enum TemplateEvent {
    Created(TemplateCreated),
    TitleUpdated(TitleUpdated),
    DisplayUpdated(DisplayUpdated),
    TagsUpdated(TagsUpdated),
    StatusUpdated(StatusUpdated),
    VisibilityUpdated(VisibilityUpdated),
    DescriptionUpdated(DescriptionUpdated),
    TypeUpdated(TypeUpdated),
    SchemaUpdated(SchemaUpdated),
    SchemaPropertiesAttributesUpdated(SchemaPropertiesAttributesUpdated),
    CredentialExpirationUpdated(CredentialExpirationUpdated),
    HolderAuthorizationUpdated(HolderAuthorizationUpdated),
    SigningAlgorithmUpdated(SigningAlgorithmUpdated),
    OriginUpdated(OriginUpdated),
    Deleted(TemplateDeleted),
}

/// Takes `template`, as the `cqrs-es` implementation before the cut-over keeps a template, one event further. The time of the change is not part of
/// an event; a read model takes it from the envelope.
pub(crate) fn apply(template: &mut Template, event: &TemplateEvent) {
    match event {
        TemplateEvent::Created(created) => {
            let modified_at = template.modified_at.take();
            *template = Template {
                template_id: created.template_id.clone(),
                source_template_id: created.source_template_id.clone(),
                title: created.title.clone(),
                display: (*created.display).clone(),
                data_model: created.data_model.clone(),
                holder_type: created.holder_type.clone(),
                modified_at,
                tags: created.tags.clone(),
                status: created.status.clone(),
                visibility: created.visibility.clone(),
                credential_expiration: created.credential_expiration.clone(),
                description: created.description.clone(),
                r#type: created.r#type.clone(),
                schema: created.schema.clone(),
                schema_properties_attributes: created.schema_properties_attributes.clone(),
                holder_authorization: created.holder_authorization.clone(),
                signing_algorithm: created.signing_algorithm,
                origin: created.origin.as_deref().cloned(),
            };
        }
        TemplateEvent::TitleUpdated(updated) => template.title.clone_from(&updated.title),
        TemplateEvent::DisplayUpdated(updated) => template.display = Some(updated.display.clone()),
        TemplateEvent::TagsUpdated(updated) => {
            template.tags = (!updated.tags.is_empty()).then(|| updated.tags.clone());
        }
        TemplateEvent::StatusUpdated(updated) => template.status = updated.status.clone(),
        TemplateEvent::VisibilityUpdated(updated) => template.visibility = updated.visibility.clone(),
        TemplateEvent::DescriptionUpdated(updated) => {
            template.description = (!updated.description.is_empty()).then(|| updated.description.clone());
        }
        TemplateEvent::TypeUpdated(updated) => template.r#type.clone_from(&updated.r#type),
        TemplateEvent::SchemaUpdated(updated) => *template.schema = Some(updated.schema.clone()),
        TemplateEvent::SchemaPropertiesAttributesUpdated(updated) => {
            // No attributes are kept as `None`, as on creation.
            template.schema_properties_attributes = (!updated.schema_properties_attributes.is_empty())
                .then(|| updated.schema_properties_attributes.clone());
        }
        TemplateEvent::CredentialExpirationUpdated(updated) => {
            template.credential_expiration = updated.credential_expiration.clone();
        }
        TemplateEvent::HolderAuthorizationUpdated(updated) => {
            template.holder_authorization = updated.holder_authorization.clone();
        }
        TemplateEvent::SigningAlgorithmUpdated(updated) => template.signing_algorithm = updated.signing_algorithm,
        TemplateEvent::OriginUpdated(updated) => template.origin.clone_from(&updated.origin),
        TemplateEvent::Deleted(_) => template.status = Status::Deleted,
    }
}

/// What the decisions on a template need: whether it was created, and the template as the `cqrs-es` implementation before the cut-over keeps it.
/// Deleting it with `delete-template` resets it, as the `cqrs-es` implementation before the cut-over does.
#[derive(Clone, Debug, Default)]
pub struct TemplateState {
    pub created: bool,
    pub template: Template,
}

impl State for TemplateState {
    type Event = TemplateEvent;

    fn evolve(mut self, event: &TemplateEvent) -> Self {
        match event {
            TemplateEvent::Created(_) => {
                self.created = true;
                apply(&mut self.template, event);
            }
            TemplateEvent::Deleted(deleted) => {
                self.template = Template {
                    template_id: deleted.template_id.clone(),
                    status: Status::Deleted,
                    ..Template::default()
                };
            }
            _ => apply(&mut self.template, event),
        }
        self
    }
}

/// The type of the deciders of a template.
pub type TemplateDecider<C> = Decider<C, TemplateState, TemplateError>;

fn subject(template_id: &Id) -> Subject {
    TEMPLATES.build(&[template_id])
}

/// Refuses a command on a template that was never created, or is deleted in either way.
fn require_template<'a>(state: &'a TemplateState, template_id: &Id) -> Result<&'a Template, TemplateError> {
    if state.created && state.template.status != Status::Deleted {
        Ok(&state.template)
    } else {
        Err(TemplateNotFound(template_id.to_string()))
    }
}

/// The events, or [`TemplateTooLarge`] if one would not fit into the database.
fn fitting(
    size: &EventSize,
    template_id: &Id,
    events: Vec<TemplateEvent>,
) -> Result<Vec<TemplateEvent>, TemplateError> {
    if size.all_fit(&subject(template_id), &events) {
        Ok(events)
    } else {
        Err(TemplateTooLarge)
    }
}

/// The value of one field a command sets.
#[derive(Clone, Debug)]
pub(crate) enum Field {
    Title(String),
    Display(Display),
    Tags(Vec<String>),
    Status(Status),
    Visibility(Visibility),
    Description(String),
    Type(Vec<String>),
    Schema(Value),
    SchemaPropertiesAttributes(Attributes),
    CredentialExpiration(Expiration),
    HolderAuthorization(Authorization),
    SigningAlgorithm(Option<JwsAlgorithm>),
    Origin(Option<TemplateOrigin>),
}

/// The events that setting `field` of `template` publishes, or why it is refused, by the rules of the `cqrs-es` implementation before the cut-over.
/// The template must exist (see [`require_template`]).
#[allow(clippy::too_many_lines, reason = "one arm per field, each the rules of its command")]
pub(crate) fn decide_field(
    template: &Template,
    template_id: &str,
    field: Field,
) -> Result<Vec<TemplateEvent>, TemplateError> {
    let template_id = template_id.to_string();
    match field {
        Field::Title(title) => {
            ensure_template_editable(&template.status)?;
            let title = title.trim().to_string();
            if title.is_empty() {
                return Err(MissingTitle);
            }
            if template.title == title {
                return Ok(vec![]);
            }
            Ok(vec![TemplateEvent::TitleUpdated(TitleUpdated { template_id, title })])
        }
        Field::Display(display) => {
            ensure_template_editable(&template.status)?;
            // An empty name is kept as given: readers show the title in its place.
            if template.display.as_ref() == Some(&display) {
                return Ok(vec![]);
            }
            Ok(vec![TemplateEvent::DisplayUpdated(DisplayUpdated {
                template_id,
                display,
            })])
        }
        Field::Tags(tags) => {
            ensure_template_editable(&template.status)?;
            let normalized = normalize_tags(Some(tags));
            if template.tags == normalized {
                return Ok(vec![]);
            }
            Ok(vec![TemplateEvent::TagsUpdated(TagsUpdated {
                template_id,
                tags: normalized.unwrap_or_default(),
            })])
        }
        Field::Status(status) => {
            ensure_status_transition_allowed(&template.status, &status)?;
            if template.status == status {
                return Ok(vec![]);
            }
            Ok(vec![TemplateEvent::StatusUpdated(StatusUpdated {
                template_id,
                status,
            })])
        }
        Field::Visibility(visibility) => {
            ensure_template_editable(&template.status)?;
            if template.status == Status::Draft && visibility == Visibility::Public {
                return Err(TemplateError::DraftTemplateCannotBePublic);
            }
            if template.visibility == visibility {
                return Ok(vec![]);
            }
            Ok(vec![TemplateEvent::VisibilityUpdated(VisibilityUpdated {
                template_id,
                visibility,
            })])
        }
        Field::Description(description) => {
            ensure_template_editable(&template.status)?;
            let normalized = normalize_description(&description);
            if template.description == normalized {
                return Ok(vec![]);
            }
            Ok(vec![TemplateEvent::DescriptionUpdated(DescriptionUpdated {
                template_id,
                description: normalized.unwrap_or_default(),
            })])
        }
        Field::Type(r#type) => {
            ensure_template_editable(&template.status)?;
            let r#type = normalize_and_validate_type(r#type, &template.data_model)?;
            if template.r#type == r#type {
                return Ok(vec![]);
            }
            Ok(vec![TemplateEvent::TypeUpdated(TypeUpdated { template_id, r#type })])
        }
        Field::Schema(schema) => decide_schema(template, template_id, schema),
        Field::SchemaPropertiesAttributes(attributes) => {
            ensure_template_editable(&template.status)?;
            if template.data_model == DataModel::W3CVcDataModelV1_1 {
                return Err(SchemaPropertiesAttributesNotAllowed);
            }
            let attributes = trim_and_deduplicate_attribute_keys(attributes)?;
            validate_schema_properties_attributes(template.schema.as_ref().as_ref(), &attributes)?;
            // The flag is the system's: a caller's value is replaced.
            let attributes = enforce_non_removable_flag(
                attributes,
                template.schema_properties_attributes.as_ref(),
                &template.data_model,
            );
            if template.schema_properties_attributes.as_ref() == Some(&attributes)
                || (template.schema_properties_attributes.is_none() && attributes.is_empty())
            {
                return Ok(vec![]);
            }
            Ok(vec![TemplateEvent::SchemaPropertiesAttributesUpdated(
                SchemaPropertiesAttributesUpdated {
                    template_id,
                    schema_properties_attributes: attributes,
                },
            )])
        }
        Field::CredentialExpiration(credential_expiration) => {
            ensure_template_editable(&template.status)?;
            validate_expiration(&credential_expiration)?;
            if template.credential_expiration == credential_expiration {
                return Ok(vec![]);
            }
            Ok(vec![TemplateEvent::CredentialExpirationUpdated(
                CredentialExpirationUpdated {
                    template_id,
                    credential_expiration,
                },
            )])
        }
        Field::HolderAuthorization(holder_authorization) => {
            ensure_template_editable(&template.status)?;
            if template.holder_authorization == holder_authorization {
                return Ok(vec![]);
            }
            Ok(vec![TemplateEvent::HolderAuthorizationUpdated(
                HolderAuthorizationUpdated {
                    template_id,
                    holder_authorization,
                },
            )])
        }
        Field::SigningAlgorithm(signing_algorithm) => {
            ensure_template_editable(&template.status)?;
            if let Some(signing_algorithm) = signing_algorithm {
                validate_signing_algorithm(signing_algorithm, &template.data_model, &template.holder_type)?;
            }
            if template.signing_algorithm == signing_algorithm {
                return Ok(vec![]);
            }
            Ok(vec![TemplateEvent::SigningAlgorithmUpdated(SigningAlgorithmUpdated {
                template_id,
                signing_algorithm,
            })])
        }
        Field::Origin(origin) => {
            ensure_template_editable(&template.status)?;
            if let Some(origin) = &origin {
                origin.validate()?;
            }
            if template.origin == origin {
                return Ok(vec![]);
            }
            Ok(vec![TemplateEvent::OriginUpdated(OriginUpdated {
                template_id,
                origin,
            })])
        }
    }
}

/// A new schema: checked as on creation, keeping every non-removable property; the attributes of properties it no
/// longer has are dropped with a second event.
fn decide_schema(template: &Template, template_id: String, schema: Value) -> Result<Vec<TemplateEvent>, TemplateError> {
    ensure_template_editable(&template.status)?;
    validate_json_schema(&schema)?;
    let mut schema = schema;
    if template.data_model == DataModel::OpenBadges3_0 {
        validate_open_badges_schema_no_array_types(&schema)?;
        validate_open_badges_schema_properties(&schema)?;
        validate_open_badges_required_properties(&schema)?;
        ensure_schema_required_keys(&mut schema);
    }

    let new_property_paths = collect_property_paths(&schema);
    if let Some(existing) = &template.schema_properties_attributes {
        let missing: Vec<&str> = existing
            .iter()
            .filter(|(path, attribute)| attribute.non_removable && !new_property_paths.contains(*path))
            .map(|(path, _)| path.as_str())
            .collect();
        if !missing.is_empty() {
            return Err(NonRemovablePropertyViolation(format!(
                "The following non-removable properties cannot be removed from the schema: [{}]",
                missing.join(", ")
            )));
        }
    }

    if template.schema.as_ref().as_ref() == Some(&schema) {
        return Ok(vec![]);
    }

    let mut events = vec![TemplateEvent::SchemaUpdated(SchemaUpdated {
        template_id: template_id.clone(),
        schema,
    })];
    if let Some(existing) = &template.schema_properties_attributes {
        let pruned: Attributes = existing
            .iter()
            .filter(|(path, _)| new_property_paths.contains(*path))
            .map(|(path, attribute)| (path.clone(), attribute.clone()))
            .collect();
        if pruned.len() != existing.len() {
            events.push(TemplateEvent::SchemaPropertiesAttributesUpdated(
                SchemaPropertiesAttributesUpdated {
                    template_id,
                    schema_properties_attributes: pruned,
                },
            ));
        }
    }
    Ok(events)
}

/// Decides `fields` in turn, each on the template the fields before it left, and returns the events of all of them,
/// or the first refusal.
fn decide_fields(
    template: &Template,
    template_id: &str,
    fields: impl IntoIterator<Item = Field>,
    mut keep: impl FnMut(&Template, &Template) -> bool,
) -> Result<Vec<TemplateEvent>, TemplateError> {
    let mut current = template.clone();
    let mut events = Vec::new();
    for field in fields {
        let before = current.clone();
        let decided = decide_field(&current, template_id, field)?;
        for event in &decided {
            apply(&mut current, event);
        }
        if keep(&before, &current) {
            events.extend(decided);
        }
    }
    Ok(events)
}

/// Implements the command traits of a command of a template, which holds its ID in `template_id` and declares "state
/// as read", with the operation name the `cqrs-es` implementation before the cut-over gives it.
macro_rules! template_command {
    ($command:ident, $operation:literal) => {
        impl $command {
            /// The operation name of the command, for authorization and the log, as the `cqrs-es` implementation before the cut-over names it.
            pub const OPERATION: &'static str = $operation;
        }

        impl CommandOperation for $command {
            fn operation_name(&self) -> &'static str {
                Self::OPERATION
            }
        }

        impl Command for $command {
            fn subject(&self) -> Subject {
                subject(&self.template_id)
            }

            fn preconditions(&self) -> Vec<Precondition> {
                vec![Precondition::on_state_read()]
            }
        }
    };
}

/// Creates a template.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateNewTemplate {
    pub template_id: Id,
    pub source_template_id: Option<String>,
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
    pub schema_properties_attributes: Option<Attributes>,
    pub holder_authorization: Authorization,
    #[serde(default)]
    pub signing_algorithm: Option<JwsAlgorithm>,
    #[serde(default)]
    pub origin: Option<TemplateOrigin>,
}
template_command!(CreateNewTemplate, "library.templates.create");

/// The event of a new template, by the rules of the `cqrs-es` implementation before the cut-over.
#[allow(
    clippy::too_many_lines,
    reason = "the rules of creation in their order, as the `cqrs-es` implementation before the cut-over applies them"
)]
fn created(command: CreateNewTemplate) -> Result<TemplateCreated, TemplateError> {
    let CreateNewTemplate {
        template_id,
        source_template_id,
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
    } = command;

    if matches!(status, Status::Archived | Status::Deleted) {
        return Err(InvalidStatusOnCreate);
    }
    let title = title.trim().to_string();
    if title.is_empty() {
        return Err(MissingTitle);
    }
    let r#type = normalize_and_validate_type(r#type, &data_model)?;
    let tags = normalize_tags(tags);
    let description = description.as_deref().and_then(normalize_description);
    let schema_properties_attributes = schema_properties_attributes
        .map(trim_and_deduplicate_attribute_keys)
        .transpose()?;
    let credential_expiration = credential_expiration.unwrap_or_default();
    validate_expiration(&credential_expiration)?;
    if let Some(signing_algorithm) = signing_algorithm {
        validate_signing_algorithm(signing_algorithm, &data_model, &holder_type)?;
    }
    if let Some(origin) = &origin {
        origin.validate()?;
    }
    if data_model == DataModel::W3CVcDataModelV1_1
        && schema_properties_attributes
            .as_ref()
            .is_some_and(|attributes| !attributes.is_empty())
    {
        return Err(SchemaPropertiesAttributesNotAllowed);
    }

    // The required properties of an Open Badges 3.0 schema are checked, not added.
    let schema = if data_model == DataModel::OpenBadges3_0 {
        let mut schema = schema.unwrap_or(serde_json::json!({"type": "object"}));
        if let Some(object) = schema.as_object_mut() {
            object.entry("type").or_insert(serde_json::json!("object"));
            object.entry("properties").or_insert(serde_json::json!({}));
        }
        validate_open_badges_required_properties(&schema)?;
        ensure_schema_required_keys(&mut schema);
        Some(schema)
    } else {
        schema
    };

    if let Some(schema) = &schema {
        validate_json_schema(schema)?;
        if data_model == DataModel::OpenBadges3_0 {
            validate_open_badges_schema_no_array_types(schema)?;
            validate_open_badges_schema_properties(schema)?;
        }
    }

    if let Some(attributes) = &schema_properties_attributes {
        if !attributes.is_empty() {
            validate_schema_properties_attributes(schema.as_ref(), attributes)?;
        }
    }

    // Every leaf of an Open Badges 3.0 schema gets an attribute, non-removable for the required ones.
    let schema_properties_attributes = if data_model == DataModel::OpenBadges3_0 {
        if let Some(schema) = &schema {
            let required_paths = open_badges_required_leaf_paths();
            let mut attributes = schema_properties_attributes.unwrap_or_default();
            for key in collect_leaf_paths(schema) {
                let is_required = required_paths.contains(&key);
                let attribute = attributes.entry(key).or_insert(PropertyAttribute {
                    selectively_disclosable: false,
                    non_removable: false,
                    r#type: None,
                });
                attribute.non_removable = is_required;
            }
            Some(attributes)
        } else {
            schema_properties_attributes
        }
    } else {
        schema_properties_attributes.filter(|attributes| !attributes.is_empty())
    };

    Ok(TemplateCreated {
        template_id: template_id.into(),
        source_template_id,
        title,
        display: Box::new(display),
        data_model,
        holder_type,
        tags,
        status,
        visibility,
        credential_expiration,
        description,
        r#type,
        schema: Box::new(schema),
        schema_properties_attributes,
        holder_authorization,
        signing_algorithm,
        origin: origin.map(Box::new),
    })
}

#[must_use]
pub fn create_new_template(size: EventSize) -> TemplateDecider<CreateNewTemplate> {
    Decider::new(move |command: CreateNewTemplate, state: TemplateState| {
        let size = size.clone();
        async move {
            let template_id = command.template_id.clone();
            if state.created {
                return Err(TemplateAlreadyCreated(template_id.to_string()));
            }
            let event = TemplateEvent::Created(created(command)?);
            fitting(&size, &template_id, vec![event])
        }
    })
}

/// Declares the command that sets one field of a template, and its decider.
macro_rules! field_command {
    ($(#[$meta:meta])* $command:ident, $decider:ident, $field:ident: $ty:ty, $variant:ident, $operation:literal) => {
        $(#[$meta])*
        #[derive(Clone, Debug, Deserialize)]
        #[serde(deny_unknown_fields)]
        pub struct $command {
            pub template_id: Id,
            pub $field: $ty,
        }
        template_command!($command, $operation);

        #[must_use]
        pub fn $decider(size: EventSize) -> TemplateDecider<$command> {
            Decider::new(move |command: $command, state: TemplateState| {
                let size = size.clone();
                async move {
                    let template = require_template(&state, &command.template_id)?;
                    let events = decide_field(template, command.template_id.as_str(), Field::$variant(command.$field))?;
                    fitting(&size, &command.template_id, events)
                }
            })
        }
    };
}

field_command!(
    /// Replaces the title.
    UpdateTitle, update_title, title: String, Title, "library.templates.title.update"
);
field_command!(
    /// Replaces the display.
    UpdateDisplay, update_display, display: Display, Display, "library.templates.display.update"
);
field_command!(
    /// Replaces the tags.
    UpdateTags, update_tags, tags: Vec<String>, Tags, "library.templates.tags.update"
);
field_command!(
    /// Changes the status.
    UpdateStatus, update_status, status: Status, Status, "library.templates.status.update"
);
field_command!(
    /// Changes the visibility.
    UpdateVisibility, update_visibility, visibility: Visibility, Visibility, "library.templates.visibility.update"
);
field_command!(
    /// Replaces the description.
    UpdateDescription, update_description, description: String, Description, "library.templates.description.update"
);
field_command!(
    /// Replaces the credential types.
    UpdateType, update_type, r#type: Vec<String>, Type, "library.templates.types.update"
);
field_command!(
    /// Replaces the schema.
    UpdateSchema, update_schema, schema: Value, Schema, "library.templates.schema.update"
);
field_command!(
    /// Replaces the schema properties attributes.
    UpdateSchemaPropertiesAttributes,
    update_schema_properties_attributes,
    schema_properties_attributes: Attributes,
    SchemaPropertiesAttributes,
    "library.templates.schema_properties.update"
);
field_command!(
    /// Replaces the credential expiration.
    UpdateCredentialExpiration,
    update_credential_expiration,
    credential_expiration: Expiration,
    CredentialExpiration,
    "library.templates.credential_expiration.update"
);
field_command!(
    /// Replaces the holder authorization.
    UpdateHolderAuthorization,
    update_holder_authorization,
    holder_authorization: Authorization,
    HolderAuthorization,
    "library.templates.holder_authorization.update"
);
field_command!(
    /// Replaces the signing algorithm; `None` signs with the preferred signing algorithm again.
    UpdateSigningAlgorithm,
    update_signing_algorithm,
    signing_algorithm: Option<JwsAlgorithm>,
    SigningAlgorithm,
    "library.templates.signing_algorithm.update"
);
field_command!(
    /// Replaces the origin, or removes it with `None`.
    UpdateOrigin,
    update_origin,
    origin: Option<TemplateOrigin>,
    Origin,
    "library.templates.origin.update"
);

/// The fields `update-template` sets; a field that is `None` is kept.
#[derive(Clone, Debug, Default)]
pub struct TemplateChanges {
    pub title: Option<String>,
    pub display: Option<Display>,
    pub tags: Option<Vec<String>>,
    pub status: Option<Status>,
    pub visibility: Option<Visibility>,
    pub credential_expiration: Option<Expiration>,
    pub description: Option<String>,
    pub r#type: Option<Vec<String>>,
    pub schema: Option<Value>,
    pub schema_properties_attributes: Option<Attributes>,
    pub holder_authorization: Option<Authorization>,
    /// `Some(None)` signs with the preferred signing algorithm again, `None` keeps the signing algorithm.
    #[allow(
        clippy::option_option,
        reason = "absent keeps the algorithm, `null` clears it, as the request says"
    )]
    pub signing_algorithm: Option<Option<JwsAlgorithm>>,
    /// `Some(None)` removes the origin, `None` keeps it.
    #[allow(
        clippy::option_option,
        reason = "absent keeps the origin, `null` removes it, as the request says"
    )]
    pub origin: Option<Option<TemplateOrigin>>,
}

impl TemplateChanges {
    /// The operation names of the commands of the given fields, in the order in which the fields are decided.
    #[must_use]
    pub fn operations(&self) -> Vec<&'static str> {
        self.fields().iter().map(|(operation, _)| *operation).collect()
    }

    fn fields(&self) -> Vec<(&'static str, Field)> {
        let mut fields = Vec::new();
        let mut add = |operation, field: Option<Field>| fields.extend(field.map(|field| (operation, field)));
        add(UpdateTitle::OPERATION, self.title.clone().map(Field::Title));
        add(UpdateDisplay::OPERATION, self.display.clone().map(Field::Display));
        add(UpdateTags::OPERATION, self.tags.clone().map(Field::Tags));
        add(UpdateStatus::OPERATION, self.status.clone().map(Field::Status));
        add(
            UpdateVisibility::OPERATION,
            self.visibility.clone().map(Field::Visibility),
        );
        add(
            UpdateCredentialExpiration::OPERATION,
            self.credential_expiration.clone().map(Field::CredentialExpiration),
        );
        add(
            UpdateDescription::OPERATION,
            self.description.clone().map(Field::Description),
        );
        add(UpdateType::OPERATION, self.r#type.clone().map(Field::Type));
        add(UpdateSchema::OPERATION, self.schema.clone().map(Field::Schema));
        add(
            UpdateSchemaPropertiesAttributes::OPERATION,
            self.schema_properties_attributes
                .clone()
                .map(Field::SchemaPropertiesAttributes),
        );
        add(
            UpdateHolderAuthorization::OPERATION,
            self.holder_authorization.clone().map(Field::HolderAuthorization),
        );
        add(
            UpdateSigningAlgorithm::OPERATION,
            self.signing_algorithm.map(Field::SigningAlgorithm),
        );
        add(UpdateOrigin::OPERATION, self.origin.clone().map(Field::Origin));
        fields
    }
}

/// Updates the given fields of a template in one step: each field is decided as its own command decides it, in the
/// order of `POST /v0/update-template`, on the template the fields before it left. All events are written together,
/// or none.
#[derive(Clone, Debug, Deserialize)]
#[serde(from = "UpdateTemplateData")]
pub struct UpdateTemplate {
    pub template_id: Id,
    pub changes: TemplateChanges,
}

/// The data of `update-template` as the model gives it: the ID and the fields side by side.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateTemplateData {
    template_id: Id,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    display: Option<Display>,
    #[serde(default)]
    tags: Option<Vec<String>>,
    #[serde(default)]
    status: Option<Status>,
    #[serde(default)]
    visibility: Option<Visibility>,
    #[serde(default)]
    credential_expiration: Option<Expiration>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    r#type: Option<Vec<String>>,
    #[serde(default)]
    schema: Option<Value>,
    #[serde(default)]
    schema_properties_attributes: Option<Attributes>,
    #[serde(default)]
    holder_authorization: Option<Authorization>,
    #[serde(default, with = "::serde_with::rust::double_option")]
    #[allow(
        clippy::option_option,
        reason = "absent keeps the algorithm, `null` clears it, as the request says"
    )]
    signing_algorithm: Option<Option<JwsAlgorithm>>,
    #[serde(default, with = "::serde_with::rust::double_option")]
    #[allow(
        clippy::option_option,
        reason = "absent keeps the origin, `null` removes it, as the request says"
    )]
    origin: Option<Option<TemplateOrigin>>,
}

impl From<UpdateTemplateData> for UpdateTemplate {
    fn from(data: UpdateTemplateData) -> Self {
        Self {
            template_id: data.template_id,
            changes: TemplateChanges {
                title: data.title,
                display: data.display,
                tags: data.tags,
                status: data.status,
                visibility: data.visibility,
                credential_expiration: data.credential_expiration,
                description: data.description,
                r#type: data.r#type,
                schema: data.schema,
                schema_properties_attributes: data.schema_properties_attributes,
                holder_authorization: data.holder_authorization,
                signing_algorithm: data.signing_algorithm,
                origin: data.origin,
            },
        }
    }
}

impl CommandOperation for UpdateTemplate {
    fn operation_name(&self) -> &'static str {
        "library.templates.update"
    }
}

impl Command for UpdateTemplate {
    fn subject(&self) -> Subject {
        subject(&self.template_id)
    }

    fn preconditions(&self) -> Vec<Precondition> {
        vec![Precondition::on_state_read()]
    }
}

#[must_use]
pub fn update_template(size: EventSize) -> TemplateDecider<UpdateTemplate> {
    Decider::new(move |command: UpdateTemplate, state: TemplateState| {
        let size = size.clone();
        async move {
            let template_id = command.template_id.clone();
            let template = require_template(&state, &template_id)?;
            if let Some(Some(origin)) = &command.changes.origin {
                origin.validate()?;
            }
            let fields = command.changes.fields().into_iter().map(|(_, field)| field);
            let events = decide_fields(template, template_id.as_str(), fields, |_, _| true)?;
            fitting(&size, &template_id, events)
        }
    })
}

/// Replaces the public content and the origin of a template in one step.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplaceContent {
    pub template_id: Id,
    pub content: Box<PublicTemplateContent>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub origin: Option<TemplateOrigin>,
}
template_command!(ReplaceContent, "library.templates.content.replace");

/// Each field of the content is decided as its own command decides it; a field whose public content does not change
/// publishes nothing, but for a display whose name is emptied. The origin is always published, last.
#[must_use]
pub fn replace_content(size: EventSize) -> TemplateDecider<ReplaceContent> {
    Decider::new(move |command: ReplaceContent, state: TemplateState| {
        let size = size.clone();
        async move {
            let template = require_template(&state, &command.template_id)?;
            ensure_template_editable(&template.status)?;
            let PublicTemplateContent {
                title,
                description,
                display,
                data_model,
                holder_type,
                r#type,
                tags,
                credential_expiration,
                schema,
                schema_properties_attributes,
            } = *command.content;
            if data_model != template.data_model {
                return Err(DataModelImmutable);
            }
            if holder_type != template.holder_type {
                return Err(HolderTypeImmutable);
            }

            // Empty tags and an empty description clear the field; no schema keeps the kept one; no attributes clear
            // them, but for W3C VCDM 1.1, which never has any.
            let mut fields = vec![
                Field::Title(title),
                Field::Display(display),
                Field::Tags(tags.unwrap_or_default()),
                Field::CredentialExpiration(credential_expiration),
                Field::Description(description.unwrap_or_default()),
                Field::Type(r#type),
            ];
            fields.extend(schema.map(Field::Schema));
            let attributes = schema_properties_attributes.unwrap_or_default();
            if template.data_model != DataModel::W3CVcDataModelV1_1 || !attributes.is_empty() {
                fields.push(Field::SchemaPropertiesAttributes(attributes));
            }

            // A name equal to the title renders the same as an empty name, which shows the title. The event is kept
            // when the name is emptied, so that later titles show; it is not when the name is only spelled out, as
            // public content always does, since later titles would no longer show.
            let mut events = decide_fields(template, command.template_id.as_str(), fields, |before, after| {
                before.public_content() != after.public_content()
                    || (shows_title(after.display.as_ref()) && !shows_title(before.display.as_ref()))
            })?;
            if let Some(origin) = &command.origin {
                origin.validate()?;
            }
            events.push(TemplateEvent::OriginUpdated(OriginUpdated {
                template_id: command.template_id.to_string(),
                origin: command.origin,
            }));
            fitting(&size, &command.template_id, events)
        }
    })
}

/// Whether the name shown for `display` is the title of its template.
fn shows_title(display: Option<&Display>) -> bool {
    display.is_none_or(|display| display.name.trim().is_empty())
}

/// Deletes a template. Its events are kept.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteTemplate {
    pub template_id: Id,
}
template_command!(DeleteTemplate, "library.templates.delete");

#[must_use]
pub fn delete_template() -> TemplateDecider<DeleteTemplate> {
    Decider::new(|command: DeleteTemplate, state: TemplateState| async move {
        let template = require_template(&state, &command.template_id)?;
        ensure_template_can_be_deleted(&template.status)?;
        Ok(vec![TemplateEvent::Deleted(TemplateDeleted {
            template_id: command.template_id.to_string(),
        })])
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use architecturekit::testing::given;
    use architecturekit::ExecuteError;

    fn draft() -> TemplateEvent {
        TemplateEvent::Created(TemplateCreated {
            template_id: "template-1".to_string(),
            source_template_id: None,
            title: "Diploma".to_string(),
            display: Box::new(None),
            data_model: DataModel::W3CVcDataModelV2_0,
            holder_type: HolderType::Individual,
            tags: None,
            status: Status::Draft,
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

    /// A logo too large for an event is refused before anything is written.
    #[tokio::test]
    async fn refuses_a_display_too_large_for_an_event() {
        let command = UpdateDisplay {
            template_id: Id::new("template-1").unwrap(),
            display: Display {
                name: String::new(),
                logo: Some(crate::values::Logo {
                    uri: format!("data:image/png;base64,{}", "A".repeat(64 * 1024)),
                    alt_text: None,
                }),
            },
        };
        given(&update_display(EventSize::new("https://unicore.test")), [draft()])
            .when(command)
            .await
            .then_failed_matching(|error| matches!(error, ExecuteError::Decider(TemplateTooLarge)));
    }

    /// The fields of `update-template` are authorized in the order in which they are decided.
    #[test]
    fn names_the_operations_of_its_fields_in_order() {
        let changes = TemplateChanges {
            origin: Some(None),
            title: Some("Diploma".to_string()),
            visibility: Some(Visibility::Public),
            ..TemplateChanges::default()
        };
        assert_eq!(
            changes.operations(),
            [
                UpdateTitle::OPERATION,
                UpdateVisibility::OPERATION,
                UpdateOrigin::OPERATION
            ]
        );
    }
}
