use std::collections::HashMap;

use cqrs_es::test::TestFramework;
use rstest::rstest;

use super::test_utils::*;
use super::*;

type TemplateTestFramework = TestFramework<Template>;

fn template_created_event_with_status(template_id: &str, status: Status) -> TemplateEvent {
    TemplateEvent::TemplateCreated {
        template_id: template_id.to_string(),
        source_template_id: None,
        title: "Test".to_string(),
        display: Box::new(None),
        data_model: DataModel::W3CVcDataModelV1_1,
        holder_type: HolderType::Individual,
        modified_at: test_utils::modified_at(),
        tags: None,
        status,
        visibility: Visibility::Private,
        credential_expiration: Expiration::default(),
        description: None,
        r#type: vec![],
        schema: Box::new(None),
        schema_properties_attributes: None,
        holder_authorization: Authorization::default(),
        signing_algorithm: None,
        origin: None,
    }
}

#[allow(clippy::too_many_arguments)]
#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_create_template(
    template_id: String,
    title: String,
    display: Option<Display>,
    data_model: DataModel,
    holder_type: HolderType,
    modified_at: String,
    tags: Option<Vec<String>>,
    status: Status,
    visibility: Visibility,
    description: Option<String>,
    r#type: Vec<String>,
    schema: Option<serde_json::Value>,
    schema_properties_attributes: Option<HashMap<String, PropertyAttribute>>,
) {
    TemplateTestFramework::with(())
        .given_no_previous_events()
        .when_async(TemplateCommand::CreateNewTemplate {
            template_id: template_id.clone(),
            source_template_id: None,
            title: title.clone(),
            display: Box::new(display.clone()),
            data_model: data_model.clone(),
            holder_type: holder_type.clone(),
            tags: tags.clone(),
            status: status.clone(),
            visibility: visibility.clone(),
            credential_expiration: None,
            description: description.clone(),
            r#type: r#type.clone(),
            schema: Box::new(schema.clone()),
            schema_properties_attributes: schema_properties_attributes.clone(),
            holder_authorization: Authorization::default(),
            signing_algorithm: None,
            origin: None,
        })
        .await
        .then_expect_events(vec![TemplateEvent::TemplateCreated {
            template_id,
            source_template_id: None,
            title,
            display: Box::new(display),
            data_model,
            holder_type,
            modified_at,
            tags,
            status,
            visibility,
            credential_expiration: Expiration::default(),
            description,
            r#type,
            schema: Box::new(schema),
            schema_properties_attributes,
            holder_authorization: Authorization::default(),
            signing_algorithm: None,
            origin: None,
        }])
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_create_template_without_title(template_id: String) {
    TemplateTestFramework::with(())
        .given_no_previous_events()
        .when_async(TemplateCommand::CreateNewTemplate {
            template_id,
            source_template_id: None,
            title: String::new(),
            display: Box::new(None),
            data_model: DataModel::W3CVcDataModelV1_1,
            holder_type: HolderType::Individual,
            tags: None,
            status: Status::Draft,
            visibility: Visibility::Private,
            credential_expiration: None,
            description: None,
            r#type: vec![],
            schema: Box::new(None),
            schema_properties_attributes: None,
            holder_authorization: Authorization::default(),
            signing_algorithm: None,
            origin: None,
        })
        .await
        .then_expect_error_message("A title is required when creating or updating a template")
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_create_template_with_empty_title(template_id: String) {
    TemplateTestFramework::with(())
        .given_no_previous_events()
        .when_async(TemplateCommand::CreateNewTemplate {
            template_id,
            source_template_id: None,
            title: "".to_string(),
            display: Box::new(None),
            data_model: DataModel::W3CVcDataModelV1_1,
            holder_type: HolderType::Individual,
            tags: None,
            status: Status::Draft,
            visibility: Visibility::Private,
            credential_expiration: None,
            description: None,
            r#type: vec![],
            schema: Box::new(None),
            schema_properties_attributes: None,
            holder_authorization: Authorization::default(),
            signing_algorithm: None,
            origin: None,
        })
        .await
        .then_expect_error_message("A title is required when creating or updating a template")
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_create_template_rejects_archived_status_on_create(template_id: String) {
    TemplateTestFramework::with(())
        .given_no_previous_events()
        .when_async(TemplateCommand::CreateNewTemplate {
            template_id,
            source_template_id: None,
            title: "Test".to_string(),
            display: Box::new(None),
            data_model: DataModel::W3CVcDataModelV1_1,
            holder_type: HolderType::Individual,
            tags: None,
            status: Status::Archived,
            visibility: Visibility::Private,
            credential_expiration: None,
            description: None,
            r#type: vec![],
            schema: Box::new(None),
            schema_properties_attributes: None,
            holder_authorization: Authorization::default(),
            signing_algorithm: None,
            origin: None,
        })
        .await
        .then_expect_error_message("Invalid status on create: only Draft or Published are allowed")
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_update_title_with_empty_string(template_id: String) {
    TemplateTestFramework::with(())
        .given(vec![TemplateEvent::TemplateCreated {
            template_id: template_id.clone(),
            source_template_id: None,
            title: "Original".to_string(),
            display: Box::new(None),
            data_model: DataModel::W3CVcDataModelV1_1,
            holder_type: HolderType::Individual,
            modified_at: test_utils::modified_at(),
            tags: None,
            status: Status::Draft,
            visibility: Visibility::Private,
            credential_expiration: Expiration::default(),
            description: None,
            r#type: vec![],
            schema: Box::new(None),
            schema_properties_attributes: None,
            holder_authorization: Authorization::default(),
            signing_algorithm: None,
            origin: None,
        }])
        .when_async(TemplateCommand::UpdateTitle {
            template_id,
            title: "   ".to_string(),
        })
        .await
        .then_expect_error_message("A title is required when creating or updating a template")
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_update_display_keeps_empty_name_instead_of_materializing_the_title(template_id: String) {
    let logo = Logo {
        uri: "https://example.com/logo.png".to_string(),
        alt_text: None,
    };

    TemplateTestFramework::with(())
        .given(vec![TemplateEvent::TemplateCreated {
            template_id: template_id.clone(),
            source_template_id: None,
            title: "Diploma".to_string(),
            display: Box::new(None),
            data_model: DataModel::W3CVcDataModelV1_1,
            holder_type: HolderType::Individual,
            modified_at: test_utils::modified_at(),
            tags: None,
            status: Status::Draft,
            visibility: Visibility::Private,
            credential_expiration: Expiration::default(),
            description: None,
            r#type: vec![],
            schema: Box::new(None),
            schema_properties_attributes: None,
            holder_authorization: Authorization::default(),
            signing_algorithm: None,
            origin: None,
        }])
        .when_async(TemplateCommand::UpdateDisplay {
            template_id: template_id.clone(),
            display: Display {
                name: String::new(),
                logo: Some(logo.clone()),
            },
        })
        .await
        .then_expect_events(vec![TemplateEvent::DisplayUpdated {
            template_id,
            display: Display {
                name: String::new(),
                logo: Some(logo),
            },
            modified_at: test_utils::modified_at(),
        }])
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_update_title_on_archived_template_is_rejected(template_id: String) {
    TemplateTestFramework::with(())
        .given(vec![template_created_event_with_status(&template_id, Status::Archived)])
        .when_async(TemplateCommand::UpdateTitle {
            template_id,
            title: "Updated title".to_string(),
        })
        .await
        .then_expect_error_message("Archived templates are immutable except for status changes")
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_update_status_from_published_to_draft_is_rejected(template_id: String) {
    TemplateTestFramework::with(())
        .given(vec![template_created_event_with_status(
            &template_id,
            Status::Published,
        )])
        .when_async(TemplateCommand::UpdateStatus {
            template_id,
            status: Status::Draft,
        })
        .await
        .then_expect_error_message(
            "Invalid status transition: cannot transition template status from `published` to `draft`",
        )
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_update_status_from_archived_to_published_is_allowed(template_id: String) {
    TemplateTestFramework::with(())
        .given(vec![template_created_event_with_status(&template_id, Status::Archived)])
        .when_async(TemplateCommand::UpdateStatus {
            template_id: template_id.clone(),
            status: Status::Published,
        })
        .await
        .then_expect_events(vec![TemplateEvent::StatusUpdated {
            template_id,
            status: Status::Published,
            modified_at: test_utils::modified_at(),
        }])
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_update_tags_normalizes_input(template_id: String) {
    TemplateTestFramework::with(())
        .given(vec![template_created_event_with_status(&template_id, Status::Draft)])
        .when_async(TemplateCommand::UpdateTags {
            template_id: template_id.clone(),
            tags: vec![
                " alpha ".to_string(),
                "".to_string(),
                "beta".to_string(),
                "alpha".to_string(),
                "beta ".to_string(),
            ],
        })
        .await
        .then_expect_events(vec![TemplateEvent::TagsUpdated {
            template_id,
            tags: vec!["alpha".to_string(), "beta".to_string()],
            modified_at: test_utils::modified_at(),
        }])
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_update_description_trims_whitespace(template_id: String) {
    TemplateTestFramework::with(())
        .given(vec![template_created_event_with_status(&template_id, Status::Draft)])
        .when_async(TemplateCommand::UpdateDescription {
            template_id: template_id.clone(),
            description: "  trimmed description  ".to_string(),
        })
        .await
        .then_expect_events(vec![TemplateEvent::DescriptionUpdated {
            template_id,
            description: "trimmed description".to_string(),
            modified_at: test_utils::modified_at(),
        }])
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_update_type_normalizes_standard_input(template_id: String) {
    TemplateTestFramework::with(())
        .given(vec![TemplateEvent::TemplateCreated {
            template_id: template_id.clone(),
            source_template_id: None,
            title: "Test".to_string(),
            display: Box::new(None),
            data_model: DataModel::W3CVcDataModelV2_0,
            holder_type: HolderType::Individual,
            modified_at: test_utils::modified_at(),
            tags: None,
            status: Status::Draft,
            visibility: Visibility::Private,
            credential_expiration: Expiration::default(),
            description: None,
            r#type: vec!["VerifiableCredential".to_string()],
            schema: Box::new(None),
            schema_properties_attributes: None,
            holder_authorization: Authorization::default(),
            signing_algorithm: None,
            origin: None,
        }])
        .when_async(TemplateCommand::UpdateType {
            template_id: template_id.clone(),
            r#type: vec![
                "ExampleCredential".to_string(),
                "VerifiableCredential".to_string(),
                "ExampleCredential".to_string(),
                "".to_string(),
            ],
        })
        .await
        .then_expect_events(vec![TemplateEvent::TypeUpdated {
            template_id,
            r#type: vec!["VerifiableCredential".to_string(), "ExampleCredential".to_string()],
            modified_at: test_utils::modified_at(),
        }])
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_update_type_rejects_conflicting_open_badges_subtypes(template_id: String) {
    TemplateTestFramework::with(())
        .given(vec![TemplateEvent::TemplateCreated {
            template_id: template_id.clone(),
            source_template_id: None,
            title: "Open Badges Test".to_string(),
            display: Box::new(None),
            data_model: DataModel::OpenBadges3_0,
            holder_type: HolderType::Individual,
            modified_at: test_utils::modified_at(),
            tags: None,
            status: Status::Draft,
            visibility: Visibility::Private,
            credential_expiration: Expiration::default(),
            description: None,
            r#type: vec!["VerifiableCredential".to_string(), "OpenBadgeCredential".to_string()],
            schema: Box::new(Some(serde_json::json!({
                "type": "object",
                "properties": {
                    "achievement": {
                        "type": "object",
                        "properties": {
                            "name": { "type": "string" },
                            "description": { "type": "string" },
                            "criteria": {
                                "type": "object",
                                "properties": {
                                    "narrative": { "type": "string" }
                                }
                            }
                        }
                    }
                }
            }))),
            schema_properties_attributes: None,
            holder_authorization: Authorization::default(),
            signing_algorithm: None,
            origin: None,
        }])
        .when_async(TemplateCommand::UpdateType {
            template_id,
            r#type: vec![
                "VerifiableCredential".to_string(),
                "OpenBadgeCredential".to_string(),
                "AchievementCredential".to_string(),
            ],
        })
        .await
        .then_expect_error_message(
            "Invalid type: OpenBadges type cannot include both `OpenBadgeCredential` and `AchievementCredential`",
        )
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_update_credential_expiration_emits_event(template_id: String) {
    TemplateTestFramework::with(())
        .given(vec![template_created_event_with_status(&template_id, Status::Draft)])
        .when_async(TemplateCommand::UpdateCredentialExpiration {
            template_id: template_id.clone(),
            credential_expiration: Expiration::Duration("P30D".to_string()),
        })
        .await
        .then_expect_events(vec![TemplateEvent::CredentialExpirationUpdated {
            template_id,
            credential_expiration: Expiration::Duration("P30D".to_string()),
            modified_at: test_utils::modified_at(),
        }])
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_update_credential_expiration_rejects_invalid_iso8601(template_id: String) {
    TemplateTestFramework::with(())
        .given(vec![template_created_event_with_status(&template_id, Status::Draft)])
        .when_async(TemplateCommand::UpdateCredentialExpiration {
            template_id,
            credential_expiration: Expiration::Duration("30 days".to_string()),
        })
        .await
        .then_expect_error_message("Invalid expiration value: `30 days` is not a valid ISO 8601 duration")
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_create_open_badges_template_rejects_extra_types(template_id: String) {
    TemplateTestFramework::with(())
        .given_no_previous_events()
        .when_async(TemplateCommand::CreateNewTemplate {
            template_id: template_id.clone(),
            source_template_id: None,
            title: "OB with extra types".to_string(),
            display: Box::new(None),
            data_model: DataModel::OpenBadges3_0,
            holder_type: HolderType::Individual,
            tags: None,
            status: Status::Draft,
            visibility: Visibility::Private,
            credential_expiration: None,
            description: None,
            r#type: vec![
                "VerifiableCredential".to_string(),
                "OpenBadgeCredential".to_string(),
                "ExtraType".to_string(),
            ],
            schema: Box::new(Some(serde_json::json!({
                "type": "object",
                "properties": {
                    "achievement": {
                        "type": "object",
                        "properties": {
                            "name": { "type": "string" },
                            "description": { "type": "string" },
                            "criteria": {
                                "type": "object",
                                "properties": {
                                    "narrative": { "type": "string" }
                                }
                            }
                        }
                    }
                }
            }))),
            schema_properties_attributes: None,
            holder_authorization: Authorization::default(),
            signing_algorithm: None,
            origin: None,
        })
        .await
        .then_expect_error_message("Invalid type: OpenBadges type includes disallowed extra entries: [ExtraType]")
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_update_status_reject_invalid_archived_to_draft(template_id: String) {
    TemplateTestFramework::with(())
        .given(vec![TemplateEvent::TemplateCreated {
            template_id: template_id.clone(),
            source_template_id: None,
            title: "Test".to_string(),
            display: Box::new(None),
            data_model: DataModel::W3CVcDataModelV2_0,
            holder_type: HolderType::Individual,
            modified_at: test_utils::modified_at(),
            tags: None,
            status: Status::Archived,
            visibility: Visibility::Private,
            credential_expiration: Expiration::default(),
            description: None,
            r#type: vec!["VerifiableCredential".to_string()],
            schema: Box::new(None),
            schema_properties_attributes: None,
            holder_authorization: Authorization::default(),
            signing_algorithm: None,
            origin: None,
        }])
        .when_async(TemplateCommand::UpdateStatus {
            template_id,
            status: Status::Draft,
        })
        .await
        .then_expect_error_message(
            "Invalid status transition: cannot transition template status from `archived` to `draft`",
        )
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_create_open_badges_template_missing_required_achievement_properties(template_id: String) {
    TemplateTestFramework::with(())
        .given_no_previous_events()
        .when_async(TemplateCommand::CreateNewTemplate {
            template_id: template_id.clone(),
            source_template_id: None,
            title: "OB Missing Props".to_string(),
            display: Box::new(None),
            data_model: DataModel::OpenBadges3_0,
            holder_type: HolderType::Individual,
            tags: None,
            status: Status::Draft,
            visibility: Visibility::Private,
            credential_expiration: None,
            description: None,
            r#type: vec![
                "VerifiableCredential".to_string(),
                "OpenBadgeCredential".to_string(),
            ],
            schema: Box::new(Some(serde_json::json!({
                "type": "object",
                "properties": {
                    "achievement": {
                        "type": "object",
                        "properties": {
                            "description": { "type": "string" }
                        }
                    }
                }
            }))),
            schema_properties_attributes: None,
            holder_authorization: Authorization::default(),
            signing_algorithm: None,
            origin: None,
        }).await
        .then_expect_error_message(
            "Missing required OpenBadges 3.0 schema properties: The following required fields must be present in the schema for OpenBadges 3.0 templates: [/achievement/criteria, /achievement/name]"
        )
}

#[rstest]
#[case::array(serde_json::json!({ "type": "array" }))]
#[case::array_in_type_list(serde_json::json!({ "type": ["array", "null"] }))]
#[serial_test::serial]
#[tokio::test]
async fn test_create_open_badges_template_with_array_type_in_schema(
    template_id: String,
    #[case] tags: serde_json::Value,
) {
    TemplateTestFramework::with(())
        .given_no_previous_events()
        .when_async(TemplateCommand::CreateNewTemplate {
            template_id: template_id.clone(),
            source_template_id: None,
            title: "OB with array type".to_string(),
            display: Box::new(None),
            data_model: DataModel::OpenBadges3_0,
            holder_type: HolderType::Individual,
            tags: None,
            status: Status::Draft,
            visibility: Visibility::Private,
            credential_expiration: None,
            description: None,
            r#type: vec![
                "VerifiableCredential".to_string(),
                "OpenBadgeCredential".to_string(),
            ],
            schema: Box::new(Some(serde_json::json!({
                "type": "object",
                "properties": {
                    "achievement": {
                        "type": "object",
                        "properties": {
                            "name": { "type": "string" },
                            "description": { "type": "string" },
                            "criteria": {
                                "type": "object",
                                "properties": {
                                    "narrative": { "type": "string" },
                                    "tags": tags
                                }
                            }
                        }
                    }
                }
            }))),
            schema_properties_attributes: None,
            holder_authorization: Authorization::default(),
            signing_algorithm: None,
            origin: None,
        }).await
        .then_expect_error_message(
            "Invalid JSON Schema: Array types are not supported in Open Badges template schemas. Define only object and scalar fields."
        )
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_delete_template_from_published_requires_archive_first(template_id: String) {
    TemplateTestFramework::with(())
        .given(vec![template_created_event_with_status(
            &template_id,
            Status::Published,
        )])
        .when_async(TemplateCommand::DeleteTemplate { template_id })
        .await
        .then_expect_error_message("Published templates must be archived before they can be deleted")
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_delete_template_from_archived_is_allowed(template_id: String) {
    TemplateTestFramework::with(())
        .given(vec![template_created_event_with_status(&template_id, Status::Archived)])
        .when_async(TemplateCommand::DeleteTemplate {
            template_id: template_id.clone(),
        })
        .await
        .then_expect_events(vec![TemplateEvent::TemplateDeleted { template_id }])
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_deleted_template_status_is_terminal(template_id: String) {
    TemplateTestFramework::with(())
        .given(vec![
            template_created_event_with_status(&template_id, Status::Draft),
            TemplateEvent::TemplateDeleted {
                template_id: template_id.clone(),
            },
        ])
        .when_async(TemplateCommand::UpdateStatus {
            template_id,
            status: Status::Published,
        })
        .await
        .then_expect_error_message("Deleted templates are terminal and cannot be changed")
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_create_template_with_invalid_schema(template_id: String) {
    let invalid_schema = serde_json::json!({
        "type": "not_a_valid_type"
    });

    TemplateTestFramework::with(())
        .given_no_previous_events()
        .when_async(TemplateCommand::CreateNewTemplate {
            template_id,
            source_template_id: None,
            title: "Test".to_string(),
            display: Box::new(None),
            data_model: DataModel::W3CVcDataModelV1_1,
            holder_type: HolderType::Individual,
            tags: None,
            status: Status::Draft,
            visibility: Visibility::Private,
            credential_expiration: None,
            description: None,
            r#type: vec![],
            schema: Box::new(Some(invalid_schema)),
            schema_properties_attributes: None,
            holder_authorization: Authorization::default(),
            signing_algorithm: None,
            origin: None,
        }).await
        .then_expect_error_message("Invalid JSON Schema: \"not_a_valid_type\" is not valid under any of the schemas listed in the 'anyOf' keyword")
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_create_template_with_no_schema(template_id: String) {
    TemplateTestFramework::with(())
        .given_no_previous_events()
        .when_async(TemplateCommand::CreateNewTemplate {
            template_id: template_id.clone(),
            source_template_id: None,
            title: "Test".to_string(),
            display: Box::new(None),
            data_model: DataModel::W3CVcDataModelV1_1,
            holder_type: HolderType::Individual,
            tags: None,
            status: Status::Draft,
            visibility: Visibility::Private,
            credential_expiration: None,
            description: None,
            r#type: vec![],
            schema: Box::new(None),
            schema_properties_attributes: None,
            holder_authorization: Authorization::default(),
            signing_algorithm: None,
            origin: None,
        })
        .await
        .then_expect_events(vec![TemplateEvent::TemplateCreated {
            template_id,
            source_template_id: None,
            title: "Test".to_string(),
            display: Box::new(None),
            data_model: DataModel::W3CVcDataModelV1_1,
            holder_type: HolderType::Individual,
            modified_at: test_utils::modified_at(),
            tags: None,
            status: Status::Draft,
            visibility: Visibility::Private,
            credential_expiration: Expiration::default(),
            description: None,
            r#type: vec!["VerifiableCredential".to_string()],
            schema: Box::new(None),
            schema_properties_attributes: None,
            holder_authorization: Authorization::default(),
            signing_algorithm: None,
            origin: None,
        }])
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_update_schema_with_invalid_schema(template_id: String) {
    let invalid_schema = serde_json::json!({
        "type": "not_a_valid_type"
    });

    TemplateTestFramework::with(())
        .given(vec![TemplateEvent::TemplateCreated {
            template_id: template_id.clone(),
            source_template_id: None,
            title: "Test".to_string(),
            display: Box::new(None),
            data_model: DataModel::W3CVcDataModelV1_1,
            holder_type: HolderType::Individual,
            modified_at: test_utils::modified_at(),
            tags: None,
            status: Status::Draft,
            visibility: Visibility::Private,
            credential_expiration: Expiration::default(),
            description: None,
            r#type: vec![],
            schema: Box::new(None),
            schema_properties_attributes: None,
            holder_authorization: Authorization::default(),
            signing_algorithm: None,
            origin: None,
        }])
        .when_async(TemplateCommand::UpdateSchema {
            template_id,
            schema: invalid_schema,
        }).await
        .then_expect_error_message("Invalid JSON Schema: \"not_a_valid_type\" is not valid under any of the schemas listed in the 'anyOf' keyword")
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_update_schema_with_valid_schema(template_id: String) {
    let valid_schema = serde_json::json!({
        "type": "object",
        "properties": {
            "name": { "type": "string" }
        }
    });

    TemplateTestFramework::with(())
        .given(vec![TemplateEvent::TemplateCreated {
            template_id: template_id.clone(),
            source_template_id: None,
            title: "Test".to_string(),
            display: Box::new(None),
            data_model: DataModel::W3CVcDataModelV1_1,
            holder_type: HolderType::Individual,
            modified_at: test_utils::modified_at(),
            tags: None,
            status: Status::Draft,
            visibility: Visibility::Private,
            credential_expiration: Expiration::default(),
            description: None,
            r#type: vec![],
            schema: Box::new(None),
            schema_properties_attributes: None,
            holder_authorization: Authorization::default(),
            signing_algorithm: None,
            origin: None,
        }])
        .when_async(TemplateCommand::UpdateSchema {
            template_id: template_id.clone(),
            schema: valid_schema,
        })
        .await
        .then_expect_events(vec![TemplateEvent::SchemaUpdated {
            template_id,
            schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "name": { "type": "string" }
                }
            }),
            modified_at: test_utils::modified_at(),
        }])
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_create_template_with_invalid_schema_properties_attributes(template_id: String) {
    let schema = serde_json::json!({
        "type": "object",
        "properties": {
            "name": { "type": "string" }
        }
    });

    let mut attrs = HashMap::new();
    attrs.insert(
        "nonexistent".to_string(),
        PropertyAttribute {
            selectively_disclosable: true,
            non_removable: false,
            r#type: None,
        },
    );

    TemplateTestFramework::with(())
        .given_no_previous_events()
        .when_async(TemplateCommand::CreateNewTemplate {
            template_id,
            source_template_id: None,
            title: "Test".to_string(),
            display: Box::new(None),
            data_model: DataModel::W3CVcDataModelV2_0,
            holder_type: HolderType::Individual,
            tags: None,
            status: Status::Draft,
            visibility: Visibility::Private,
            credential_expiration: None,
            description: None,
            r#type: vec![],
            schema: Box::new(Some(schema)),
            schema_properties_attributes: Some(attrs),
            holder_authorization: Authorization::default(),
            signing_algorithm: None,
            origin: None,
        }).await
        .then_expect_error_message("Invalid schema_properties_attributes key(s): The following keys do not match any field in schema.properties: [nonexistent]")
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_create_template_with_attributes_but_no_schema(template_id: String) {
    let mut attrs = HashMap::new();
    attrs.insert(
        "name".to_string(),
        PropertyAttribute {
            selectively_disclosable: true,
            non_removable: false,
            r#type: None,
        },
    );

    TemplateTestFramework::with(())
        .given_no_previous_events()
        .when_async(TemplateCommand::CreateNewTemplate {
            template_id,
            source_template_id: None,
            title: "Test".to_string(),
            display: Box::new(None),
            data_model: DataModel::W3CVcDataModelV2_0,
            holder_type: HolderType::Individual,
            tags: None,
            status: Status::Draft,
            visibility: Visibility::Private,
            credential_expiration: None,
            description: None,
            r#type: vec![],
            schema: Box::new(None),
            schema_properties_attributes: Some(attrs),
            holder_authorization: Authorization::default(),
            signing_algorithm: None,
            origin: None,
        }).await
        .then_expect_error_message("Invalid schema_properties_attributes key(s): The following keys do not match any field in schema.properties: [name]")
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_create_template_rejects_schema_properties_attributes_for_vc_1_1(template_id: String) {
    let schema = serde_json::json!({
        "type": "object",
        "properties": {
            "name": { "type": "string" }
        }
    });

    let mut attrs = HashMap::new();
    attrs.insert(
        "/name".to_string(),
        PropertyAttribute {
            selectively_disclosable: true,
            non_removable: false,
            r#type: None,
        },
    );

    TemplateTestFramework::with(())
        .given_no_previous_events()
        .when_async(TemplateCommand::CreateNewTemplate {
            template_id,
            source_template_id: None,
            title: "Test".to_string(),
            display: Box::new(None),
            data_model: DataModel::W3CVcDataModelV1_1,
            holder_type: HolderType::Individual,
            tags: None,
            status: Status::Draft,
            visibility: Visibility::Private,
            credential_expiration: None,
            description: None,
            r#type: vec![],
            schema: Box::new(Some(schema)),
            schema_properties_attributes: Some(attrs),
            holder_authorization: Authorization::default(),
            signing_algorithm: None,
            origin: None,
        })
        .await
        .then_expect_error_message("schemaPropertiesAttributes are not allowed for W3C VC 1.1 templates")
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_update_field_attributes_with_invalid_keys(template_id: String) {
    let schema = serde_json::json!({
        "type": "object",
        "properties": {
            "name": { "type": "string" }
        }
    });

    let mut attrs = HashMap::new();
    attrs.insert(
        "nonexistent".to_string(),
        PropertyAttribute {
            selectively_disclosable: true,
            non_removable: false,
            r#type: None,
        },
    );

    TemplateTestFramework::with(())
        .given(vec![TemplateEvent::TemplateCreated {
            template_id: template_id.clone(),
            source_template_id: None,
            title: "Test".to_string(),
            display: Box::new(None),
            data_model: DataModel::W3CVcDataModelV2_0,
            holder_type: HolderType::Individual,
            modified_at: test_utils::modified_at(),
            tags: None,
            status: Status::Draft,
            visibility: Visibility::Private,
            credential_expiration: Expiration::default(),
            description: None,
            r#type: vec![],
            schema: Box::new(Some(schema)),
            schema_properties_attributes: None,
            holder_authorization: Authorization::default(),
            signing_algorithm: None,
            origin: None,
        }])
        .when_async(TemplateCommand::UpdateSchemaPropertiesAttributes {
            template_id,
            schema_properties_attributes: attrs,
        }).await
        .then_expect_error_message("Invalid schema_properties_attributes key(s): The following keys do not match any field in schema.properties: [nonexistent]")
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_update_field_attributes_with_no_schema(template_id: String) {
    let mut attrs = HashMap::new();
    attrs.insert(
        "name".to_string(),
        PropertyAttribute {
            selectively_disclosable: true,
            non_removable: false,
            r#type: None,
        },
    );

    TemplateTestFramework::with(())
        .given(vec![TemplateEvent::TemplateCreated {
            template_id: template_id.clone(),
            source_template_id: None,
            title: "Test".to_string(),
            display: Box::new(None),
            data_model: DataModel::W3CVcDataModelV2_0,
            holder_type: HolderType::Individual,
            modified_at: test_utils::modified_at(),
            tags: None,
            status: Status::Draft,
            visibility: Visibility::Private,
            credential_expiration: Expiration::default(),
            description: None,
            r#type: vec![],
            schema: Box::new(None),
            schema_properties_attributes: None,
            holder_authorization: Authorization::default(),
            signing_algorithm: None,
            origin: None,
        }])
        .when_async(TemplateCommand::UpdateSchemaPropertiesAttributes {
            template_id,
            schema_properties_attributes: attrs,
        }).await
        .then_expect_error_message("Invalid schema_properties_attributes key(s): The following keys do not match any field in schema.properties: [name]")
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_update_field_attributes_rejected_for_vc_1_1(template_id: String) {
    let schema = serde_json::json!({
        "type": "object",
        "properties": {
            "name": { "type": "string" }
        }
    });

    let mut attrs = HashMap::new();
    attrs.insert(
        "/name".to_string(),
        PropertyAttribute {
            selectively_disclosable: true,
            non_removable: false,
            r#type: None,
        },
    );

    TemplateTestFramework::with(())
        .given(vec![TemplateEvent::TemplateCreated {
            template_id: template_id.clone(),
            source_template_id: None,
            title: "Test".to_string(),
            display: Box::new(None),
            data_model: DataModel::W3CVcDataModelV1_1,
            holder_type: HolderType::Individual,
            modified_at: test_utils::modified_at(),
            tags: None,
            status: Status::Draft,
            visibility: Visibility::Private,
            credential_expiration: Expiration::default(),
            description: None,
            r#type: vec![],
            schema: Box::new(Some(schema)),
            schema_properties_attributes: None,
            holder_authorization: Authorization::default(),
            signing_algorithm: None,
            origin: None,
        }])
        .when_async(TemplateCommand::UpdateSchemaPropertiesAttributes {
            template_id,
            schema_properties_attributes: attrs,
        })
        .await
        .then_expect_error_message("schemaPropertiesAttributes are not allowed for W3C VC 1.1 templates")
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_update_field_attributes_rejects_duplicate_trimmed_keys(template_id: String) {
    let schema = serde_json::json!({
        "type": "object",
        "properties": {
            "name": { "type": "string" }
        }
    });

    let mut attrs = HashMap::new();
    attrs.insert(
        "/name".to_string(),
        PropertyAttribute {
            selectively_disclosable: true,
            non_removable: false,
            r#type: None,
        },
    );
    attrs.insert(
        " /name ".to_string(),
        PropertyAttribute {
            selectively_disclosable: false,
            non_removable: false,
            r#type: None,
        },
    );

    TemplateTestFramework::with(())
        .given(vec![TemplateEvent::TemplateCreated {
            template_id: template_id.clone(),
            source_template_id: None,
            title: "Test".to_string(),
            display: Box::new(None),
            data_model: DataModel::W3CVcDataModelV2_0,
            holder_type: HolderType::Individual,
            modified_at: test_utils::modified_at(),
            tags: None,
            status: Status::Draft,
            visibility: Visibility::Private,
            credential_expiration: Expiration::default(),
            description: None,
            r#type: vec![],
            schema: Box::new(Some(schema)),
            schema_properties_attributes: None,
            holder_authorization: Authorization::default(),
            signing_algorithm: None,
            origin: None,
        }])
        .when_async(TemplateCommand::UpdateSchemaPropertiesAttributes {
            template_id,
            schema_properties_attributes: attrs,
        })
        .await
        .then_expect_error_message("Duplicate schemaPropertiesAttributes key after trimming: `/name`")
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_update_schema_prunes_attributes(template_id: String) {
    let original_schema = serde_json::json!({
        "type": "object",
        "properties": {
            "name": { "type": "string" },
            "age": { "type": "integer" }
        }
    });

    let mut attrs = HashMap::new();
    attrs.insert(
        "/name".to_string(),
        PropertyAttribute {
            selectively_disclosable: true,
            non_removable: false,
            r#type: None,
        },
    );
    attrs.insert(
        "/age".to_string(),
        PropertyAttribute {
            selectively_disclosable: false,
            non_removable: false,
            r#type: None,
        },
    );

    let new_schema = serde_json::json!({
        "type": "object",
        "properties": {
            "name": { "type": "string" }
        }
    });

    let mut expected_attrs = HashMap::new();
    expected_attrs.insert(
        "/name".to_string(),
        PropertyAttribute {
            selectively_disclosable: true,
            non_removable: false,
            r#type: None,
        },
    );

    TemplateTestFramework::with(())
        .given(vec![TemplateEvent::TemplateCreated {
            template_id: template_id.clone(),
            source_template_id: None,
            title: "Test".to_string(),
            display: Box::new(None),
            data_model: DataModel::W3CVcDataModelV1_1,
            holder_type: HolderType::Individual,
            modified_at: test_utils::modified_at(),
            tags: None,
            status: Status::Draft,
            visibility: Visibility::Private,
            credential_expiration: Expiration::default(),
            description: None,
            r#type: vec![],
            schema: Box::new(Some(original_schema)),
            schema_properties_attributes: Some(attrs),
            holder_authorization: Authorization::default(),
            signing_algorithm: None,
            origin: None,
        }])
        .when_async(TemplateCommand::UpdateSchema {
            template_id: template_id.clone(),
            schema: new_schema.clone(),
        })
        .await
        .then_expect_events(vec![
            TemplateEvent::SchemaUpdated {
                template_id: template_id.clone(),
                schema: serde_json::json!({
                    "type": "object",
                    "properties": { "name": { "type": "string" } }
                }),
                modified_at: test_utils::modified_at(),
            },
            TemplateEvent::SchemaPropertiesAttributesUpdated {
                template_id,
                schema_properties_attributes: expected_attrs,
                modified_at: test_utils::modified_at(),
            },
        ])
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_update_schema_no_prune_needed(template_id: String) {
    let original_schema = serde_json::json!({
        "type": "object",
        "properties": {
            "name": { "type": "string" }
        }
    });

    let mut attrs = HashMap::new();
    attrs.insert(
        "/name".to_string(),
        PropertyAttribute {
            selectively_disclosable: true,
            non_removable: false,
            r#type: None,
        },
    );

    let new_schema = serde_json::json!({
        "type": "object",
        "properties": {
            "name": { "type": "string" },
            "age": { "type": "integer" }
        }
    });

    TemplateTestFramework::with(())
        .given(vec![TemplateEvent::TemplateCreated {
            template_id: template_id.clone(),
            source_template_id: None,
            title: "Test".to_string(),
            display: Box::new(None),
            data_model: DataModel::W3CVcDataModelV1_1,
            holder_type: HolderType::Individual,
            modified_at: test_utils::modified_at(),
            tags: None,
            status: Status::Draft,
            visibility: Visibility::Private,
            credential_expiration: Expiration::default(),
            description: None,
            r#type: vec![],
            schema: Box::new(Some(original_schema)),
            schema_properties_attributes: Some(attrs),
            holder_authorization: Authorization::default(),
            signing_algorithm: None,
            origin: None,
        }])
        .when_async(TemplateCommand::UpdateSchema {
            template_id: template_id.clone(),
            schema: new_schema,
        })
        .await
        .then_expect_events(vec![TemplateEvent::SchemaUpdated {
            template_id,
            schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "name": { "type": "string" },
                    "age": { "type": "integer" }
                }
            }),
            modified_at: test_utils::modified_at(),
        }])
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_update_schema_rejects_removal_of_immutable_property(template_id: String) {
    // Use a W3C VC template where a field has been manually marked non_removable=true
    // (e.g. by a previous system action). Verify that updating the schema to remove
    // that field is rejected.
    let original_schema = serde_json::json!({
        "type": "object",
        "properties": {
            "name": { "type": "string" },
            "description": { "type": "string" }
        },
        "additionalProperties": false
    });

    let mut attrs = HashMap::new();
    attrs.insert(
        "/name".to_string(),
        PropertyAttribute {
            selectively_disclosable: false,
            non_removable: true,
            r#type: None,
        },
    );
    attrs.insert(
        "/description".to_string(),
        PropertyAttribute {
            selectively_disclosable: false,
            non_removable: false,
            r#type: None,
        },
    );

    // Try to remove the non-removable "/name" property.
    let new_schema = serde_json::json!({
        "type": "object",
        "properties": {
            "description": { "type": "string" }
        }
    });

    TemplateTestFramework::with(())
        .given(vec![TemplateEvent::TemplateCreated {
            template_id: template_id.clone(),
            source_template_id: None,
            title: "Test".to_string(),
            display: Box::new(None),
            data_model: DataModel::W3CVcDataModelV2_0,
            holder_type: HolderType::Individual,
            modified_at: test_utils::modified_at(),
            tags: None,
            status: Status::Draft,
            visibility: Visibility::Private,
            credential_expiration: Expiration::default(),
            description: None,
            r#type: vec![],
            schema: Box::new(Some(original_schema)),
            schema_properties_attributes: Some(attrs),
            holder_authorization: Authorization::default(),
            signing_algorithm: None,
            origin: None,
        }])
        .when_async(TemplateCommand::UpdateSchema {
            template_id,
            schema: new_schema,
        }).await
        .then_expect_error_message("Cannot remove immutable schema properties: The following non-removable properties cannot be removed from the schema: [/name]")
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_update_schema_allows_removal_of_non_immutable_property(template_id: String) {
    // OB template with nested schema. Achievement has required fields (non_removable)
    // plus an optional "tag" field (non_removable: false). Removing "tag" must succeed.
    let original_schema = serde_json::json!({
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
                        "properties": {
                            "narrative": { "type": "string" }
                        },
                        "additionalProperties": false
                    },
                    "tag": { "type": "string" }
                },
                "additionalProperties": false
            }
        },
        "additionalProperties": false
    });

    let mut attrs = HashMap::new();
    attrs.insert(
        "/achievement/name".to_string(),
        PropertyAttribute {
            selectively_disclosable: false,
            non_removable: true,
            r#type: None,
        },
    );
    attrs.insert(
        "/achievement/description".to_string(),
        PropertyAttribute {
            selectively_disclosable: false,
            non_removable: true,
            r#type: None,
        },
    );
    attrs.insert(
        "/achievement/criteria/narrative".to_string(),
        PropertyAttribute {
            selectively_disclosable: false,
            non_removable: true,
            r#type: None,
        },
    );
    attrs.insert(
        "/achievement/tag".to_string(),
        PropertyAttribute {
            selectively_disclosable: false,
            non_removable: false,
            r#type: None,
        },
    );

    // Remove non-removable "/achievement/tag" — should succeed.
    let new_schema = serde_json::json!({
        "type": "object",
        "properties": {
            "achievement": {
                "type": "object",
                "properties": {
                    "name": { "type": "string" },
                    "description": { "type": "string" },
                    "criteria": {
                        "type": "object",
                        "properties": {
                            "narrative": { "type": "string" }
                        }
                    }
                }
            }
        }
    });

    let mut expected_attrs = HashMap::new();
    expected_attrs.insert(
        "/achievement/name".to_string(),
        PropertyAttribute {
            selectively_disclosable: false,
            non_removable: true,
            r#type: None,
        },
    );
    expected_attrs.insert(
        "/achievement/description".to_string(),
        PropertyAttribute {
            selectively_disclosable: false,
            non_removable: true,
            r#type: None,
        },
    );
    expected_attrs.insert(
        "/achievement/criteria/narrative".to_string(),
        PropertyAttribute {
            selectively_disclosable: false,
            non_removable: true,
            r#type: None,
        },
    );

    let expected_schema = serde_json::json!({
        "type": "object",
        "required": ["achievement"],
        "properties": {
            "achievement": {
                "type": "object",
                "required": ["criteria", "description", "name"],
                "properties": {
                    "name": { "type": "string" },
                    "description": { "type": "string" },
                    "criteria": {
                        "type": "object",
                        "required": ["narrative"],
                        "properties": {
                            "narrative": { "type": "string" }
                        }
                    }
                }
            }
        }
    });

    TemplateTestFramework::with(())
        .given(vec![TemplateEvent::TemplateCreated {
            template_id: template_id.clone(),
            source_template_id: None,
            title: "Test".to_string(),
            display: Box::new(None),
            data_model: DataModel::OpenBadges3_0,
            holder_type: HolderType::Individual,
            modified_at: test_utils::modified_at(),
            tags: None,
            status: Status::Draft,
            visibility: Visibility::Private,
            credential_expiration: Expiration::default(),
            description: None,
            r#type: vec![],
            schema: Box::new(Some(original_schema)),
            schema_properties_attributes: Some(attrs),
            holder_authorization: Authorization::default(),
            signing_algorithm: None,
            origin: None,
        }])
        .when_async(TemplateCommand::UpdateSchema {
            template_id: template_id.clone(),
            schema: new_schema,
        })
        .await
        .then_expect_events(vec![
            TemplateEvent::SchemaUpdated {
                template_id: template_id.clone(),
                schema: expected_schema,
                modified_at: test_utils::modified_at(),
            },
            TemplateEvent::SchemaPropertiesAttributesUpdated {
                template_id,
                schema_properties_attributes: expected_attrs,
                modified_at: test_utils::modified_at(),
            },
        ])
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_create_open_badges_template_errors_when_required_properties_missing(template_id: String) {
    // Nested OB schema that has only description — missing name and criteria/narrative.
    let schema = serde_json::json!({
        "type": "object",
        "properties": {
            "achievement": {
                "type": "object",
                "properties": {
                    "description": { "type": "string" }
                }
            }
        }
    });

    TemplateTestFramework::with(())
        .given_no_previous_events()
        .when_async(TemplateCommand::CreateNewTemplate {
            template_id,
            source_template_id: None,
            title: "Test".to_string(),
            display: Box::new(None),
            data_model: DataModel::OpenBadges3_0,
            holder_type: HolderType::Individual,
            tags: None,
            status: Status::Draft,
            visibility: Visibility::Private,
            credential_expiration: None,
            description: None,
            r#type: vec![],
            schema: Box::new(Some(schema)),
            schema_properties_attributes: None,
            holder_authorization: Authorization::default(),
            signing_algorithm: None,
            origin: None,
        }).await
        .then_expect_error_message("Missing required OpenBadges 3.0 schema properties: The following required fields must be present in the schema for OpenBadges 3.0 templates: [/achievement/criteria, /achievement/name]")
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_create_open_badges_template_succeeds_with_required_properties(template_id: String) {
    let schema = serde_json::json!({
        "type": "object",
        "properties": {
            "achievement": {
                "type": "object",
                "properties": {
                    "name": { "type": "string" },
                    "description": { "type": "string" },
                    "criteria": {
                        "type": "object",
                        "properties": {
                            "narrative": { "type": "string" }
                        }
                    }
                }
            }
        }
    });

    let mut expected_attrs = HashMap::new();
    expected_attrs.insert(
        "/achievement/name".to_string(),
        PropertyAttribute {
            selectively_disclosable: false,
            non_removable: true,
            r#type: None,
        },
    );
    expected_attrs.insert(
        "/achievement/description".to_string(),
        PropertyAttribute {
            selectively_disclosable: false,
            non_removable: true,
            r#type: None,
        },
    );
    expected_attrs.insert(
        "/achievement/criteria/narrative".to_string(),
        PropertyAttribute {
            selectively_disclosable: false,
            non_removable: true,
            r#type: None,
        },
    );

    let expected_schema = serde_json::json!({
        "type": "object",
        "required": ["achievement"],
        "properties": {
            "achievement": {
                "type": "object",
                "required": ["criteria", "description", "name"],
                "properties": {
                    "name": { "type": "string" },
                    "description": { "type": "string" },
                    "criteria": {
                        "type": "object",
                        "required": ["narrative"],
                        "properties": {
                            "narrative": { "type": "string" }
                        }
                    }
                }
            }
        }
    });

    TemplateTestFramework::with(())
        .given_no_previous_events()
        .when_async(TemplateCommand::CreateNewTemplate {
            template_id: template_id.clone(),
            source_template_id: None,
            title: "Test".to_string(),
            display: Box::new(None),
            data_model: DataModel::OpenBadges3_0,
            holder_type: HolderType::Individual,
            tags: None,
            status: Status::Draft,
            visibility: Visibility::Private,
            credential_expiration: None,
            description: None,
            r#type: vec![],
            schema: Box::new(Some(schema)),
            schema_properties_attributes: None,
            holder_authorization: Authorization::default(),
            signing_algorithm: None,
            origin: None,
        })
        .await
        .then_expect_events(vec![TemplateEvent::TemplateCreated {
            template_id,
            source_template_id: None,
            title: "Test".to_string(),
            display: Box::new(None),
            data_model: DataModel::OpenBadges3_0,
            holder_type: HolderType::Individual,
            modified_at: test_utils::modified_at(),
            tags: None,
            status: Status::Draft,
            visibility: Visibility::Private,
            credential_expiration: Expiration::default(),
            description: None,
            r#type: vec!["VerifiableCredential".to_string(), "OpenBadgeCredential".to_string()],
            schema: Box::new(Some(expected_schema)),
            schema_properties_attributes: Some(expected_attrs),
            holder_authorization: Authorization::default(),
            signing_algorithm: None,
            origin: None,
        }])
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_create_open_badges_template_allows_profile_object_on_subject_root(template_id: String) {
    // `AchievementSubject` declares `additionalProperties: true`, so UniCore permits a `profile`
    // object on the subject root carrying the recipient's OB 3.0 `Profile` fields. UniCore
    // constrains it to exactly `givenName`/`familyName`/`email`/`dateOfBirth` with enforced types
    // (all strings; `email` → `format: email`, `dateOfBirth` → `format: date`).
    let schema = serde_json::json!({
        "type": "object",
        "properties": {
            "profile": {
                "type": "object",
                "properties": {
                    "givenName": { "type": "string" },
                    "familyName": { "type": "string" },
                    "email": { "type": "string", "format": "email" },
                    "dateOfBirth": { "type": "string", "format": "date" }
                }
            },
            "achievement": {
                "type": "object",
                "properties": {
                    "name": { "type": "string" },
                    "description": { "type": "string" },
                    "criteria": {
                        "type": "object",
                        "properties": {
                            "narrative": { "type": "string" }
                        }
                    }
                }
            }
        }
    });

    let mut expected_attrs = HashMap::new();
    for required_leaf in [
        "/achievement/name",
        "/achievement/description",
        "/achievement/criteria/narrative",
    ] {
        expected_attrs.insert(
            required_leaf.to_string(),
            PropertyAttribute {
                selectively_disclosable: false,
                non_removable: true,
                r#type: None,
            },
        );
    }
    for profile_leaf in [
        "/profile/givenName",
        "/profile/familyName",
        "/profile/email",
        "/profile/dateOfBirth",
    ] {
        expected_attrs.insert(
            profile_leaf.to_string(),
            PropertyAttribute {
                selectively_disclosable: false,
                non_removable: false,
                r#type: None,
            },
        );
    }

    let expected_schema = serde_json::json!({
        "type": "object",
        "required": ["achievement"],
        "properties": {
            "profile": {
                "type": "object",
                "properties": {
                    "givenName": { "type": "string" },
                    "familyName": { "type": "string" },
                    "email": { "type": "string", "format": "email" },
                    "dateOfBirth": { "type": "string", "format": "date" }
                }
            },
            "achievement": {
                "type": "object",
                "required": ["criteria", "description", "name"],
                "properties": {
                    "name": { "type": "string" },
                    "description": { "type": "string" },
                    "criteria": {
                        "type": "object",
                        "required": ["narrative"],
                        "properties": {
                            "narrative": { "type": "string" }
                        }
                    }
                }
            }
        }
    });

    TemplateTestFramework::with(())
        .given_no_previous_events()
        .when_async(TemplateCommand::CreateNewTemplate {
            template_id: template_id.clone(),
            source_template_id: None,
            title: "Test".to_string(),
            display: Box::new(None),
            data_model: DataModel::OpenBadges3_0,
            holder_type: HolderType::Individual,
            tags: None,
            status: Status::Draft,
            visibility: Visibility::Private,
            credential_expiration: None,
            description: None,
            r#type: vec![],
            schema: Box::new(Some(schema)),
            schema_properties_attributes: None,
            holder_authorization: Authorization::default(),
            signing_algorithm: None,
            origin: None,
        })
        .await
        .then_expect_events(vec![TemplateEvent::TemplateCreated {
            template_id,
            source_template_id: None,
            title: "Test".to_string(),
            display: Box::new(None),
            data_model: DataModel::OpenBadges3_0,
            holder_type: HolderType::Individual,
            modified_at: test_utils::modified_at(),
            tags: None,
            status: Status::Draft,
            visibility: Visibility::Private,
            credential_expiration: Expiration::default(),
            description: None,
            r#type: vec!["VerifiableCredential".to_string(), "OpenBadgeCredential".to_string()],
            schema: Box::new(Some(expected_schema)),
            schema_properties_attributes: Some(expected_attrs),
            holder_authorization: Authorization::default(),
            signing_algorithm: None,
            origin: None,
        }])
}

/// Reusable valid `achievement` block so profile-focused negative tests fail on the profile,
/// not on missing required achievement fields.
fn valid_ob_achievement() -> serde_json::Value {
    serde_json::json!({
        "type": "object",
        "properties": {
            "name": { "type": "string" },
            "description": { "type": "string" },
            "criteria": {
                "type": "object",
                "properties": {
                    "narrative": { "type": "string" }
                }
            }
        }
    })
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_create_open_badges_template_rejects_unknown_profile_property(template_id: String) {
    // The `profile` object is constrained to the four supported fields; anything else is rejected.
    let schema = serde_json::json!({
        "type": "object",
        "properties": {
            "profile": {
                "type": "object",
                "properties": {
                    "givenName": { "type": "string" },
                    "phoneNumber": { "type": "string" }
                }
            },
            "achievement": valid_ob_achievement()
        }
    });

    TemplateTestFramework::with(())
        .given_no_previous_events()
        .when_async(TemplateCommand::CreateNewTemplate {
            template_id,
            source_template_id: None,
            title: "Test".to_string(),
            display: Box::new(None),
            data_model: DataModel::OpenBadges3_0,
            holder_type: HolderType::Individual,
            tags: None,
            status: Status::Draft,
            visibility: Visibility::Private,
            credential_expiration: None,
            description: None,
            r#type: vec![],
            schema: Box::new(Some(schema)),
            schema_properties_attributes: None,
            holder_authorization: Authorization::default(),
            signing_algorithm: None,
            origin: None,
        }).await
        .then_expect_error_message("Disallowed OpenBadges 3.0 schema properties: The following properties are not allowed for OpenBadges 3.0 templates at path `/profile`: [phoneNumber]")
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_create_open_badges_template_rejects_profile_field_wrong_type(template_id: String) {
    // Profile fields must be strings; a non-string type is rejected.
    let schema = serde_json::json!({
        "type": "object",
        "properties": {
            "profile": {
                "type": "object",
                "properties": {
                    "givenName": { "type": "number" }
                }
            },
            "achievement": valid_ob_achievement()
        }
    });

    TemplateTestFramework::with(())
        .given_no_previous_events()
        .when_async(TemplateCommand::CreateNewTemplate {
            template_id,
            source_template_id: None,
            title: "Test".to_string(),
            display: Box::new(None),
            data_model: DataModel::OpenBadges3_0,
            holder_type: HolderType::Individual,
            tags: None,
            status: Status::Draft,
            visibility: Visibility::Private,
            credential_expiration: None,
            description: None,
            r#type: vec![],
            schema: Box::new(Some(schema)),
            schema_properties_attributes: None,
            holder_authorization: Authorization::default(),
            signing_algorithm: None,
            origin: None,
        }).await
        .then_expect_error_message("Invalid type or format for OpenBadges 3.0 schema properties: The following fields do not match the required type/format: [/profile/givenName]")
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_create_open_badges_template_rejects_profile_email_without_format(template_id: String) {
    // `email` must carry `format: "email"`; a plain string is rejected.
    let schema = serde_json::json!({
        "type": "object",
        "properties": {
            "profile": {
                "type": "object",
                "properties": {
                    "email": { "type": "string" }
                }
            },
            "achievement": valid_ob_achievement()
        }
    });

    TemplateTestFramework::with(())
        .given_no_previous_events()
        .when_async(TemplateCommand::CreateNewTemplate {
            template_id,
            source_template_id: None,
            title: "Test".to_string(),
            display: Box::new(None),
            data_model: DataModel::OpenBadges3_0,
            holder_type: HolderType::Individual,
            tags: None,
            status: Status::Draft,
            visibility: Visibility::Private,
            credential_expiration: None,
            description: None,
            r#type: vec![],
            schema: Box::new(Some(schema)),
            schema_properties_attributes: None,
            holder_authorization: Authorization::default(),
            signing_algorithm: None,
            origin: None,
        }).await
        .then_expect_error_message("Invalid type or format for OpenBadges 3.0 schema properties: The following fields do not match the required type/format: [/profile/email]")
}

#[rstest]
#[case::declared_as_string(serde_json::json!({ "type": "string" }))]
#[case::type_omitted(serde_json::json!({ "properties": { "givenName": { "type": "string" } } }))]
#[serial_test::serial]
#[tokio::test]
async fn test_create_open_badges_template_rejects_non_object_profile(
    template_id: String,
    #[case] profile: serde_json::Value,
) {
    // `profile` itself must be an object. Without checking the node's own type, a non-object
    // `profile` would carry no children to validate and slip through untouched.
    // (`"type": "array"` never reaches this check — arrays are rejected for every Open Badges
    // template schema, see `test_create_open_badges_template_rejects_array_profile`.)
    let schema = serde_json::json!({
        "type": "object",
        "properties": {
            "profile": profile,
            "achievement": valid_ob_achievement()
        }
    });

    TemplateTestFramework::with(())
        .given_no_previous_events()
        .when_async(TemplateCommand::CreateNewTemplate {
            template_id,
            source_template_id: None,
            title: "Test".to_string(),
            display: Box::new(None),
            data_model: DataModel::OpenBadges3_0,
            holder_type: HolderType::Individual,
            tags: None,
            status: Status::Draft,
            visibility: Visibility::Private,
            credential_expiration: None,
            description: None,
            r#type: vec![],
            schema: Box::new(Some(schema)),
            schema_properties_attributes: None,
            holder_authorization: Authorization::default(),
            signing_algorithm: None,
            origin: None,
        }).await
        .then_expect_error_message("Invalid type or format for OpenBadges 3.0 schema properties: The following fields do not match the required type/format: [/profile]")
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_create_open_badges_template_rejects_array_profile(template_id: String) {
    // An array `profile` is rejected too, but by the schema-wide array rule that runs before
    // OpenBadges validation — hence the different error message.
    let schema = serde_json::json!({
        "type": "object",
        "properties": {
            "profile": { "type": "array", "items": { "type": "string" } },
            "achievement": valid_ob_achievement()
        }
    });

    TemplateTestFramework::with(())
        .given_no_previous_events()
        .when_async(TemplateCommand::CreateNewTemplate {
            template_id,
            source_template_id: None,
            title: "Test".to_string(),
            display: Box::new(None),
            data_model: DataModel::OpenBadges3_0,
            holder_type: HolderType::Individual,
            tags: None,
            status: Status::Draft,
            visibility: Visibility::Private,
            credential_expiration: None,
            description: None,
            r#type: vec![],
            schema: Box::new(Some(schema)),
            schema_properties_attributes: None,
            holder_authorization: Authorization::default(),
            signing_algorithm: None,
            origin: None,
        }).await
        .then_expect_error_message(
            "Invalid JSON Schema: Array types are not supported in Open Badges template schemas. Define only object and scalar fields.",
        )
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_create_open_badges_template_rejects_unsanctioned_format_on_profile_name(template_id: String) {
    // The synthetic def is an exact pin: `givenName`/`familyName` are plain strings, so a
    // caller-supplied `format` on them is rejected even though the type is right. `email` keeps
    // the format its def declares and is accepted alongside them.
    let schema = serde_json::json!({
        "type": "object",
        "properties": {
            "profile": {
                "type": "object",
                "properties": {
                    "givenName": { "type": "string", "format": "given-name" },
                    "familyName": { "type": "string", "format": "family-name" },
                    "email": { "type": "string", "format": "email" }
                }
            },
            "achievement": valid_ob_achievement()
        }
    });

    TemplateTestFramework::with(())
        .given_no_previous_events()
        .when_async(TemplateCommand::CreateNewTemplate {
            template_id,
            source_template_id: None,
            title: "Test".to_string(),
            display: Box::new(None),
            data_model: DataModel::OpenBadges3_0,
            holder_type: HolderType::Individual,
            tags: None,
            status: Status::Draft,
            visibility: Visibility::Private,
            credential_expiration: None,
            description: None,
            r#type: vec![],
            schema: Box::new(Some(schema)),
            schema_properties_attributes: None,
            holder_authorization: Authorization::default(),
            signing_algorithm: None,
            origin: None,
        }).await
        .then_expect_error_message("Invalid type or format for OpenBadges 3.0 schema properties: The following fields do not match the required type/format: [/profile/familyName, /profile/givenName]")
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_create_open_badges_template_succeeds_with_const_required_properties(template_id: String) {
    let schema = serde_json::json!({
        "type": "object",
        "properties": {
            "achievement": {
                "type": "object",
                "properties": {
                    "name": { "const": "Fixed Achievement Name" },
                    "description": { "type": "string" },
                    "criteria": {
                        "type": "object",
                        "properties": {
                            "narrative": { "type": "string" }
                        }
                    }
                }
            }
        }
    });

    let mut expected_attrs = HashMap::new();
    expected_attrs.insert(
        "/achievement/name".to_string(),
        PropertyAttribute {
            selectively_disclosable: false,
            non_removable: true,
            r#type: None,
        },
    );
    expected_attrs.insert(
        "/achievement/description".to_string(),
        PropertyAttribute {
            selectively_disclosable: false,
            non_removable: true,
            r#type: None,
        },
    );
    expected_attrs.insert(
        "/achievement/criteria/narrative".to_string(),
        PropertyAttribute {
            selectively_disclosable: false,
            non_removable: true,
            r#type: None,
        },
    );

    let expected_schema = serde_json::json!({
        "type": "object",
        "required": ["achievement"],
        "properties": {
            "achievement": {
                "type": "object",
                "required": ["criteria", "description", "name"],
                "properties": {
                    "name": { "const": "Fixed Achievement Name" },
                    "description": { "type": "string" },
                    "criteria": {
                        "type": "object",
                        "required": ["narrative"],
                        "properties": {
                            "narrative": { "type": "string" }
                        }
                    }
                }
            }
        }
    });

    TemplateTestFramework::with(())
        .given_no_previous_events()
        .when_async(TemplateCommand::CreateNewTemplate {
            template_id: template_id.clone(),
            source_template_id: None,
            title: "Test".to_string(),
            display: Box::new(None),
            data_model: DataModel::OpenBadges3_0,
            holder_type: HolderType::Individual,
            tags: None,
            status: Status::Draft,
            visibility: Visibility::Private,
            credential_expiration: None,
            description: None,
            r#type: vec![],
            schema: Box::new(Some(schema)),
            schema_properties_attributes: None,
            holder_authorization: Authorization::default(),
            signing_algorithm: None,
            origin: None,
        })
        .await
        .then_expect_events(vec![TemplateEvent::TemplateCreated {
            template_id,
            source_template_id: None,
            title: "Test".to_string(),
            display: Box::new(None),
            data_model: DataModel::OpenBadges3_0,
            holder_type: HolderType::Individual,
            modified_at: test_utils::modified_at(),
            tags: None,
            status: Status::Draft,
            visibility: Visibility::Private,
            credential_expiration: Expiration::default(),
            description: None,
            r#type: vec!["VerifiableCredential".to_string(), "OpenBadgeCredential".to_string()],
            schema: Box::new(Some(expected_schema)),
            schema_properties_attributes: Some(expected_attrs),
            holder_authorization: Authorization::default(),
            signing_algorithm: None,
            origin: None,
        }])
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_update_attributes_cannot_change_immutable_flag(template_id: String) {
    let schema = serde_json::json!({
        "type": "object",
        "properties": {
            "name": { "type": "string" }
        }
    });

    let mut existing_attrs = HashMap::new();
    existing_attrs.insert(
        "/name".to_string(),
        PropertyAttribute {
            selectively_disclosable: false,
            non_removable: true,
            r#type: None,
        },
    );

    // User tries to set non_removable to false — it should be preserved as true.
    let mut user_attrs = HashMap::new();
    user_attrs.insert(
        "/name".to_string(),
        PropertyAttribute {
            selectively_disclosable: true,
            non_removable: false, // User tries to change this
            r#type: None,
        },
    );

    let mut expected_attrs = HashMap::new();
    expected_attrs.insert(
        "/name".to_string(),
        PropertyAttribute {
            selectively_disclosable: true,
            non_removable: true, // System preserves non_removable
            r#type: None,
        },
    );

    TemplateTestFramework::with(())
        .given(vec![TemplateEvent::TemplateCreated {
            template_id: template_id.clone(),
            source_template_id: None,
            title: "Test".to_string(),
            display: Box::new(None),
            data_model: DataModel::OpenBadges3_0,
            holder_type: HolderType::Individual,
            modified_at: test_utils::modified_at(),
            tags: None,
            status: Status::Draft,
            visibility: Visibility::Private,
            credential_expiration: Expiration::default(),
            description: None,
            r#type: vec![],
            schema: Box::new(Some(schema)),
            schema_properties_attributes: Some(existing_attrs),
            holder_authorization: Authorization::default(),
            signing_algorithm: None,
            origin: None,
        }])
        .when_async(TemplateCommand::UpdateSchemaPropertiesAttributes {
            template_id: template_id.clone(),
            schema_properties_attributes: user_attrs,
        })
        .await
        .then_expect_events(vec![TemplateEvent::SchemaPropertiesAttributesUpdated {
            template_id,
            schema_properties_attributes: expected_attrs,
            modified_at: test_utils::modified_at(),
        }])
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_create_open_badges_template_rejects_disallowed_properties(template_id: String) {
    // A property at the root level that is not in AchievementSubject def.
    let schema = serde_json::json!({
        "type": "object",
        "properties": {
            "achievement": {
                "type": "object",
                "properties": {
                    "name": { "type": "string" },
                    "description": { "type": "string" },
                    "criteria": {
                        "type": "object",
                        "properties": {
                            "narrative": { "type": "string" }
                        }
                    }
                }
            },
            "not_allowed_field": { "type": "string" }
        }
    });

    TemplateTestFramework::with(())
        .given_no_previous_events()
        .when_async(TemplateCommand::CreateNewTemplate {
            template_id,
            source_template_id: None,
            title: "Test".to_string(),
            display: Box::new(None),
            data_model: DataModel::OpenBadges3_0,
            holder_type: HolderType::Individual,
            tags: None,
            status: Status::Draft,
            visibility: Visibility::Private,
            credential_expiration: None,
            description: None,
            r#type: vec![],
            schema: Box::new(Some(schema)),
            schema_properties_attributes: None,
            holder_authorization: Authorization::default(),
            signing_algorithm: None,
            origin: None,
        }).await
        .then_expect_error_message("Disallowed OpenBadges 3.0 schema properties: The following properties are not allowed for OpenBadges 3.0 templates at path `/`: [not_allowed_field]")
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_update_schema_rejects_disallowed_open_badges_properties(template_id: String) {
    let original_schema = serde_json::json!({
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
                        "properties": {
                            "narrative": { "type": "string" }
                        },
                        "additionalProperties": false
                    }
                },
                "additionalProperties": false
            }
        },
        "additionalProperties": false
    });

    let mut attrs = HashMap::new();
    attrs.insert(
        "/achievement/name".to_string(),
        PropertyAttribute {
            selectively_disclosable: false,
            non_removable: true,
            r#type: None,
        },
    );
    attrs.insert(
        "/achievement/description".to_string(),
        PropertyAttribute {
            selectively_disclosable: false,
            non_removable: true,
            r#type: None,
        },
    );
    attrs.insert(
        "/achievement/criteria/narrative".to_string(),
        PropertyAttribute {
            selectively_disclosable: false,
            non_removable: true,
            r#type: None,
        },
    );

    // New schema adds an invalid root-level field.
    let new_schema = serde_json::json!({
        "type": "object",
        "properties": {
            "achievement": {
                "type": "object",
                "properties": {
                    "name": { "type": "string" },
                    "description": { "type": "string" },
                    "criteria": {
                        "type": "object",
                        "properties": {
                            "narrative": { "type": "string" }
                        }
                    }
                }
            },
            "invalid_field": { "type": "string" }
        }
    });

    TemplateTestFramework::with(())
        .given(vec![TemplateEvent::TemplateCreated {
            template_id: template_id.clone(),
            source_template_id: None,
            title: "Test".to_string(),
            display: Box::new(None),
            data_model: DataModel::OpenBadges3_0,
            holder_type: HolderType::Individual,
            modified_at: test_utils::modified_at(),
            tags: None,
            status: Status::Draft,
            visibility: Visibility::Private,
            credential_expiration: Expiration::default(),
            description: None,
            r#type: vec![],
            schema: Box::new(Some(original_schema)),
            schema_properties_attributes: Some(attrs),
            holder_authorization: Authorization::default(),
            signing_algorithm: None,
            origin: None,
        }])
        .when_async(TemplateCommand::UpdateSchema {
            template_id,
            schema: new_schema,
        }).await
        .then_expect_error_message("Disallowed OpenBadges 3.0 schema properties: The following properties are not allowed for OpenBadges 3.0 templates at path `/`: [invalid_field]")
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_create_open_badges_template_allows_valid_optional_properties(template_id: String) {
    // Nested OB schema with all required fields plus allowed optional fields.
    let schema = serde_json::json!({
        "type": "object",
        "properties": {
            "achievement": {
                "type": "object",
                "properties": {
                    "name": { "type": "string" },
                    "description": { "type": "string" },
                    "criteria": {
                        "type": "object",
                        "properties": {
                            "narrative": { "type": "string" },
                            "id": { "type": "string" }
                        }
                    },
                    "image": { "type": "string" },
                    "achievementType": { "type": "string" },
                    "tag": { "type": "string" }
                }
            }
        }
    });

    let required_paths = open_badges_required_leaf_paths();
    let mut expected_attrs = HashMap::new();
    for key in [
        "/achievement/name",
        "/achievement/description",
        "/achievement/criteria/narrative",
        "/achievement/criteria/id",
        "/achievement/image",
        "/achievement/achievementType",
        "/achievement/tag",
    ] {
        expected_attrs.insert(
            key.to_string(),
            PropertyAttribute {
                selectively_disclosable: false,
                non_removable: required_paths.contains(&key.to_string()),
                r#type: None,
            },
        );
    }

    let expected_schema = serde_json::json!({
        "type": "object",
        "required": ["achievement"],
        "properties": {
            "achievement": {
                "type": "object",
                "required": ["criteria", "description", "name"],
                "properties": {
                    "name": { "type": "string" },
                    "description": { "type": "string" },
                    "criteria": {
                        "type": "object",
                        "required": ["narrative"],
                        "properties": {
                            "narrative": { "type": "string" },
                            "id": { "type": "string" }
                        }
                    },
                    "image": { "type": "string" },
                    "achievementType": { "type": "string" },
                    "tag": { "type": "string" }
                }
            }
        }
    });

    TemplateTestFramework::with(())
        .given_no_previous_events()
        .when_async(TemplateCommand::CreateNewTemplate {
            template_id: template_id.clone(),
            source_template_id: None,
            title: "Test".to_string(),
            display: Box::new(None),
            data_model: DataModel::OpenBadges3_0,
            holder_type: HolderType::Individual,
            tags: None,
            status: Status::Draft,
            visibility: Visibility::Private,
            credential_expiration: None,
            description: None,
            r#type: vec![],
            schema: Box::new(Some(schema)),
            schema_properties_attributes: None,
            holder_authorization: Authorization::default(),
            signing_algorithm: None,
            origin: None,
        })
        .await
        .then_expect_events(vec![TemplateEvent::TemplateCreated {
            template_id,
            source_template_id: None,
            title: "Test".to_string(),
            display: Box::new(None),
            data_model: DataModel::OpenBadges3_0,
            holder_type: HolderType::Individual,
            modified_at: test_utils::modified_at(),
            tags: None,
            status: Status::Draft,
            visibility: Visibility::Private,
            credential_expiration: Expiration::default(),
            description: None,
            r#type: vec!["VerifiableCredential".to_string(), "OpenBadgeCredential".to_string()],
            schema: Box::new(Some(expected_schema)),
            schema_properties_attributes: Some(expected_attrs),
            holder_authorization: Authorization::default(),
            signing_algorithm: None,
            origin: None,
        }])
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_create_open_badges_template_preserves_dollar_schema_keyword(template_id: String) {
    // Callers may include the standard `$schema` meta-schema keyword so their tooling
    // (editors, validators) can validate credential data against the JSON Schema draft
    // before sending it to the API.  The keyword must be accepted and round-tripped.
    let schema = serde_json::json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "properties": {
            "achievement": {
                "type": "object",
                "properties": {
                    "name": { "type": "string" },
                    "description": { "type": "string" },
                    "criteria": {
                        "type": "object",
                        "properties": {
                            "narrative": { "type": "string" }
                        }
                    }
                }
            }
        }
    });

    let required_paths = open_badges_required_leaf_paths();
    let mut expected_attrs = HashMap::new();
    for key in [
        "/achievement/name",
        "/achievement/description",
        "/achievement/criteria/narrative",
    ] {
        expected_attrs.insert(
            key.to_string(),
            PropertyAttribute {
                selectively_disclosable: false,
                non_removable: required_paths.contains(&key.to_string()),
                r#type: None,
            },
        );
    }

    let expected_schema = serde_json::json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "required": ["achievement"],
        "properties": {
            "achievement": {
                "type": "object",
                "required": ["criteria", "description", "name"],
                "properties": {
                    "name": { "type": "string" },
                    "description": { "type": "string" },
                    "criteria": {
                        "type": "object",
                        "required": ["narrative"],
                        "properties": {
                            "narrative": { "type": "string" }
                        }
                    }
                }
            }
        }
    });

    TemplateTestFramework::with(())
        .given_no_previous_events()
        .when_async(TemplateCommand::CreateNewTemplate {
            template_id: template_id.clone(),
            source_template_id: None,
            title: "Test".to_string(),
            display: Box::new(None),
            data_model: DataModel::OpenBadges3_0,
            holder_type: HolderType::Individual,
            tags: None,
            status: Status::Draft,
            visibility: Visibility::Private,
            credential_expiration: None,
            description: None,
            r#type: vec![],
            schema: Box::new(Some(schema)),
            schema_properties_attributes: None,
            holder_authorization: Authorization::default(),
            signing_algorithm: None,
            origin: None,
        })
        .await
        .then_expect_events(vec![TemplateEvent::TemplateCreated {
            template_id,
            source_template_id: None,
            title: "Test".to_string(),
            display: Box::new(None),
            data_model: DataModel::OpenBadges3_0,
            holder_type: HolderType::Individual,
            modified_at: test_utils::modified_at(),
            tags: None,
            status: Status::Draft,
            visibility: Visibility::Private,
            credential_expiration: Expiration::default(),
            description: None,
            r#type: vec!["VerifiableCredential".to_string(), "OpenBadgeCredential".to_string()],
            schema: Box::new(Some(expected_schema)),
            schema_properties_attributes: Some(expected_attrs),
            holder_authorization: Authorization::default(),
            signing_algorithm: None,
            origin: None,
        }])
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_create_template_with_nested_schema_and_jp_attribute_key(template_id: String) {
    // A nested schema should be addressable with JSON Pointer attribute keys (leaf only).
    let schema = serde_json::json!({
        "type": "object",
        "properties": {
            "address": {
                "type": "object",
                "properties": {
                    "city": { "type": "string" },
                    "country": { "type": "string" }
                }
            }
        }
    });

    let mut attrs = HashMap::new();
    attrs.insert(
        "/address/city".to_string(),
        PropertyAttribute {
            selectively_disclosable: true,
            non_removable: false,
            r#type: None,
        },
    );
    attrs.insert(
        "/address/country".to_string(),
        PropertyAttribute {
            selectively_disclosable: false,
            non_removable: false,
            r#type: None,
        },
    );

    // The nested object `address` is stored as provided by the caller.
    let expected_schema = serde_json::json!({
        "type": "object",
        "properties": {
            "address": {
                "type": "object",
                "properties": {
                    "city": { "type": "string" },
                    "country": { "type": "string" }
                }
            }
        }
    });

    TemplateTestFramework::with(())
        .given_no_previous_events()
        .when_async(TemplateCommand::CreateNewTemplate {
            template_id: template_id.clone(),
            source_template_id: None,
            title: "Test".to_string(),
            display: Box::new(None),
            data_model: DataModel::W3CVcDataModelV2_0,
            holder_type: HolderType::Individual,
            tags: None,
            status: Status::Draft,
            visibility: Visibility::Private,
            credential_expiration: None,
            description: None,
            r#type: vec![],
            schema: Box::new(Some(schema)),
            schema_properties_attributes: Some(attrs.clone()),
            holder_authorization: Authorization::default(),
            signing_algorithm: None,
            origin: None,
        })
        .await
        .then_expect_events(vec![TemplateEvent::TemplateCreated {
            template_id,
            source_template_id: None,
            title: "Test".to_string(),
            display: Box::new(None),
            data_model: DataModel::W3CVcDataModelV2_0,
            holder_type: HolderType::Individual,
            modified_at: test_utils::modified_at(),
            tags: None,
            status: Status::Draft,
            visibility: Visibility::Private,
            credential_expiration: Expiration::default(),
            description: None,
            r#type: vec!["VerifiableCredential".to_string()],
            schema: Box::new(Some(expected_schema)),
            schema_properties_attributes: Some(attrs),
            holder_authorization: Authorization::default(),
            signing_algorithm: None,
            origin: None,
        }])
}

#[rstest]
fn property_attribute_type_survives_serde_round_trip() {
    // The `country` field type is not recoverable from standard JSON Schema keywords, so the
    // frontend persists it out-of-band in `schemaPropertiesAttributes[*].type`. Verify it is
    // serialized under the `type` key and deserializes back unchanged.
    let expected = PropertyAttribute {
        selectively_disclosable: false,
        non_removable: false,
        r#type: Some(FormFieldType::Country),
    };

    let json = serde_json::to_value(&expected).unwrap();
    assert_eq!(json["type"], serde_json::json!("country"));
    // An absent `type` must not be emitted, and `non_removable` is not affected.
    assert_eq!(json.get("nonRemovable"), Some(&serde_json::json!(false)));

    let actual: PropertyAttribute = serde_json::from_value(json).unwrap();
    assert_eq!(actual, expected);

    // Omitting `type` on the wire deserializes to `None` (backward compatible).
    let without_type: PropertyAttribute =
        serde_json::from_value(serde_json::json!({ "selectivelyDisclosable": true })).unwrap();
    assert_eq!(without_type.r#type, None);
    assert!(serde_json::to_value(&without_type).unwrap().get("type").is_none());

    // An unrecognized field type is rejected (constrained enum).
    let should_error = serde_json::from_value::<PropertyAttribute>(
        serde_json::json!({ "selectivelyDisclosable": false, "type": "not-a-real-type" }),
    );
    assert!(should_error.is_err());
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_create_template_preserves_property_attribute_type(template_id: String) {
    // The `country` field type is caller-supplied metadata the aggregate must carry through
    // untouched: it has to survive command handling and land in the emitted event, alongside the
    // system-controlled flags the aggregate derives itself.
    let schema = serde_json::json!({
        "type": "object",
        "properties": {
            "nationality": { "type": "string" }
        }
    });

    let attributes = HashMap::from([(
        "/nationality".to_string(),
        PropertyAttribute {
            selectively_disclosable: true,
            non_removable: false,
            r#type: Some(FormFieldType::Country),
        },
    )]);

    TemplateTestFramework::with(())
        .given_no_previous_events()
        .when_async(TemplateCommand::CreateNewTemplate {
            template_id: template_id.clone(),
            source_template_id: None,
            title: "Test".to_string(),
            display: Box::new(None),
            data_model: DataModel::W3CVcDataModelV2_0,
            holder_type: HolderType::Individual,
            tags: None,
            status: Status::Draft,
            visibility: Visibility::Private,
            credential_expiration: None,
            description: None,
            r#type: vec![],
            schema: Box::new(Some(schema.clone())),
            schema_properties_attributes: Some(attributes.clone()),
            holder_authorization: Authorization::default(),
            signing_algorithm: None,
            origin: None,
        })
        .await
        .then_expect_events(vec![TemplateEvent::TemplateCreated {
            template_id,
            source_template_id: None,
            title: "Test".to_string(),
            display: Box::new(None),
            data_model: DataModel::W3CVcDataModelV2_0,
            holder_type: HolderType::Individual,
            modified_at: test_utils::modified_at(),
            tags: None,
            status: Status::Draft,
            visibility: Visibility::Private,
            credential_expiration: Expiration::default(),
            description: None,
            r#type: vec!["VerifiableCredential".to_string()],
            schema: Box::new(Some(schema)),
            schema_properties_attributes: Some(attributes),
            holder_authorization: Authorization::default(),
            signing_algorithm: None,
            origin: None,
        }])
}

#[rstest]
#[serial_test::serial]
fn test_update_commands_skip_noop_changes(template_id: String) {
    let created = TemplateEvent::TemplateCreated {
        template_id: template_id.clone(),
        source_template_id: None,
        title: "Test".to_string(),
        display: Box::new(Some(Display {
            name: "Test".to_string(),
            logo: None,
        })),
        data_model: DataModel::W3CVcDataModelV2_0,
        holder_type: HolderType::Individual,
        modified_at: test_utils::modified_at(),
        tags: Some(vec!["tag1".to_string()]),
        status: Status::Draft,
        visibility: Visibility::Private,
        credential_expiration: Expiration::default(),
        description: Some("Desc".to_string()),
        r#type: vec!["VerifiableCredential".to_string()],
        schema: Box::new(None),
        schema_properties_attributes: None,
        holder_authorization: Authorization::default(),
        signing_algorithm: None,
        origin: None,
    };

    TemplateTestFramework::with(())
        .given(vec![created.clone()])
        .when(TemplateCommand::UpdateTitle {
            template_id: template_id.clone(),
            title: "  Test  ".to_string(),
        })
        .then_expect_events(vec![]);

    TemplateTestFramework::with(())
        .given(vec![created.clone()])
        .when(TemplateCommand::UpdateDisplay {
            template_id: template_id.clone(),
            display: Display {
                name: "Test".to_string(),
                logo: None,
            },
        })
        .then_expect_events(vec![]);

    TemplateTestFramework::with(())
        .given(vec![created.clone()])
        .when(TemplateCommand::UpdateTags {
            template_id: template_id.clone(),
            tags: vec![" tag1 ".to_string(), "tag1".to_string()],
        })
        .then_expect_events(vec![]);

    TemplateTestFramework::with(())
        .given(vec![created.clone()])
        .when(TemplateCommand::UpdateStatus {
            template_id: template_id.clone(),
            status: Status::Draft,
        })
        .then_expect_events(vec![]);

    TemplateTestFramework::with(())
        .given(vec![created.clone()])
        .when(TemplateCommand::UpdateVisibility {
            template_id: template_id.clone(),
            visibility: Visibility::Private,
        })
        .then_expect_events(vec![]);

    TemplateTestFramework::with(())
        .given(vec![created.clone()])
        .when(TemplateCommand::UpdateDescription {
            template_id: template_id.clone(),
            description: " Desc ".to_string(),
        })
        .then_expect_events(vec![]);

    TemplateTestFramework::with(())
        .given(vec![created.clone()])
        .when(TemplateCommand::UpdateType {
            template_id: template_id.clone(),
            r#type: vec!["VerifiableCredential".to_string()],
        })
        .then_expect_events(vec![]);

    TemplateTestFramework::with(())
        .given(vec![created.clone()])
        .when(TemplateCommand::UpdateCredentialExpiration {
            template_id: template_id.clone(),
            credential_expiration: Expiration::default(),
        })
        .then_expect_events(vec![]);

    TemplateTestFramework::with(())
        .given(vec![created])
        .when(TemplateCommand::UpdateHolderAuthorization {
            template_id,
            holder_authorization: Authorization::default(),
        })
        .then_expect_events(vec![]);
}

fn origin(digest_byte: char) -> TemplateOrigin {
    TemplateOrigin {
        publisher_uri: "https://issuer.example".to_string(),
        source_template_id: "0b7c".to_string(),
        digest: format!("sha256-{}", digest_byte.to_string().repeat(64)),
        check_for_updates: true,
    }
}

fn create_command_with_origin(template_id: &str, origin: Option<TemplateOrigin>) -> TemplateCommand {
    TemplateCommand::CreateNewTemplate {
        template_id: template_id.to_string(),
        source_template_id: None,
        title: "Test".to_string(),
        display: Box::new(None),
        data_model: DataModel::W3CVcDataModelV1_1,
        holder_type: HolderType::Individual,
        tags: None,
        status: Status::Draft,
        visibility: Visibility::Private,
        credential_expiration: None,
        description: None,
        r#type: vec![],
        schema: Box::new(None),
        schema_properties_attributes: None,
        holder_authorization: Authorization::default(),
        signing_algorithm: None,
        origin: origin.map(Box::new),
    }
}

fn template_created_event_with_origin(template_id: &str, origin: Option<TemplateOrigin>) -> TemplateEvent {
    let TemplateEvent::TemplateCreated {
        template_id,
        source_template_id,
        title,
        display,
        data_model,
        holder_type,
        modified_at,
        tags,
        status,
        visibility,
        credential_expiration,
        description,
        schema,
        schema_properties_attributes,
        holder_authorization,
        ..
    } = template_created_event_with_status(template_id, Status::Draft)
    else {
        unreachable!()
    };

    TemplateEvent::TemplateCreated {
        template_id,
        source_template_id,
        title,
        display,
        data_model,
        holder_type,
        modified_at,
        tags,
        status,
        visibility,
        credential_expiration,
        description,
        r#type: vec!["VerifiableCredential".to_string()],
        schema,
        schema_properties_attributes,
        holder_authorization,
        signing_algorithm: None,
        origin: origin.map(Box::new),
    }
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_create_template_with_origin(template_id: String) {
    TemplateTestFramework::with(())
        .given_no_previous_events()
        .when_async(create_command_with_origin(&template_id, Some(origin('a'))))
        .await
        .then_expect_events(vec![template_created_event_with_origin(
            &template_id,
            Some(origin('a')),
        )])
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_create_template_with_invalid_origin_is_rejected(template_id: String) {
    TemplateTestFramework::with(())
        .given_no_previous_events()
        .when_async(create_command_with_origin(
            &template_id,
            Some(TemplateOrigin {
                digest: "sha256-A".to_string(),
                ..origin('a')
            }),
        ))
        .await
        .then_expect_error_message(
            "Invalid origin: `digest` must be `sha256-` followed by 64 lowercase hexadecimal digits",
        )
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_update_origin_replaces_origin(template_id: String) {
    TemplateTestFramework::with(())
        .given(vec![template_created_event_with_origin(
            &template_id,
            Some(origin('a')),
        )])
        .when_async(TemplateCommand::UpdateOrigin {
            template_id: template_id.clone(),
            origin: Some(origin('b')),
        })
        .await
        .then_expect_events(vec![TemplateEvent::OriginUpdated {
            template_id,
            origin: Some(origin('b')),
            modified_at: test_utils::modified_at(),
        }])
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_update_origin_turns_update_checks_off_and_on(template_id: String) {
    let opted_out = TemplateOrigin {
        check_for_updates: false,
        ..origin('a')
    };
    TemplateTestFramework::with(())
        .given(vec![template_created_event_with_origin(
            &template_id,
            Some(origin('a')),
        )])
        .when_async(TemplateCommand::UpdateOrigin {
            template_id: template_id.clone(),
            origin: Some(opted_out.clone()),
        })
        .await
        .then_expect_events(vec![TemplateEvent::OriginUpdated {
            template_id: template_id.clone(),
            origin: Some(opted_out.clone()),
            modified_at: test_utils::modified_at(),
        }]);

    TemplateTestFramework::with(())
        .given(vec![
            template_created_event_with_origin(&template_id, Some(origin('a'))),
            TemplateEvent::OriginUpdated {
                template_id: template_id.clone(),
                origin: Some(opted_out),
                modified_at: test_utils::modified_at(),
            },
        ])
        .when_async(TemplateCommand::UpdateOrigin {
            template_id: template_id.clone(),
            origin: Some(origin('a')),
        })
        .await
        .then_expect_events(vec![TemplateEvent::OriginUpdated {
            template_id,
            origin: Some(origin('a')),
            modified_at: test_utils::modified_at(),
        }])
}

/// Whether the importer checks for updates is about the copy, not its content, so it never changes the digest.
#[test]
fn update_checks_never_change_the_digest() {
    let mut template = Template {
        origin: Some(origin('a')),
        ..Template::default()
    };
    let digest = template.public_content().digest();

    template.origin = Some(TemplateOrigin {
        check_for_updates: false,
        ..origin('a')
    });

    assert_eq!(template.public_content().digest(), digest);
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_update_origin_sets_origin_on_template_without_one(template_id: String) {
    TemplateTestFramework::with(())
        .given(vec![template_created_event_with_origin(&template_id, None)])
        .when_async(TemplateCommand::UpdateOrigin {
            template_id: template_id.clone(),
            origin: Some(origin('a')),
        })
        .await
        .then_expect_events(vec![TemplateEvent::OriginUpdated {
            template_id,
            origin: Some(origin('a')),
            modified_at: test_utils::modified_at(),
        }])
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_update_origin_with_none_removes_origin(template_id: String) {
    TemplateTestFramework::with(())
        .given(vec![template_created_event_with_origin(
            &template_id,
            Some(origin('a')),
        )])
        .when_async(TemplateCommand::UpdateOrigin {
            template_id: template_id.clone(),
            origin: None,
        })
        .await
        .then_expect_events(vec![TemplateEvent::OriginUpdated {
            template_id,
            origin: None,
            modified_at: test_utils::modified_at(),
        }])
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_update_origin_with_same_origin_emits_no_events(template_id: String) {
    TemplateTestFramework::with(())
        .given(vec![template_created_event_with_origin(
            &template_id,
            Some(origin('a')),
        )])
        .when_async(TemplateCommand::UpdateOrigin {
            template_id: template_id.clone(),
            origin: Some(origin('a')),
        })
        .await
        .then_expect_events(vec![]);

    TemplateTestFramework::with(())
        .given(vec![template_created_event_with_origin(&template_id, None)])
        .when_async(TemplateCommand::UpdateOrigin {
            template_id,
            origin: None,
        })
        .await
        .then_expect_events(vec![])
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_update_origin_with_invalid_origin_is_rejected(template_id: String) {
    TemplateTestFramework::with(())
        .given(vec![template_created_event_with_origin(&template_id, None)])
        .when_async(TemplateCommand::UpdateOrigin {
            template_id,
            origin: Some(TemplateOrigin {
                publisher_uri: "issuer.example".to_string(),
                ..origin('a')
            }),
        })
        .await
        .then_expect_error_message("Invalid origin: `publisherUri` must be an absolute URI")
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_update_origin_on_archived_template_is_rejected(template_id: String) {
    TemplateTestFramework::with(())
        .given(vec![template_created_event_with_status(&template_id, Status::Archived)])
        .when_async(TemplateCommand::UpdateOrigin {
            template_id,
            origin: Some(origin('a')),
        })
        .await
        .then_expect_error_message("Archived templates are immutable except for status changes")
}

#[rstest]
fn origin_events_apply_to_aggregate_and_view(template_id: String) {
    use crate::template::views::TemplateView;
    use cqrs_es::{EventEnvelope, View};

    let events = [
        template_created_event_with_origin(&template_id, Some(origin('a'))),
        TemplateEvent::OriginUpdated {
            template_id: template_id.clone(),
            origin: Some(origin('b')),
            modified_at: "2024-02-01T00:00:00Z".to_string(),
        },
    ];

    let mut aggregate = Template::default();
    let mut view = TemplateView::default();
    for (sequence, event) in (1..).zip(events) {
        view.update(&EventEnvelope {
            aggregate_id: template_id.clone(),
            sequence,
            payload: event.clone(),
            metadata: HashMap::new(),
        });
        aggregate.apply(event);
    }

    assert_eq!(aggregate.origin, Some(origin('b')));
    assert_eq!(view.origin, Some(origin('b')));
    assert_eq!(view.modified_at.as_deref(), Some("2024-02-01T00:00:00Z"));

    aggregate.apply(TemplateEvent::OriginUpdated {
        template_id,
        origin: None,
        modified_at: "2024-03-01T00:00:00Z".to_string(),
    });

    assert_eq!(aggregate.origin, None);
}

#[rstest]
fn template_created_event_without_origin_keeps_its_stored_form(template_id: String) {
    let event = template_created_event_with_origin(&template_id, None);
    let mut stored = serde_json::to_value(&event).unwrap();

    assert!(stored["TemplateCreated"].get("origin").is_none(), "{stored}");
    assert_eq!(serde_json::from_value::<TemplateEvent>(stored.clone()).unwrap(), event);

    stored["TemplateCreated"]["origin"] = serde_json::to_value(origin('a')).unwrap();
    assert_eq!(
        serde_json::from_value::<TemplateEvent>(stored).unwrap(),
        template_created_event_with_origin(&template_id, Some(origin('a')))
    );
}

#[test]
fn template_view_stored_without_origin_deserializes() {
    let view: Template = serde_json::from_value(serde_json::json!({
        "id": "template_id",
        "title": "Test",
        "data_model": "w3c_vc_data_model_v2-0",
        "holder_type": "individual",
        "status": "draft",
        "visibility": "private",
        "credential_expiration": { "type": "never" },
        "type": ["VerifiableCredential"],
        "schema": null,
        "holder_authorization": { "pre_authorized": true },
    }))
    .unwrap();

    assert_eq!(view.origin, None);
}

#[test]
fn delete_template_command_does_not_deserialize_as_update_origin() {
    let command: TemplateCommand = serde_json::from_value(serde_json::json!({ "template_id": "template_id" })).unwrap();

    assert!(matches!(command, TemplateCommand::DeleteTemplate { .. }), "{command:?}");

    let command: TemplateCommand =
        serde_json::from_value(serde_json::json!({ "template_id": "template_id", "origin": null })).unwrap();

    assert!(
        matches!(command, TemplateCommand::UpdateOrigin { origin: None, .. }),
        "{command:?}"
    );
}

/// A Draft W3C VCDM 2.0 template with one `name` claim, created with `description` and `schema_properties_attributes`.
fn create_command(
    template_id: &str,
    description: Option<&str>,
    schema_properties_attributes: Option<HashMap<String, PropertyAttribute>>,
) -> TemplateCommand {
    TemplateCommand::CreateNewTemplate {
        template_id: template_id.to_string(),
        source_template_id: None,
        title: "Test".to_string(),
        display: Box::new(None),
        data_model: DataModel::W3CVcDataModelV2_0,
        holder_type: HolderType::Individual,
        tags: None,
        status: Status::Draft,
        visibility: Visibility::Private,
        credential_expiration: None,
        description: description.map(ToString::to_string),
        r#type: vec![],
        schema: Box::new(Some(serde_json::json!({
            "type": "object",
            "properties": { "name": { "type": "string" } }
        }))),
        schema_properties_attributes,
        holder_authorization: Authorization::default(),
        signing_algorithm: None,
        origin: None,
    }
}

fn disclosable() -> PropertyAttribute {
    PropertyAttribute {
        selectively_disclosable: true,
        non_removable: false,
        r#type: None,
    }
}

/// The template after `commands`, each handled against the events the ones before it emitted.
async fn template_after(commands: Vec<TemplateCommand>) -> Template {
    let mut events = Vec::new();
    for command in commands {
        let emitted = TemplateTestFramework::with(())
            .given(events.clone())
            .when_async(command)
            .await
            .inspect_result()
            .unwrap();
        events.extend(emitted);
    }

    let mut template = Template::default();
    for event in events {
        template.apply(event);
    }
    template
}

/// A copy created with a description, and one whose description is updated to the same input, store and digest the
/// same, so an imported copy updated by a re-import digests like its source.
#[rstest]
#[case::padded("  padded description  ", Some("padded description"))]
#[case::empty("", None)]
#[case::blank("   ", None)]
#[serial_test::serial]
#[tokio::test]
async fn test_create_and_update_store_a_description_alike(
    template_id: String,
    #[case] description: &str,
    #[case] expected: Option<&str>,
) {
    let created = template_after(vec![create_command(&template_id, Some(description), None)]).await;
    let updated = template_after(vec![
        create_command(&template_id, None, None),
        TemplateCommand::UpdateDescription {
            template_id: template_id.clone(),
            description: description.to_string(),
        },
    ])
    .await;

    assert_eq!(created.description.as_deref(), expected);
    assert_eq!(updated.description.as_deref(), expected);
    assert_eq!(created.public_content().digest(), updated.public_content().digest());
}

/// Attribute keys are trimmed on create as on update, and no attributes are stored as `None` either way.
#[rstest]
#[case::padded_key(HashMap::from([(" /name ".to_string(), disclosable())]), Some(HashMap::from([("/name".to_string(), disclosable())])))]
#[case::empty(HashMap::new(), None)]
#[serial_test::serial]
#[tokio::test]
async fn test_create_and_update_store_schema_properties_attributes_alike(
    template_id: String,
    #[case] attributes: HashMap<String, PropertyAttribute>,
    #[case] expected: Option<HashMap<String, PropertyAttribute>>,
) {
    let created = template_after(vec![create_command(&template_id, None, Some(attributes.clone()))]).await;
    let updated = template_after(vec![
        create_command(&template_id, None, None),
        TemplateCommand::UpdateSchemaPropertiesAttributes {
            template_id: template_id.clone(),
            schema_properties_attributes: attributes,
        },
    ])
    .await;

    assert_eq!(created.schema_properties_attributes, expected);
    assert_eq!(updated.schema_properties_attributes, expected);
    assert_eq!(created.public_content().digest(), updated.public_content().digest());
}

/// The events `commands` emit, each handled against the events the ones before it emitted.
async fn events_after(commands: Vec<TemplateCommand>) -> Vec<TemplateEvent> {
    let mut events = Vec::new();
    for command in commands {
        let emitted = TemplateTestFramework::with(())
            .given(events.clone())
            .when_async(command)
            .await
            .inspect_result()
            .unwrap();
        events.extend(emitted);
    }
    events
}

/// What `command` emits against a template that has had `given`.
async fn replaced(given: Vec<TemplateEvent>, command: TemplateCommand) -> Result<Vec<TemplateEvent>, TemplateError> {
    TemplateTestFramework::with(())
        .given(given)
        .when_async(command)
        .await
        .inspect_result()
}

fn applied(events: Vec<TemplateEvent>) -> Template {
    let mut template = Template::default();
    for event in events {
        template.apply(event);
    }
    template
}

fn replace_content(template_id: &str, content: PublicTemplateContent) -> TemplateCommand {
    TemplateCommand::ReplaceContent {
        template_id: template_id.to_string(),
        content: Box::new(content),
        origin: Some(origin('a')),
    }
}

/// A source template with every public field set, unlike the plain copy `create_command(template_id, None, None)`.
fn source_command(template_id: &str) -> TemplateCommand {
    TemplateCommand::CreateNewTemplate {
        template_id: template_id.to_string(),
        source_template_id: None,
        title: "Source".to_string(),
        display: Box::new(None),
        data_model: DataModel::W3CVcDataModelV2_0,
        holder_type: HolderType::Individual,
        tags: Some(vec!["badge".to_string(), "course".to_string()]),
        status: Status::Published,
        visibility: Visibility::Public,
        credential_expiration: Some(Expiration::Duration("P30D".to_string())),
        description: Some("  The source  ".to_string()),
        r#type: vec![],
        schema: Box::new(Some(serde_json::json!({
            "type": "object",
            "properties": { "name": { "type": "string" }, "score": { "type": "number" } }
        }))),
        schema_properties_attributes: Some(HashMap::from([("/score".to_string(), disclosable())])),
        holder_authorization: Authorization::default(),
        signing_algorithm: None,
        origin: None,
    }
}

fn event_names(events: &[TemplateEvent]) -> Vec<String> {
    events
        .iter()
        .map(|event| format!("{event:?}").split([' ', '{', '(']).next().unwrap().to_string())
        .collect()
}

/// A copy replaced with a source's content digests like the source, as one re-import must leave it.
#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_replace_content_digests_like_its_source(template_id: String) {
    let source = applied(events_after(vec![source_command("source")]).await);
    let copy = events_after(vec![create_command(&template_id, None, None)]).await;

    let events = replaced(copy.clone(), replace_content(&template_id, source.public_content()))
        .await
        .unwrap();
    let replaced = applied(copy.into_iter().chain(events).collect());

    assert_eq!(replaced.public_content().digest(), source.public_content().digest());
    assert_eq!(replaced.origin, Some(origin('a')));
}

/// An Open Badges template, whose required properties the library marks as non-removable.
fn open_badges_command(template_id: &str) -> TemplateCommand {
    TemplateCommand::CreateNewTemplate {
        template_id: template_id.to_string(),
        source_template_id: None,
        title: "Badge".to_string(),
        display: Box::new(None),
        data_model: DataModel::OpenBadges3_0,
        holder_type: HolderType::Individual,
        tags: None,
        status: Status::Draft,
        visibility: Visibility::Private,
        credential_expiration: None,
        description: None,
        r#type: vec![],
        schema: Box::new(Some(serde_json::json!({
            "type": "object",
            "properties": {
                "achievement": {
                    "type": "object",
                    "properties": {
                        "name": { "type": "string" },
                        "description": { "type": "string" },
                        "criteria": { "type": "object", "properties": { "narrative": { "type": "string" } } }
                    }
                }
            }
        }))),
        schema_properties_attributes: None,
        holder_authorization: Authorization::default(),
        signing_algorithm: None,
        origin: None,
    }
}

/// A copy whose attributes were dropped locally gets the non-removable flags back with its source's content, so it
/// digests like the source again.
#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_replace_content_restores_open_badges_non_removable_flags(template_id: String) {
    let source = applied(events_after(vec![open_badges_command("source")]).await);
    let copy = events_after(vec![
        open_badges_command(&template_id),
        TemplateCommand::UpdateSchemaPropertiesAttributes {
            template_id: template_id.clone(),
            schema_properties_attributes: HashMap::new(),
        },
    ])
    .await;

    let events = replaced(copy.clone(), replace_content(&template_id, source.public_content()))
        .await
        .unwrap();
    let replaced = applied(copy.into_iter().chain(events).collect());

    let attributes = replaced.schema_properties_attributes.clone().unwrap();
    assert!(attributes["/achievement/name"].non_removable);
    assert_eq!(replaced.public_content().digest(), source.public_content().digest());
}

/// Only the fields that change emit an event, and the origin is always set, last.
#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_replace_content_emits_only_changed_fields_and_the_origin_last(template_id: String) {
    let copy = events_after(vec![create_command(&template_id, Some("Old"), None)]).await;
    let mut content = applied(copy.clone()).public_content();
    content.tags = Some(vec!["new".to_string()]);
    content.description = Some("New description".to_string());

    let events = replaced(copy.clone(), replace_content(&template_id, content))
        .await
        .unwrap();

    assert_eq!(
        event_names(&events),
        vec!["TagsUpdated", "DescriptionUpdated", "OriginUpdated"]
    );

    let unchanged = applied(copy.clone()).public_content();
    let events = replaced(copy, replace_content(&template_id, unchanged)).await.unwrap();
    assert_eq!(event_names(&events), vec!["OriginUpdated"]);
}

/// One invalid field refuses the whole replacement: nothing is emitted, so the template stays as it was.
#[rstest]
#[case::invalid_expiration(|content: &mut PublicTemplateContent| {
    content.credential_expiration = Expiration::Duration("PXD".to_string());
})]
#[case::blank_title(|content: &mut PublicTemplateContent| content.title = "  ".to_string())]
#[case::invalid_schema(|content: &mut PublicTemplateContent| {
    content.schema = Some(serde_json::json!({ "type": "object", "properties": { "tags": { "type": "list" } } }));
})]
#[case::attribute_of_no_field(|content: &mut PublicTemplateContent| {
    content.schema_properties_attributes = Some(HashMap::from([("/missing".to_string(), disclosable())]));
})]
#[serial_test::serial]
#[tokio::test]
async fn test_replace_content_is_all_or_nothing(
    template_id: String,
    #[case] break_content: fn(&mut PublicTemplateContent),
) {
    let copy = events_after(vec![create_command(&template_id, Some("Old"), None)]).await;
    let mut content = applied(copy.clone()).public_content();
    // Valid changes before and after the invalid one must not be emitted either.
    content.title = "New title".to_string();
    content.description = Some("New description".to_string());
    break_content(&mut content);

    assert!(replaced(copy, replace_content(&template_id, content)).await.is_err());
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_replace_content_refuses_an_invalid_origin(template_id: String) {
    let copy = events_after(vec![create_command(&template_id, Some("Old"), None)]).await;
    let mut content = applied(copy.clone()).public_content();
    content.title = "New title".to_string();

    let result = replaced(
        copy,
        TemplateCommand::ReplaceContent {
            template_id: template_id.clone(),
            content: Box::new(content),
            origin: Some(TemplateOrigin {
                digest: "sha256-A".to_string(),
                ..origin('a')
            }),
        },
    )
    .await;

    assert!(matches!(result, Err(TemplateError::InvalidOrigin(_))), "{result:?}");
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_replace_content_refuses_an_archived_template(template_id: String) {
    let given = vec![template_created_event_with_status(&template_id, Status::Archived)];
    let content = applied(given.clone()).public_content();

    let result = replaced(given, replace_content(&template_id, content)).await;

    assert!(
        matches!(result, Err(TemplateError::ArchivedTemplateImmutable)),
        "{result:?}"
    );
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_replace_content_refuses_another_data_model_or_holder_type(template_id: String) {
    let copy = events_after(vec![create_command(&template_id, None, None)]).await;
    let content = applied(copy.clone()).public_content();

    let result = replaced(
        copy.clone(),
        replace_content(
            &template_id,
            PublicTemplateContent {
                data_model: DataModel::OpenBadges3_0,
                ..content.clone()
            },
        ),
    )
    .await;
    assert!(matches!(result, Err(TemplateError::DataModelImmutable)), "{result:?}");

    let result = replaced(
        copy,
        replace_content(
            &template_id,
            PublicTemplateContent {
                holder_type: HolderType::Organization,
                ..content
            },
        ),
    )
    .await;
    assert!(matches!(result, Err(TemplateError::HolderTypeImmutable)), "{result:?}");
}

/// The command enum is untagged: a replacement must not be read as `UpdateOrigin`, nor an origin update as a
/// replacement.
#[tokio::test]
async fn replace_content_and_update_origin_deserialize_apart() {
    let content = applied(events_after(vec![create_command("copy", None, None)]).await).public_content();

    let command: TemplateCommand = serde_json::from_value(serde_json::json!({
        "template_id": "copy",
        "content": content,
        "origin": origin('a'),
    }))
    .unwrap();
    assert!(matches!(command, TemplateCommand::ReplaceContent { .. }), "{command:?}");

    let command: TemplateCommand =
        serde_json::from_value(serde_json::json!({ "template_id": "copy", "origin": origin('a') })).unwrap();
    assert!(matches!(command, TemplateCommand::UpdateOrigin { .. }), "{command:?}");
}

/// A schema that refers to another document is refused, when a template is created and when its schema is updated.
#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_schema_referring_to_another_document_is_refused(template_id: String) {
    let schema = serde_json::json!({
        "type": "object",
        "properties": { "name": { "$ref": "https://schemas.example.org/name.json" } }
    });
    let assert_refused = |error: TemplateError| {
        let message = error.to_string();
        assert!(message.starts_with("Invalid JSON Schema: "), "{message}");
        assert!(
            message.ends_with("a template schema cannot refer to another document"),
            "{message}"
        );
    };

    let mut create = create_command(&template_id, None, None);
    if let TemplateCommand::CreateNewTemplate { schema: created, .. } = &mut create {
        **created = Some(schema.clone());
    }
    assert_refused(replaced(vec![], create).await.unwrap_err());

    let created = events_after(vec![create_command(&template_id, None, None)]).await;
    let update = TemplateCommand::UpdateSchema {
        template_id: template_id.clone(),
        schema,
    };
    assert_refused(replaced(created, update).await.unwrap_err());
}

// ── structured schemas: nested objects, lists and tables ────────────────────

/// `create_command` for a template of `data_model` with `schema`.
fn create_command_with_schema(
    template_id: &str,
    data_model: DataModel,
    schema: serde_json::Value,
    schema_properties_attributes: Option<HashMap<String, PropertyAttribute>>,
) -> TemplateCommand {
    let mut command = create_command(template_id, None, schema_properties_attributes);
    if let TemplateCommand::CreateNewTemplate {
        data_model: created_data_model,
        schema: created_schema,
        ..
    } = &mut command
    {
        *created_data_model = data_model;
        **created_schema = Some(schema);
    }
    command
}

fn update_schema(template_id: &str, schema: serde_json::Value) -> TemplateCommand {
    TemplateCommand::UpdateSchema {
        template_id: template_id.to_string(),
        schema,
    }
}

/// The structured schema without its property `key`.
fn structured_schema_without(key: &str) -> serde_json::Value {
    let mut schema = structured_schema();
    schema["properties"].as_object_mut().unwrap().remove(key);
    schema["required"]
        .as_array_mut()
        .unwrap()
        .retain(|required| required != key);
    schema
}

/// A template keeps nested objects, lists and tables as they were written, with the attributes of its top-level
/// properties: an object or an array carries one for the whole of it.
#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_create_template_with_nested_objects_lists_and_tables(template_id: String) {
    let attributes = structured_schema_properties_attributes();
    assert!(attributes.contains_key("/Address") && attributes.contains_key("/Completed classes"));

    let template = applied(
        events_after(vec![create_command_with_schema(
            &template_id,
            DataModel::W3CVcDataModelV2_0,
            structured_schema(),
            Some(attributes.clone()),
        )])
        .await,
    );

    assert_eq!(*template.schema, Some(structured_schema()));
    assert_eq!(template.schema_properties_attributes, Some(attributes));
}

/// Every data model but Open Badges takes arrays, on create and on a later schema update.
#[rstest]
#[case::w3c_vc_1_1(DataModel::W3CVcDataModelV1_1)]
#[case::w3c_vc_2_0(DataModel::W3CVcDataModelV2_0)]
#[case::european_learning_model(DataModel::EuropeanLearningModelV3_3)]
#[serial_test::serial]
#[tokio::test]
async fn test_arrays_are_accepted_outside_open_badges(template_id: String, #[case] data_model: DataModel) {
    let created = events_after(vec![create_command_with_schema(
        &template_id,
        data_model.clone(),
        structured_schema(),
        None,
    )])
    .await;
    assert_eq!(*applied(created).schema, Some(structured_schema()));

    let flat = serde_json::json!({ "type": "object", "properties": { "name": { "type": "string" } } });
    let updated = events_after(vec![
        create_command_with_schema(&template_id, data_model, flat, None),
        update_schema(&template_id, structured_schema()),
    ])
    .await;
    assert_eq!(event_names(&updated), vec!["TemplateCreated", "SchemaUpdated"]);
    assert_eq!(*applied(updated).schema, Some(structured_schema()));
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
#[serial_test::serial]
#[tokio::test]
async fn test_attribute_key_addresses_a_property(template_id: String, #[case] key: &str) {
    let attributes = HashMap::from([(key.to_string(), disclosable())]);

    let template = applied(
        events_after(vec![create_command_with_schema(
            &template_id,
            DataModel::W3CVcDataModelV2_0,
            structured_schema(),
            Some(attributes.clone()),
        )])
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
#[serial_test::serial]
#[tokio::test]
async fn test_attribute_key_must_address_a_property(template_id: String, #[case] key: &str) {
    let command = create_command_with_schema(
        &template_id,
        DataModel::W3CVcDataModelV2_0,
        structured_schema(),
        Some(HashMap::from([(key.to_string(), disclosable())])),
    );

    let error = replaced(vec![], command).await.unwrap_err();

    assert_eq!(
        error.to_string(),
        format!(
            "Invalid schema_properties_attributes key(s): The following keys do not match any field in \
             schema.properties: [{key}]"
        )
    );
}

/// A schema update drops the attribute of an object that is gone, and keeps the one of an object whose inside
/// changed.
#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_update_schema_prunes_attribute_of_removed_object(template_id: String) {
    let attributes = structured_schema_properties_attributes();
    let created = events_after(vec![create_command_with_schema(
        &template_id,
        DataModel::W3CVcDataModelV2_0,
        structured_schema(),
        Some(attributes.clone()),
    )])
    .await;

    let mut changed_inside = structured_schema();
    changed_inside["properties"]["Address"]["properties"]
        .as_object_mut()
        .unwrap()
        .remove("Coordinates");
    let events = replaced(created.clone(), update_schema(&template_id, changed_inside))
        .await
        .unwrap();
    assert_eq!(event_names(&events), vec!["SchemaUpdated"]);

    let mut events = created;
    events.extend(
        replaced(
            events.clone(),
            update_schema(&template_id, structured_schema_without("Address")),
        )
        .await
        .unwrap(),
    );
    assert_eq!(
        event_names(&events),
        vec!["TemplateCreated", "SchemaUpdated", "SchemaPropertiesAttributesUpdated"]
    );
    let mut expected = attributes;
    expected.remove("/Address");
    assert_eq!(applied(events).schema_properties_attributes, Some(expected));
}

/// A non-removable object or array has to stay in the schema, like a non-removable leaf.
#[rstest]
#[case::object("Address")]
#[case::table("Completed classes")]
#[serial_test::serial]
#[tokio::test]
async fn test_update_schema_keeps_non_removable_object_and_array(template_id: String, #[case] key: &str) {
    let mut created = events_after(vec![create_command_with_schema(
        &template_id,
        DataModel::W3CVcDataModelV2_0,
        structured_schema(),
        Some(structured_schema_properties_attributes()),
    )])
    .await;
    // Only the system sets the flag, so it is set on the event.
    let TemplateEvent::TemplateCreated {
        schema_properties_attributes: Some(attributes),
        ..
    } = &mut created[0]
    else {
        panic!("the template was not created with attributes");
    };
    attributes.get_mut(&format!("/{key}")).unwrap().non_removable = true;

    let error = replaced(created, update_schema(&template_id, structured_schema_without(key)))
        .await
        .unwrap_err();

    assert_eq!(
        error.to_string(),
        format!(
            "Cannot remove immutable schema properties: The following non-removable properties cannot be removed from the \
             schema: [/{key}]"
        )
    );
}

/// The schema of a template describes the claims, an object: an array is refused at its root, on create and on a
/// schema update. An Open Badges template refuses it too, on create for the properties it lacks.
#[rstest]
#[case::array(serde_json::json!({ "type": "array", "items": { "type": "string" } }))]
#[case::array_in_type_list(serde_json::json!({ "type": ["array", "null"], "items": { "type": "string" } }))]
#[serial_test::serial]
#[tokio::test]
async fn test_schema_root_cannot_be_an_array(
    template_id: String,
    #[case] schema: serde_json::Value,
    #[values(
        DataModel::W3CVcDataModelV1_1,
        DataModel::W3CVcDataModelV2_0,
        DataModel::EuropeanLearningModelV3_3
    )]
    data_model: DataModel,
) {
    let message = "Invalid JSON Schema: The schema of a template describes an object and cannot be an array. Define \
                   arrays as properties of the schema.";

    let create = create_command_with_schema(&template_id, data_model, schema.clone(), None);
    assert_eq!(replaced(vec![], create).await.unwrap_err().to_string(), message);

    let created = events_after(vec![create_command(&template_id, None, None)]).await;
    let error = replaced(created, update_schema(&template_id, schema))
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), message);
}

/// `properties` say nothing about an array, so a key can't lead through them either.
#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_array_with_properties_is_addressed_as_a_whole(template_id: String) {
    let schema =
        |skills: serde_json::Value| serde_json::json!({ "type": "object", "properties": { "Skills": skills } });
    let object = schema(serde_json::json!({
        "type": "object",
        "properties": { "Label": { "type": "string" } }
    }));
    let array = schema(serde_json::json!({
        "type": "array",
        "items": { "type": "string" },
        "properties": { "Label": { "type": "string" } }
    }));
    let attributes = |key: &str| Some(HashMap::from([(key.to_string(), disclosable())]));
    let create = |schema: &serde_json::Value, key: &str| {
        create_command_with_schema(
            &template_id,
            DataModel::W3CVcDataModelV2_0,
            schema.clone(),
            attributes(key),
        )
    };

    assert!(replaced(vec![], create(&array, "/Skills")).await.is_ok());
    assert!(replaced(vec![], create(&array, "/Skills/Label")).await.is_err());

    // An object that becomes such an array loses the attributes of what was inside it.
    let mut events = events_after(vec![create(&object, "/Skills/Label")]).await;
    events.extend(
        replaced(events.clone(), update_schema(&template_id, array))
            .await
            .unwrap(),
    );
    assert_eq!(
        event_names(&events),
        vec!["TemplateCreated", "SchemaUpdated", "SchemaPropertiesAttributesUpdated"]
    );
    assert_eq!(applied(events).schema_properties_attributes, None);
}

/// Attributes are replaced under the same rule as on create: an object or an array as a whole, nothing inside an
/// array.
#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_update_attributes_addresses_objects_and_arrays_as_a_whole(template_id: String) {
    let created = events_after(vec![create_command_with_schema(
        &template_id,
        DataModel::W3CVcDataModelV2_0,
        structured_schema(),
        None,
    )])
    .await;
    let update = |keys: &[&str]| TemplateCommand::UpdateSchemaPropertiesAttributes {
        template_id: template_id.clone(),
        schema_properties_attributes: keys.iter().map(|key| (key.to_string(), disclosable())).collect(),
    };

    let keys = ["/Address", "/Address/Coordinates", "/Skills", "/Completed classes"];
    let mut events = created.clone();
    events.extend(replaced(created.clone(), update(&keys)).await.unwrap());
    assert_eq!(
        event_names(&events),
        vec!["TemplateCreated", "SchemaPropertiesAttributesUpdated"]
    );
    let mut stored: Vec<String> = applied(events)
        .schema_properties_attributes
        .unwrap()
        .into_keys()
        .collect();
    stored.sort();
    assert_eq!(
        stored,
        vec!["/Address", "/Address/Coordinates", "/Completed classes", "/Skills"]
    );

    let error = replaced(created, update(&["/Address", "/Completed classes/Code"]))
        .await
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "Invalid schema_properties_attributes key(s): The following keys do not match any field in \
         schema.properties: [/Completed classes/Code]"
    );
}

/// An Open Badges template takes an attribute for an object as a whole next to the ones it gets for its leaves, and
/// its required leaves stay non-removable.
#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_open_badges_template_takes_attribute_for_whole_object(template_id: String) {
    let schema = serde_json::json!({
        "type": "object",
        "properties": {
            "achievement": {
                "type": "object",
                "properties": {
                    "name": { "type": "string" },
                    "description": { "type": "string" },
                    "criteria": {
                        "type": "object",
                        "properties": { "narrative": { "type": "string" } }
                    }
                }
            }
        }
    });

    let attributes = applied(
        events_after(vec![create_command_with_schema(
            &template_id,
            DataModel::OpenBadges3_0,
            schema,
            Some(HashMap::from([("/achievement".to_string(), disclosable())])),
        )])
        .await,
    )
    .schema_properties_attributes
    .unwrap();

    assert_eq!(attributes.get("/achievement"), Some(&disclosable()));
    for required in [
        "/achievement/name",
        "/achievement/description",
        "/achievement/criteria/narrative",
    ] {
        assert!(attributes[required].non_removable, "{required}");
    }
}

/// A property that names no type is read by its `properties`, as an object is, whatever else its schema holds.
#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn test_untyped_property_with_properties_is_addressed_as_an_object(template_id: String) {
    let schema = serde_json::json!({
        "type": "object",
        "properties": {
            "Mixed": {
                "properties": { "Label": { "type": "string" } },
                "items": { "type": "string" }
            }
        }
    });

    for key in ["/Mixed", "/Mixed/Label"] {
        let command = create_command_with_schema(
            &template_id,
            DataModel::W3CVcDataModelV2_0,
            schema.clone(),
            Some(HashMap::from([(key.to_string(), disclosable())])),
        );
        assert!(replaced(vec![], command).await.is_ok(), "{key}");
    }
}

/// Templates created before they had a signing algorithm sign with the preferred one.
#[test]
fn a_template_without_a_signing_algorithm_has_none() {
    let stored: TemplateEvent = serde_json::from_value(serde_json::json!({
        "TemplateCreated": {
            "template_id": "template_id",
            "source_template_id": null,
            "title": "Test",
            "display": null,
            "data_model": "w3c_vc_data_model_v1-1",
            "holder_type": "individual",
            "modified_at": "2024-01-01T00:00:00Z",
            "tags": null,
            "status": "draft",
            "visibility": "private",
            "credential_expiration": { "type": "never" },
            "description": null,
            "type": [],
            "schema": null,
            "schema_properties_attributes": null,
            "holder_authorization": { "pre_authorized": true }
        }
    }))
    .unwrap();
    let mut template = Template::default();

    template.apply(stored);

    assert_eq!(template.signing_algorithm, None);
}

#[rstest]
#[case::sets_it(None, Some(JwsAlgorithm::MlDsa65))]
#[case::clears_it(Some(JwsAlgorithm::MlDsa65), None)]
#[serial_test::serial]
#[tokio::test]
async fn update_signing_algorithm_sets_and_clears_it(
    template_id: String,
    #[case] before: Option<JwsAlgorithm>,
    #[case] after: Option<JwsAlgorithm>,
) {
    let created = sd_jwt_template_created_event(&template_id, before);

    TemplateTestFramework::with(())
        .given(vec![created])
        .when_async(TemplateCommand::UpdateSigningAlgorithm {
            template_id: template_id.clone(),
            signing_algorithm: after,
        })
        .await
        .then_expect_events(vec![TemplateEvent::SigningAlgorithmUpdated {
            template_id,
            signing_algorithm: after,
            modified_at: test_utils::modified_at(),
        }])
}

/// The creation of a draft template whose credentials are issued as SD-JWT VCs, signed with `signing_algorithm`.
fn sd_jwt_template_created_event(template_id: &str, signing_algorithm: Option<JwsAlgorithm>) -> TemplateEvent {
    template_created_event(
        template_id,
        DataModel::W3CVcDataModelV2_0,
        HolderType::Individual,
        signing_algorithm,
    )
}

/// The creation of a draft template of `data_model` for holders of `holder_type`, signed with `signing_algorithm`.
fn template_created_event(
    template_id: &str,
    data_model: DataModel,
    holder_type: HolderType,
    signing_algorithm: Option<JwsAlgorithm>,
) -> TemplateEvent {
    let mut created = template_created_event_with_status(template_id, Status::Draft);
    if let TemplateEvent::TemplateCreated {
        data_model: created_data_model,
        holder_type: created_holder_type,
        signing_algorithm: created_signing_algorithm,
        ..
    } = &mut created
    {
        *created_data_model = data_model;
        *created_holder_type = holder_type;
        *created_signing_algorithm = signing_algorithm;
    }
    created
}

/// A template of data model 1.1, or for organizations, issues `jwt_vc_json` credentials, which ML-DSA can't sign.
#[rstest]
#[case::data_model_1_1(DataModel::W3CVcDataModelV1_1, HolderType::Individual)]
#[case::organization(DataModel::W3CVcDataModelV2_0, HolderType::Organization)]
#[serial_test::serial]
#[tokio::test]
async fn a_template_issued_as_jwt_vc_json_refuses_an_ml_dsa_signing_algorithm(
    template_id: String,
    #[case] data_model: DataModel,
    #[case] holder_type: HolderType,
) {
    for algorithm in [JwsAlgorithm::MlDsa44, JwsAlgorithm::MlDsa65, JwsAlgorithm::MlDsa87] {
        TemplateTestFramework::with(())
            .given(vec![template_created_event(
                &template_id,
                data_model.clone(),
                holder_type.clone(),
                None,
            )])
            .when_async(TemplateCommand::UpdateSigningAlgorithm {
                template_id: template_id.clone(),
                signing_algorithm: Some(algorithm),
            })
            .await
            .then_expect_error_message(&format!(
                "The template's credentials are issued as `jwt_vc_json`, which can't be signed with {algorithm}; use \
                 ES256 or EdDSA"
            ));
    }
}

#[rstest]
#[case::data_model_1_1(DataModel::W3CVcDataModelV1_1, HolderType::Individual)]
#[case::organization(DataModel::W3CVcDataModelV2_0, HolderType::Organization)]
#[serial_test::serial]
#[tokio::test]
async fn a_template_issued_as_jwt_vc_json_takes_the_algorithms_of_its_format(
    template_id: String,
    #[case] data_model: DataModel,
    #[case] holder_type: HolderType,
) {
    for algorithm in [JwsAlgorithm::ES256, JwsAlgorithm::EdDSA] {
        TemplateTestFramework::with(())
            .given(vec![template_created_event(
                &template_id,
                data_model.clone(),
                holder_type.clone(),
                None,
            )])
            .when_async(TemplateCommand::UpdateSigningAlgorithm {
                template_id: template_id.clone(),
                signing_algorithm: Some(algorithm),
            })
            .await
            .then_expect_events(vec![TemplateEvent::SigningAlgorithmUpdated {
                template_id: template_id.clone(),
                signing_algorithm: Some(algorithm),
                modified_at: test_utils::modified_at(),
            }]);
    }
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn a_new_template_issued_as_jwt_vc_json_refuses_an_ml_dsa_signing_algorithm(template_id: String) {
    TemplateTestFramework::with(())
        .given_no_previous_events()
        .when_async(TemplateCommand::CreateNewTemplate {
            template_id,
            source_template_id: None,
            title: "Diploma".to_string(),
            display: Box::new(None),
            data_model: DataModel::W3CVcDataModelV2_0,
            holder_type: HolderType::Organization,
            tags: None,
            status: Status::Draft,
            visibility: Visibility::Private,
            credential_expiration: None,
            description: None,
            r#type: vec![],
            schema: Box::new(None),
            schema_properties_attributes: None,
            holder_authorization: Authorization::default(),
            signing_algorithm: Some(JwsAlgorithm::MlDsa65),
            origin: None,
        })
        .await
        .then_expect_error_message(
            "The template's credentials are issued as `jwt_vc_json`, which can't be signed with ML-DSA-65; use ES256 \
             or EdDSA",
        )
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn a_new_template_refuses_an_unsupported_signing_algorithm(template_id: String) {
    TemplateTestFramework::with(())
        .given_no_previous_events()
        .when_async(TemplateCommand::CreateNewTemplate {
            template_id,
            source_template_id: None,
            title: "Diploma".to_string(),
            display: Box::new(None),
            data_model: DataModel::W3CVcDataModelV2_0,
            holder_type: HolderType::Individual,
            tags: None,
            status: Status::Draft,
            visibility: Visibility::Private,
            credential_expiration: None,
            description: None,
            r#type: vec![],
            schema: Box::new(None),
            schema_properties_attributes: None,
            holder_authorization: Authorization::default(),
            signing_algorithm: Some(JwsAlgorithm::RS256),
            origin: None,
        })
        .await
        .then_expect_error_message(
            "Credentials can't be signed with RS256; use ES256, EdDSA, ML-DSA-44, ML-DSA-65 or ML-DSA-87",
        )
}

#[rstest]
#[serial_test::serial]
#[tokio::test]
async fn a_template_refuses_an_unsupported_signing_algorithm(template_id: String) {
    TemplateTestFramework::with(())
        .given(vec![template_created_event_with_status(&template_id, Status::Draft)])
        .when_async(TemplateCommand::UpdateSigningAlgorithm {
            template_id,
            signing_algorithm: Some(JwsAlgorithm::RS256),
        })
        .await
        .then_expect_error_message(
            "Credentials can't be signed with RS256; use ES256, EdDSA, ML-DSA-44, ML-DSA-65 or ML-DSA-87",
        )
}
