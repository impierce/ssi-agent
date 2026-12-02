//! Differential tests: a path the scenarios of the model do not cover, decided by `agent_library` and by this crate
//! step after step, each on its own history. Every step must end alike: the same events, but for `modified_at`,
//! which the events of `agent_library` carry and those of this crate do not (`L-B-5`), or the same refusal.
//!
//! The comparisons of the facade with the HTTP handlers on `agent_library` need a database; they are in the database
//! tests.

use crate::conformance::{Adapter, LIBRARY, TEMPLATE};
use agent_library::template::aggregate::test_utils::{structured_schema, structured_schema_properties_attributes};
use agent_library::template::aggregate::Template;
use agent_library::template::command::TemplateCommand;
use agent_library::template::event::TemplateEvent as TheirEvent;
use cqrs_es::test::TestFramework;
use model_conformance::scenario::{error_variant, untag};
use model_conformance::{Message, Model, Outcome, ScenarioAdapter};
use serde_json::{json, Value};

/// Decides `command` of `agent_library` on `history`, and returns the outcome in the names of the model, without
/// `modified_at`.
async fn theirs(
    model: &Model,
    history: &[TheirEvent],
    command: TemplateCommand,
) -> Result<(Outcome, Vec<TheirEvent>), String> {
    let names = model.names(LIBRARY, TEMPLATE).map_err(|error| error.0)?;
    match TestFramework::<Template>::with(())
        .given(history.to_vec())
        .when_async(command)
        .await
        .inspect_result()
    {
        Ok(events) => {
            let messages = events
                .iter()
                .map(|event| {
                    let (variant, mut data) = untag(serde_json::to_value(event).map_err(|error| error.to_string())?)?;
                    if let Some(object) = data.as_object_mut() {
                        object.remove("modified_at");
                    }
                    Ok(Message {
                        name: names.event_name(&variant).map_err(|error| error.0)?.to_string(),
                        data,
                    })
                })
                .collect::<Result<Vec<_>, String>>()?;
            Ok((Outcome::Events(messages), events))
        }
        Err(error) => Ok((
            Outcome::Rejected {
                error: error_variant(&error),
            },
            vec![],
        )),
    }
}

/// Runs `steps` on both implementations, each a command of `agent_library` and the same command as the model names
/// it, with its data, and fails at the first step that does not end alike.
async fn decide_alike(steps: Vec<(TemplateCommand, &str, Value)>) {
    let model = Model::load().unwrap();
    let ours = Adapter { aggregate: TEMPLATE };
    let mut their_history = Vec::new();
    let mut our_history: Vec<Message> = Vec::new();
    for (index, (their_command, name, data)) in steps.into_iter().enumerate() {
        let (their_outcome, their_events) = theirs(&model, &their_history, their_command).await.unwrap();
        let our_outcome = ours
            .run(
                our_history.clone(),
                Message {
                    name: name.to_string(),
                    data,
                },
            )
            .await
            .unwrap();
        assert_eq!(our_outcome, their_outcome, "step {index}, `{name}`");
        their_history.extend(their_events);
        if let Outcome::Events(events) = our_outcome {
            our_history.extend(events);
        }
    }
}

fn origin() -> Value {
    json!({
        "publisherUri": "did:web:university.example",
        "sourceTemplateId": "diploma",
        "digest": format!("sha256-{}", "0".repeat(64)),
        "checkForUpdates": true,
    })
}

/// A template with nested objects, lists and tables, as a form builder writes it, through its life: its attributes
/// replaced, a nested property removed from its schema, which drops its attribute, its content replaced, published,
/// archived and deleted. No scenario holds such a schema.
#[tokio::test]
#[allow(clippy::too_many_lines, reason = "one command of each implementation per step")]
async fn a_structured_template_is_decided_alike() {
    let template_id = "template-1";
    let schema = structured_schema();
    let attributes = structured_schema_properties_attributes();
    let mut reduced = schema.clone();
    let removed = reduced["properties"]
        .as_object_mut()
        .unwrap()
        .keys()
        .next()
        .cloned()
        .unwrap();
    reduced["properties"].as_object_mut().unwrap().remove(&removed);
    let some_attributes: std::collections::HashMap<_, _> = attributes.clone().into_iter().take(2).collect();
    let content = json!({
        "title": "Transcript of records",
        "description": "  ",
        // A logo changes the public content, which a display of an empty name alone does not (L-B-16).
        "display": { "name": "", "logo": { "uri": "https://university.example/logo.png" } },
        "dataModel": "w3c_vc_data_model_v2-0",
        "holderType": "individual",
        "type": ["Transcript", "VerifiableCredential", "Transcript"],
        "tags": [" grades ", "grades"],
        "credentialExpiration": { "type": "duration", "value": "P1Y" },
        "schema": schema,
        "schemaPropertiesAttributes": attributes,
    });

    let create = json!({
        "template_id": template_id,
        "source_template_id": null,
        "title": " Transcript ",
        "display": null,
        "data_model": "w3c_vc_data_model_v2-0",
        "holder_type": "individual",
        "tags": ["grades"],
        "status": "draft",
        "visibility": "private",
        "credential_expiration": null,
        "description": "All grades",
        "type": [],
        "schema": schema,
        "schema_properties_attributes": attributes,
        "holder_authorization": { "pre_authorized": true },
        "origin": origin(),
    });
    let steps = vec![
        (
            TemplateCommand::CreateNewTemplate {
                template_id: template_id.to_string(),
                source_template_id: None,
                title: " Transcript ".to_string(),
                display: Box::new(None),
                data_model: serde_json::from_value(json!("w3c_vc_data_model_v2-0")).unwrap(),
                holder_type: serde_json::from_value(json!("individual")).unwrap(),
                tags: Some(vec!["grades".to_string()]),
                status: serde_json::from_value(json!("draft")).unwrap(),
                visibility: serde_json::from_value(json!("private")).unwrap(),
                credential_expiration: None,
                description: Some("All grades".to_string()),
                r#type: vec![],
                schema: Box::new(Some(schema.clone())),
                schema_properties_attributes: Some(attributes.clone()),
                holder_authorization: serde_json::from_value(json!({ "pre_authorized": true })).unwrap(),
                origin: Some(Box::new(serde_json::from_value(origin()).unwrap())),
            },
            "create-new-template",
            create,
        ),
        (
            TemplateCommand::UpdateSchemaPropertiesAttributes {
                template_id: template_id.to_string(),
                schema_properties_attributes: some_attributes.clone(),
            },
            "update-schema-properties-attributes",
            json!({ "template_id": template_id, "schema_properties_attributes": some_attributes }),
        ),
        (
            TemplateCommand::UpdateSchemaPropertiesAttributes {
                template_id: template_id.to_string(),
                schema_properties_attributes: attributes.clone(),
            },
            "update-schema-properties-attributes",
            json!({ "template_id": template_id, "schema_properties_attributes": attributes }),
        ),
        (
            TemplateCommand::UpdateSchema {
                template_id: template_id.to_string(),
                schema: reduced.clone(),
            },
            "update-schema",
            json!({ "template_id": template_id, "schema": reduced }),
        ),
        (
            TemplateCommand::ReplaceContent {
                template_id: template_id.to_string(),
                content: Box::new(serde_json::from_value(content.clone()).unwrap()),
                origin: None,
            },
            "replace-content",
            json!({ "template_id": template_id, "content": content, "origin": null }),
        ),
        (
            TemplateCommand::UpdateStatus {
                template_id: template_id.to_string(),
                status: serde_json::from_value(json!("published")).unwrap(),
            },
            "update-status",
            json!({ "template_id": template_id, "status": "published" }),
        ),
        (
            TemplateCommand::DeleteTemplate {
                template_id: template_id.to_string(),
            },
            "delete-template",
            json!({ "template_id": template_id }),
        ),
        (
            TemplateCommand::UpdateStatus {
                template_id: template_id.to_string(),
                status: serde_json::from_value(json!("archived")).unwrap(),
            },
            "update-status",
            json!({ "template_id": template_id, "status": "archived" }),
        ),
        (
            TemplateCommand::DeleteTemplate {
                template_id: template_id.to_string(),
            },
            "delete-template",
            json!({ "template_id": template_id }),
        ),
    ];
    decide_alike(steps).await;
}
