//! A path the scenarios of the model do not cover: a template with nested objects, lists and tables, as a form builder
//! writes it, through its life, decided step after step by the deciders of this crate. Until the cut-over, the same
//! steps were compared with the implementation on `cqrs-es`, which decided them alike.

use crate::conformance::{Adapter, TEMPLATE};
use crate::test_utils::{structured_schema, structured_schema_properties_attributes};
use model_conformance::{Message, Outcome, ScenarioAdapter};
use serde_json::{json, Value};

fn origin() -> Value {
    json!({
        "publisherUri": "did:web:university.example",
        "sourceTemplateId": "diploma",
        "digest": format!("sha256-{}", "0".repeat(64)),
        "checkForUpdates": true,
    })
}

/// The names of the events of `outcome`, or the refusal.
fn names(outcome: &Outcome) -> Vec<String> {
    match outcome {
        Outcome::Events(events) => events.iter().map(|event| event.name.clone()).collect(),
        Outcome::Rejected { error } => vec![format!("rejected: {error}")],
    }
}

/// Its attributes replaced, a nested property removed from its schema, which drops its attribute, its content
/// replaced, published, refused deletion while published, archived and deleted.
#[tokio::test]
#[allow(clippy::too_many_lines, reason = "one command per step")]
async fn a_structured_template_goes_through_its_life() {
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
    let steps: Vec<(&str, Value, &[&str])> = vec![
        ("create-new-template", create, &["created"]),
        (
            "update-schema-properties-attributes",
            json!({ "template_id": template_id, "schema_properties_attributes": some_attributes }),
            &["schema-properties-attributes-updated"],
        ),
        (
            "update-schema-properties-attributes",
            json!({ "template_id": template_id, "schema_properties_attributes": attributes }),
            &["schema-properties-attributes-updated"],
        ),
        (
            "update-schema",
            json!({ "template_id": template_id, "schema": reduced }),
            &["schema-updated", "schema-properties-attributes-updated"],
        ),
        (
            "replace-content",
            json!({ "template_id": template_id, "content": content, "origin": null }),
            &[
                "title-updated",
                "display-updated",
                "credential-expiration-updated",
                "description-updated",
                "type-updated",
                "schema-updated",
                "schema-properties-attributes-updated",
                "origin-updated",
            ],
        ),
        (
            "update-status",
            json!({ "template_id": template_id, "status": "published" }),
            &["status-updated"],
        ),
        (
            "delete-template",
            json!({ "template_id": template_id }),
            &["rejected: TemplateError::ArchiveBeforeDeleteRequired"],
        ),
        (
            "update-status",
            json!({ "template_id": template_id, "status": "archived" }),
            &["status-updated"],
        ),
        ("delete-template", json!({ "template_id": template_id }), &["deleted"]),
    ];

    let adapter = Adapter { aggregate: TEMPLATE };
    let mut history: Vec<Message> = Vec::new();
    for (index, (name, data, expected)) in steps.into_iter().enumerate() {
        let outcome = adapter
            .run(
                history.clone(),
                Message {
                    name: name.to_string(),
                    data,
                },
            )
            .await
            .unwrap();
        assert_eq!(names(&outcome), expected, "step {index}, `{name}`: {outcome:?}");
        if let Outcome::Events(events) = outcome {
            history.extend(events);
        }
    }
}
