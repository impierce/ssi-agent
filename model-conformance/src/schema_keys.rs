//! The keys of the JSON Schemas of the model's commands, events, queries and read models. A property written as a YAML
//! flow mapping with an unquoted description that holds a comma, `{ type: string, description: a name, as given }`,
//! parses as a key `as given` with the value `null` next to `description`. `esdm lint` accepts it, and a JSON Schema
//! validator ignores unknown keys, so only this check finds such stray keys.

use crate::model::{Model, Source};
use serde_json::Value;

/// The keywords of JSON Schema 2020-12, and of draft 7 where it differs (`definitions`, `dependencies`,
/// `additionalItems`).
const KEYWORDS: &[&str] = &[
    "$anchor",
    "$comment",
    "$defs",
    "$dynamicAnchor",
    "$dynamicRef",
    "$id",
    "$ref",
    "$schema",
    "$vocabulary",
    "additionalItems",
    "additionalProperties",
    "allOf",
    "anyOf",
    "const",
    "contains",
    "contentEncoding",
    "contentMediaType",
    "contentSchema",
    "default",
    "definitions",
    "dependencies",
    "dependentRequired",
    "dependentSchemas",
    "deprecated",
    "description",
    "else",
    "enum",
    "examples",
    "exclusiveMaximum",
    "exclusiveMinimum",
    "format",
    "if",
    "items",
    "maxContains",
    "maxItems",
    "maxLength",
    "maxProperties",
    "maximum",
    "minContains",
    "minItems",
    "minLength",
    "minProperties",
    "minimum",
    "multipleOf",
    "not",
    "oneOf",
    "pattern",
    "patternProperties",
    "prefixItems",
    "properties",
    "propertyNames",
    "readOnly",
    "required",
    "then",
    "title",
    "type",
    "unevaluatedItems",
    "unevaluatedProperties",
    "uniqueItems",
    "writeOnly",
];

/// Keywords whose value is a map of names to schemas.
const SCHEMA_MAPS: &[&str] = &[
    "$defs",
    "definitions",
    "dependentSchemas",
    "patternProperties",
    "properties",
];

/// Keywords whose value is a schema (`items` and `additionalItems` also an array of schemas, as in draft 7).
const SCHEMAS: &[&str] = &[
    "additionalItems",
    "additionalProperties",
    "contains",
    "contentSchema",
    "else",
    "if",
    "items",
    "not",
    "propertyNames",
    "then",
    "unevaluatedItems",
    "unevaluatedProperties",
];

/// Keywords whose value is an array of schemas.
const SCHEMA_ARRAYS: &[&str] = &["allOf", "anyOf", "oneOf", "prefixItems"];

/// Keywords whose value may be `null` as data.
const NULLABLE: &[&str] = &["const", "default"];

/// Every stray key in the schemas of the commands, events, queries and read models of `model`, one line each naming
/// the file, the element, the key and where in the schema it is; empty if there is none. A key is stray if it is no
/// keyword of JSON Schema, or a keyword with the value `null` where only data may be `null`.
#[must_use]
pub fn check_schema_keys(model: &Model) -> Vec<String> {
    let mut problems = Vec::new();
    let mut check = |source: &Source, element: String, field: &str, schema: Option<&Value>| {
        if let Some(schema) = schema {
            let what = format!("{source}: {element}");
            check_schema(schema, field, &what, &mut problems);
        }
    };
    for command in &model.commands {
        let element = format!(
            "command `{}`{}",
            command.name,
            of_aggregate(command.scope.aggregate.as_deref())
        );
        check(&command.source, element, "data", command.data.as_ref());
    }
    for event in &model.events {
        let element = format!(
            "event `{}`{}",
            event.name,
            of_aggregate(event.scope.aggregate.as_deref())
        );
        check(&event.source, element, "data", event.data.as_ref());
    }
    for query in &model.queries {
        let element = format!("query `{}`", query.name);
        check(&query.source, element.clone(), "parameters", query.parameters.as_ref());
        check(&query.source, element, "result", query.result.as_ref());
    }
    for read_model in &model.read_models {
        let element = format!("read model `{}`", read_model.name);
        check(&read_model.source, element, "schema", read_model.schema.as_ref());
    }
    problems
}

/// Panics with every stray key in the schemas of `model`.
///
/// # Panics
///
/// If there is one.
pub fn assert_schema_keys(model: &Model) {
    let problems = check_schema_keys(model);
    assert!(
        problems.is_empty(),
        "the schemas of the model have stray keys; quote the description or write it in block style:\n  - {}",
        problems.join("\n  - ")
    );
}

fn of_aggregate(aggregate: Option<&str>) -> String {
    aggregate
        .map(|aggregate| format!(" of `{aggregate}`"))
        .unwrap_or_default()
}

fn check_schema(schema: &Value, path: &str, what: &str, problems: &mut Vec<String>) {
    let Value::Object(keys) = schema else {
        if !schema.is_boolean() {
            problems.push(format!("{what}: `{path}` is no schema: {schema}"));
        }
        return;
    };
    for (key, value) in keys {
        let at = format!("{path}/{key}");
        if !KEYWORDS.contains(&key.as_str()) {
            problems.push(format!("{what}: stray key `{key}` at `{at}`"));
            continue;
        }
        if value.is_null() && !NULLABLE.contains(&key.as_str()) {
            problems.push(format!("{what}: stray key `{key}` with the value `null` at `{at}`"));
            continue;
        }
        if SCHEMA_MAPS.contains(&key.as_str()) {
            if let Value::Object(schemas) = value {
                for (name, schema) in schemas {
                    check_schema(schema, &format!("{at}/{name}"), what, problems);
                }
            }
        } else if SCHEMAS.contains(&key.as_str()) || SCHEMA_ARRAYS.contains(&key.as_str()) {
            match value {
                Value::Array(schemas) => {
                    for (index, schema) in schemas.iter().enumerate() {
                        check_schema(schema, &format!("{at}/{index}"), what, problems);
                    }
                }
                schema => check_schema(schema, &at, what, problems),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    const MODEL: &str = r#"
kind: aggregate
name: lamp
scope: { domain: home, boundedContext: lighting }
---
kind: command
name: switch-on
scope: { domain: home, boundedContext: lighting, aggregate: lamp }
data:
  type: object
  properties:
    lamp_id: { type: string, description: "The lamp, by its ID." }
    room: { type: [string, "null"], default: null }
  required: [lamp_id]
---
kind: event
name: switched-on
scope: { domain: home, boundedContext: lighting, aggregate: lamp }
data:
  type: object
  properties:
    lamp_id: { type: string }
    brightness: { oneOf: [{ type: integer }, { const: null }] }
    labels: { type: array, items: { type: string } }
  required: [lamp_id, brightness]
---
kind: query
name: all-lamps
scope: { domain: home, boundedContext: lighting }
readModel: lamps
parameters:
  type: object
  properties:
    room: { type: string, description: Only lamps in this room. }
result:
  type: array
  items: { type: object }
---
kind: read-model
name: lamps
scope: { domain: home, boundedContext: lighting }
schema:
  type: object
  additionalProperties: { type: object, properties: { lamp_id: { type: string } } }
"#;

    fn model(text: &str) -> Model {
        let mut model = Model::default();
        model.add_file(Path::new("lamp.esdm.yaml"), text).unwrap();
        model
    }

    #[test]
    fn accepts_schemas_of_keywords_only() {
        assert_eq!(check_schema_keys(&model(MODEL)), Vec::<String>::new());
    }

    #[test]
    fn names_file_element_and_key_of_every_stray_key() {
        let text = MODEL
            .replace(
                r#"description: "The lamp, by its ID." }"#,
                "description: The lamp, by its ID. }",
            )
            .replace(
                "items: { type: string } }",
                "items: { type: string, description: A label, as given } }",
            )
            .replace(
                "description: Only lamps in this room. }",
                "description: Only lamps in this room, if given. }",
            )
            .replace(
                "{ type: object, properties: { lamp_id",
                "{ type: object, title: null, properties: { lamp_id",
            );
        let problems = check_schema_keys(&model(&text));

        assert_eq!(
            problems,
            [
                "lamp.esdm.yaml, document 2: command `switch-on` of `lamp`: stray key `by its ID.` at \
                 `data/properties/lamp_id/by its ID.`",
                "lamp.esdm.yaml, document 3: event `switched-on` of `lamp`: stray key `as given` at \
                 `data/properties/labels/items/as given`",
                "lamp.esdm.yaml, document 4: query `all-lamps`: stray key `if given.` at \
                 `parameters/properties/room/if given.`",
                "lamp.esdm.yaml, document 5: read model `lamps`: stray key `title` with the value `null` at \
                 `schema/additionalProperties/title`",
            ]
        );
    }

    #[test]
    fn the_schemas_of_this_repository_have_no_stray_keys() {
        assert_schema_keys(&Model::load().unwrap());
    }
}
