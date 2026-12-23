use crate::event_bus::CloudEvent;
use serde::{de::DeserializeOwned, Serialize};
use std::fmt::Write as _;

/// Static documentation metadata for a group of [`IntegrationEvent`] variants (typically one enum per bounded context).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntegrationEventGroupDoc {
    pub name: &'static str,
    pub source: &'static str,
    pub description: &'static str,
    pub variants: &'static [IntegrationEventVariantDoc],
}

/// Static documentation metadata for a single [`IntegrationEvent`] enum variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntegrationEventVariantDoc {
    pub variant_name: &'static str,
    pub event_type: &'static str,
    pub description: &'static str,
    pub subject_field: Option<&'static str>,
    pub fields: &'static [IntegrationEventFieldDoc],
}

/// Static documentation metadata for a payload field of an [`IntegrationEvent`] variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntegrationEventFieldDoc {
    pub name: &'static str,
    pub ty: &'static str,
    pub required: bool,
    pub description: &'static str,
}

/// Renders a Markdown summary table of all integration events across the provided groups.
#[must_use]
pub fn render_integration_events_summary_table(groups: &[IntegrationEventGroupDoc]) -> String {
    let mut md = String::new();
    md.push_str("| Event Type | Source | Subject | Description |\n");
    md.push_str("| :--- | :--- | :--- | :--- |\n");
    for group in groups {
        for variant in group.variants {
            let subject = variant
                .subject_field
                .map_or_else(|| "—".to_string(), |field| format!("`{field}`"));
            let summary = first_paragraph(variant.description);
            let _ = writeln!(
                md,
                "| `{}` | `{}` | {} | {} |",
                variant.event_type, group.source, subject, summary
            );
        }
    }
    md
}

/// Renders the detailed per-group and per-variant payload sections for the provided integration event groups.
#[must_use]
pub fn render_integration_events_groups_markdown(groups: &[IntegrationEventGroupDoc]) -> String {
    let mut md = String::new();
    for group in groups {
        let _ = writeln!(md, "### `{}` (`{}`)\n", group.name, group.source);
        if !group.description.is_empty() {
            let _ = writeln!(md, "{}\n", group.description);
        }

        for variant in group.variants {
            let _ = writeln!(md, "#### `{}`\n", variant.event_type);
            if !variant.description.is_empty() {
                let _ = writeln!(md, "{}\n", variant.description);
            }
            let _ = writeln!(md, "- **Variant**: `{}::{}`", group.name, variant.variant_name);
            let _ = writeln!(md, "- **CloudEvent `source`**: `{}`", group.source);
            if let Some(subject) = variant.subject_field {
                let _ = writeln!(md, "- **CloudEvent `subject`**: `{subject}`\n");
            } else {
                md.push_str("- **CloudEvent `subject`**: *none*\n\n");
            }

            if !variant.fields.is_empty() {
                md.push_str("| Field | Type | Required | Description |\n");
                md.push_str("| :--- | :--- | :--- | :--- |\n");
                for field in variant.fields {
                    let req = if field.required { "Yes" } else { "No" };
                    let desc = single_line(field.description);
                    let _ = writeln!(md, "| `{}` | `{}` | {} | {} |", field.name, field.ty, req, desc);
                }
                md.push('\n');
            }
        }
    }
    md
}

/// Renders a complete Markdown reference document for the provided integration event groups.
#[must_use]
pub fn render_integration_events_markdown(title: &str, groups: &[IntegrationEventGroupDoc]) -> String {
    let mut md = String::new();
    let _ = writeln!(md, "# {title}\n");
    md.push_str(
        "<!-- This file is auto-generated from inline `///` doc comments on `#[derive(IntegrationEvent)]` enums. -->\n",
    );
    md.push_str(
        "<!-- Do not edit manually; run `cargo test generate_integration_events_docs -- --ignored` to regenerate. -->\n\n",
    );
    md.push_str(
        "All integration events are published as [CloudEvents v1.0](https://cloudevents.io/) JSON envelopes (`application/cloudevents+json`).\n\n",
    );
    md.push_str("## Event Catalog\n\n");
    md.push_str(&render_integration_events_groups_markdown(groups));

    md
}

fn first_paragraph(text: &str) -> String {
    let paragraph = text.split("\n\n").next().unwrap_or_default();
    single_line(paragraph)
}

fn single_line(text: &str) -> String {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

/// A formal Integration Event in the Published Language (PL).
///
/// Unlike internal CQRS domain events which represent private aggregate state changes,
/// integration events establish a stable contract for external consumers,
/// webhook subscribers, and cross-system streaming.
pub trait IntegrationEvent: Serialize + Send + Sync + 'static {
    /// [`CloudEvent`] `source` URI for all variants of this integration event enum (e.g. `"/services/issuance"`).
    const SOURCE: &'static str;

    /// Compile-time documentation metadata for this integration event group.
    const DOCS: IntegrationEventGroupDoc;

    /// Reverse-DNS event type, e.g. `com.impierce.unicore.issuance.credential.offered`.
    fn event_type(&self) -> &'static str;

    /// Optional entity or aggregate subject ID.
    fn subject(&self) -> Option<String>;

    /// Converts this integration event into a CNCF [`CloudEvent`] v1.0 using [`Self::SOURCE`].
    ///
    /// # Errors
    ///
    /// Returns a [`serde_json::Error`] if serialization of `self` into a JSON value fails.
    fn into_cloud_event(
        self,
        caller_id: Option<String>,
        caller_type: Option<String>,
    ) -> Result<CloudEvent, serde_json::Error>
    where
        Self: Sized,
    {
        let serialized = serde_json::to_value(&self)?;
        let subject = self.subject();
        let event_type = self.event_type();
        let data = match serialized {
            serde_json::Value::Object(mut map)
                if map.get("type").and_then(serde_json::Value::as_str) == Some(event_type)
                    && (map.len() == 1 || (map.len() == 2 && map.contains_key("data"))) =>
            {
                map.remove("data").unwrap_or_else(|| serde_json::json!({}))
            }
            other => other,
        };
        let mut cloud_event = CloudEvent::new(event_type, Self::SOURCE)
            .with_data(data)
            .with_caller(caller_id, caller_type);
        if let Some(s) = subject {
            cloud_event = cloud_event.with_subject(s);
        }
        Ok(cloud_event)
    }

    /// Deserializes a typed [`IntegrationEvent`] from a [`CloudEvent`] envelope.
    ///
    /// # Errors
    ///
    /// Returns a [`serde_json::Error`] if the [`CloudEvent`] `type` or `data` payload does not match `Self`.
    fn from_cloud_event(event: &CloudEvent) -> Result<Self, serde_json::Error>
    where
        Self: DeserializeOwned,
    {
        serde_json::from_value(serde_json::json!({
            "type": event.event_type,
            "data": event.data.clone().unwrap_or(serde_json::Value::Null),
        }))
        .or_else(|err| match &event.data {
            None => serde_json::from_value(serde_json::json!({ "type": event.event_type })),
            Some(serde_json::Value::Object(map)) if map.is_empty() => {
                serde_json::from_value(serde_json::json!({ "type": event.event_type })).or(Err(err))
            }
            _ => Err(err),
        })
    }
}

/// The integration events of a bounded context on `EventSourcingDB`, for the integration event stream of the
/// application: the documentation of its [`IntegrationEvent`] enum, whose variants list its types, and the pure function
/// that turns a domain event of the context, as stored (its type and data), into zero or one integration event.
///
/// The function sets everything but the `id` and the `time`, which the stream takes from the stored event. It tells
/// "no integration event" (`Ok(None)`) from "an event of the context whose data does not decode" (`Err`), so that
/// the stream can skip the latter and say so.
#[derive(Debug, Clone, Copy)]
pub struct ContextIntegrationEvents {
    /// The documentation of the integration events, with their types and their `source`.
    pub docs: IntegrationEventGroupDoc,
    /// The types of the stored domain events the function reads, one list per aggregate: the stream hands a stored
    /// event only to the context whose list names its type, and reads nothing else of an event no context names.
    pub stored_event_types: &'static [&'static [&'static str]],
    /// The integration event of a stored domain event of the context, given its event type and data: `Ok(None)` for an
    /// event of another context or of a type without integration event, and an error for an event of a type the
    /// context reads whose data does not decode.
    pub integration_event:
        fn(event_type: &str, data: &serde_json::Value) -> Result<Option<CloudEvent>, serde_json::Error>,
}

impl ContextIntegrationEvents {
    /// Whether the function reads stored events of `event_type`.
    #[must_use]
    pub fn reads(&self, event_type: &str) -> bool {
        self.stored_event_types
            .iter()
            .any(|event_types| event_types.contains(&event_type))
    }

    /// The integration event types of the context.
    pub fn event_types(&self) -> impl Iterator<Item = &'static str> {
        self.docs.variants.iter().map(|variant| variant.event_type)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::IntegrationEvent;
    use serde::{Deserialize, Serialize};

    /// Sample integration events for testing the derive macro.
    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize, IntegrationEvent)]
    #[serde(tag = "type", content = "data")]
    #[integration_event(source = "/services/sample")]
    enum SampleIntegrationEvent {
        /// Item created in sample service.
        #[serde(rename = "com.impierce.unicore.sample.item.created")]
        ItemCreated {
            /// Unique identifier of the item.
            #[integration_event(subject)]
            item_id: String,
            /// Optional label of the item.
            label: Option<String>,
            /// Boxed metadata to verify `Box<T>` unwrapping in docs.
            metadata: Box<u64>,
        },
    }

    #[test]
    fn derive_generates_trait_and_docs() {
        let event = SampleIntegrationEvent::ItemCreated {
            item_id: "item-1".to_string(),
            label: None,
            metadata: Box::new(42),
        };
        assert_eq!(event.event_type(), "com.impierce.unicore.sample.item.created");
        assert_eq!(event.subject().as_deref(), Some("item-1"));
        assert_eq!(SampleIntegrationEvent::SOURCE, "/services/sample");

        let cloud_event = event.clone().into_cloud_event(None, None).unwrap();
        assert_eq!(cloud_event.event_type, "com.impierce.unicore.sample.item.created");
        assert_eq!(cloud_event.data.as_ref().unwrap()["item_id"], "item-1");
        assert!(cloud_event.data.as_ref().unwrap().get("type").is_none());

        let parsed = SampleIntegrationEvent::from_cloud_event(&cloud_event).unwrap();
        assert_eq!(parsed, event);

        let docs = SampleIntegrationEvent::DOCS;
        assert_eq!(docs.name, "SampleIntegrationEvent");
        assert_eq!(docs.source, "/services/sample");
        assert_eq!(
            docs.description,
            "Sample integration events for testing the derive macro."
        );
        assert_eq!(docs.variants.len(), 1);
        assert_eq!(docs.variants[0].variant_name, "ItemCreated");
        assert_eq!(docs.variants[0].event_type, "com.impierce.unicore.sample.item.created");
        assert_eq!(docs.variants[0].subject_field, Some("item_id"));
        assert_eq!(docs.variants[0].fields.len(), 3);
        assert!(docs.variants[0].fields[0].required);
        assert_eq!(docs.variants[0].fields[0].ty, "String");
        assert!(!docs.variants[0].fields[1].required);
        assert_eq!(docs.variants[0].fields[1].ty, "String");
        assert!(docs.variants[0].fields[2].required);
        assert_eq!(docs.variants[0].fields[2].ty, "u64");

        let md = render_integration_events_markdown("Test Events", &[docs]);
        assert!(md.contains("#### `com.impierce.unicore.sample.item.created`"));
        assert!(md.contains("| `item_id` | `String` | Yes | Unique identifier of the item. |"));
        assert!(md.contains("| `label` | `String` | No | Optional label of the item. |"));
        assert!(md.contains("| `metadata` | `u64` | Yes | Boxed metadata to verify `Box<T>` unwrapping in docs. |"));
    }
}
