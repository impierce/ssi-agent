//! The integration events of templates, `TemplateIntegrationEvent`, with the names and payloads the `cqrs-es`
//! implementation before the cut-over published (`docs/integration-events.md`). The integration event stream of the
//! application turns each stored template event into its integration event through [`INTEGRATION_EVENTS`], with the ID
//! and time of the stored event.

use crate::template::TemplateEvent;
use crate::values::{DataModel, Status, Visibility};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use shared_kernel::event_bus::CloudEvent;
use shared_kernel::IntegrationEvent;

/// The aggregate type in the ID of a template's integration event, `template:<template ID>:<sequence>`, as
/// the `cqrs-es` implementation before the cut-over named its events.
pub const AGGREGATE_TYPE: &str = "template";

/// Public integration events emitted by the credential template library bounded context.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, IntegrationEvent)]
#[serde(tag = "type", content = "data")]
#[integration_event(source = "/services/template")]
pub enum TemplateIntegrationEvent {
    /// Credential template created in library.
    #[serde(rename = "com.impierce.unicore.template.created")]
    TemplateCreated {
        /// Unique identifier of the created template.
        #[integration_event(subject)]
        template_id: String,
        /// Human-readable title of the template.
        title: String,
        /// Credential data model identifier (e.g. `"open_badges_3-0"`, `"w3c_vc_data_model_v2-0"`).
        data_model: String,
    },
    /// Credential template title updated.
    #[serde(rename = "com.impierce.unicore.template.title_updated")]
    TitleUpdated {
        /// Unique identifier of the updated template.
        #[integration_event(subject)]
        template_id: String,
        /// Updated human-readable title of the template.
        title: String,
    },
    /// Credential template lifecycle status updated.
    #[serde(rename = "com.impierce.unicore.template.status_updated")]
    StatusUpdated {
        /// Unique identifier of the updated template.
        #[integration_event(subject)]
        template_id: String,
        /// Updated lifecycle status (`"draft"`, `"published"`, `"archived"`, or `"deleted"`).
        status: String,
    },
    /// Credential template visibility updated.
    #[serde(rename = "com.impierce.unicore.template.visibility_updated")]
    VisibilityUpdated {
        /// Unique identifier of the updated template.
        #[integration_event(subject)]
        template_id: String,
        /// Updated visibility (`"private"` or `"public"`).
        visibility: String,
    },
    /// Credential template display configuration updated.
    #[serde(rename = "com.impierce.unicore.template.display_updated")]
    DisplayUpdated {
        /// Unique identifier of the updated template.
        #[integration_event(subject)]
        template_id: String,
    },
    /// Credential template tags updated.
    #[serde(rename = "com.impierce.unicore.template.tags_updated")]
    TagsUpdated {
        /// Unique identifier of the updated template.
        #[integration_event(subject)]
        template_id: String,
    },
    /// Credential template description updated.
    #[serde(rename = "com.impierce.unicore.template.description_updated")]
    DescriptionUpdated {
        /// Unique identifier of the updated template.
        #[integration_event(subject)]
        template_id: String,
    },
    /// Credential template type values updated.
    #[serde(rename = "com.impierce.unicore.template.type_updated")]
    TypeUpdated {
        /// Unique identifier of the updated template.
        #[integration_event(subject)]
        template_id: String,
    },
    /// Credential template JSON schema updated.
    #[serde(rename = "com.impierce.unicore.template.schema_updated")]
    SchemaUpdated {
        /// Unique identifier of the updated template.
        #[integration_event(subject)]
        template_id: String,
    },
    /// Credential template schema property attributes updated.
    #[serde(rename = "com.impierce.unicore.template.schema_properties_attributes_updated")]
    SchemaPropertiesAttributesUpdated {
        /// Unique identifier of the updated template.
        #[integration_event(subject)]
        template_id: String,
    },
    /// Credential template expiration settings updated.
    #[serde(rename = "com.impierce.unicore.template.credential_expiration_updated")]
    CredentialExpirationUpdated {
        /// Unique identifier of the updated template.
        #[integration_event(subject)]
        template_id: String,
    },
    /// Credential template holder authorization settings updated.
    #[serde(rename = "com.impierce.unicore.template.holder_authorization_updated")]
    HolderAuthorizationUpdated {
        /// Unique identifier of the updated template.
        #[integration_event(subject)]
        template_id: String,
    },
    /// Credential template origin metadata updated.
    #[serde(rename = "com.impierce.unicore.template.origin_updated")]
    OriginUpdated {
        /// Unique identifier of the updated template.
        #[integration_event(subject)]
        template_id: String,
    },
    /// Credential template deleted from library.
    #[serde(rename = "com.impierce.unicore.template.deleted")]
    TemplateDeleted {
        /// Unique identifier of the deleted template.
        #[integration_event(subject)]
        template_id: String,
    },
}

impl From<&TemplateEvent> for TemplateIntegrationEvent {
    fn from(event: &TemplateEvent) -> Self {
        match event {
            TemplateEvent::Created(created) => Self::TemplateCreated {
                template_id: created.template_id.clone(),
                title: created.title.clone(),
                data_model: match created.data_model {
                    DataModel::W3CVcDataModelV1_1 => "w3c_vc_data_model_v1-1",
                    DataModel::W3CVcDataModelV2_0 => "w3c_vc_data_model_v2-0",
                    DataModel::OpenBadges3_0 => "open_badges_3-0",
                    DataModel::EuropeanLearningModelV3_3 => "european_learning_model_v3-3",
                }
                .to_string(),
            },
            TemplateEvent::TitleUpdated(updated) => Self::TitleUpdated {
                template_id: updated.template_id.clone(),
                title: updated.title.clone(),
            },
            TemplateEvent::StatusUpdated(updated) => Self::StatusUpdated {
                template_id: updated.template_id.clone(),
                status: match updated.status {
                    Status::Draft => "draft",
                    Status::Published => "published",
                    Status::Archived => "archived",
                    Status::Deleted => "deleted",
                }
                .to_string(),
            },
            TemplateEvent::VisibilityUpdated(updated) => Self::VisibilityUpdated {
                template_id: updated.template_id.clone(),
                visibility: match updated.visibility {
                    Visibility::Private => "private",
                    Visibility::Public => "public",
                }
                .to_string(),
            },
            TemplateEvent::DisplayUpdated(updated) => Self::DisplayUpdated {
                template_id: updated.template_id.clone(),
            },
            TemplateEvent::TagsUpdated(updated) => Self::TagsUpdated {
                template_id: updated.template_id.clone(),
            },
            TemplateEvent::DescriptionUpdated(updated) => Self::DescriptionUpdated {
                template_id: updated.template_id.clone(),
            },
            TemplateEvent::TypeUpdated(updated) => Self::TypeUpdated {
                template_id: updated.template_id.clone(),
            },
            TemplateEvent::SchemaUpdated(updated) => Self::SchemaUpdated {
                template_id: updated.template_id.clone(),
            },
            TemplateEvent::SchemaPropertiesAttributesUpdated(updated) => Self::SchemaPropertiesAttributesUpdated {
                template_id: updated.template_id.clone(),
            },
            TemplateEvent::CredentialExpirationUpdated(updated) => Self::CredentialExpirationUpdated {
                template_id: updated.template_id.clone(),
            },
            TemplateEvent::HolderAuthorizationUpdated(updated) => Self::HolderAuthorizationUpdated {
                template_id: updated.template_id.clone(),
            },
            TemplateEvent::OriginUpdated(updated) => Self::OriginUpdated {
                template_id: updated.template_id.clone(),
            },
            TemplateEvent::Deleted(deleted) => Self::TemplateDeleted {
                template_id: deleted.template_id.clone(),
            },
        }
    }
}

/// The integration event of `event`, the `sequence`-th event of its template, counted from 1, stored at `time`, as a
/// [`CloudEvent`] with the ID `template:<template ID>:<sequence>` that the `cqrs-es` implementation before the cut-over gave it. It carries no caller:
/// the events of the library context record none.
#[must_use]
pub fn cloud_event(event: &TemplateEvent, sequence: usize, time: DateTime<Utc>) -> Option<CloudEvent> {
    let integration_event = TemplateIntegrationEvent::from(event);
    let template_id = integration_event.subject().unwrap_or_default();
    let mut cloud_event = integration_event.into_cloud_event(None, None).ok()?;
    cloud_event.id = format!("{AGGREGATE_TYPE}:{template_id}:{sequence}");
    cloud_event.time = Some(time);
    Some(cloud_event)
}

/// The integration events of the library context (its templates), for the integration event stream of the
/// application.
pub const INTEGRATION_EVENTS: shared_kernel::ContextIntegrationEvents = shared_kernel::ContextIntegrationEvents {
    docs: <TemplateIntegrationEvent as IntegrationEvent>::DOCS,
    stored_event_types: &[<TemplateEvent as architecturekit::Events>::EVENT_TYPES],
    integration_event,
};

/// The integration event of a stored template event, by its type and data, with the payload, type and subject of
/// [`TemplateIntegrationEvent::from`]; the stream sets its ID and time. `Ok(None)` for an event of another aggregate or
/// context.
///
/// # Errors
///
/// If the data of a template event does not decode.
pub fn integration_event(event_type: &str, data: &serde_json::Value) -> Result<Option<CloudEvent>, serde_json::Error> {
    use architecturekit::Events as _;
    let Some(event) = TemplateEvent::from_data(event_type, data.clone()) else {
        return Ok(None);
    };
    TemplateIntegrationEvent::from(&event?)
        .into_cloud_event(None, None)
        .map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::template::{StatusUpdated, TitleUpdated};

    #[test]
    fn projects_a_title_update_as_before_the_cut_over() {
        let event = TemplateEvent::TitleUpdated(TitleUpdated {
            template_id: "tmpl-1".to_string(),
            title: "New Title".to_string(),
        });
        assert_eq!(
            TemplateIntegrationEvent::from(&event),
            TemplateIntegrationEvent::TitleUpdated {
                template_id: "tmpl-1".to_string(),
                title: "New Title".to_string(),
            }
        );

        let time = DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z").unwrap().to_utc();
        let projected = cloud_event(&event, 2, time).expect("should project");
        assert_eq!(projected.id, "template:tmpl-1:2");
        assert_eq!(projected.event_type, "com.impierce.unicore.template.title_updated");
        assert_eq!(projected.source, "/services/template");
        assert_eq!(projected.subject.as_deref(), Some("tmpl-1"));
        assert_eq!(projected.time, Some(time));
        assert_eq!(
            projected.data,
            Some(serde_json::json!({ "template_id": "tmpl-1", "title": "New Title" }))
        );
        assert_eq!(projected.extension.callerid, None);
    }

    #[test]
    fn projects_a_status_update() {
        let event = TemplateEvent::StatusUpdated(StatusUpdated {
            template_id: "tmpl-1".to_string(),
            status: Status::Published,
        });
        assert_eq!(
            TemplateIntegrationEvent::from(&event),
            TemplateIntegrationEvent::StatusUpdated {
                template_id: "tmpl-1".to_string(),
                status: "published".to_string(),
            }
        );
    }

    /// The pure function of the stream gives the integration event of a stored template event.
    #[test]
    fn the_integration_event_of_a_stored_event_is_that_of_its_typed_event() {
        use architecturekit::Events as _;
        let event = TemplateEvent::TitleUpdated(TitleUpdated {
            template_id: "tmpl-1".to_string(),
            title: "New Title".to_string(),
        });
        let projected = integration_event(event.event_type(), &event.to_data().unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(projected.event_type, "com.impierce.unicore.template.title_updated");
        assert_eq!(projected.source, "/services/template");
        assert_eq!(projected.subject.as_deref(), Some("tmpl-1"));
        assert_eq!(
            projected.data,
            Some(serde_json::json!({ "template_id": "tmpl-1", "title": "New Title" }))
        );
        assert_eq!(
            integration_event("com.impierce.unicore.identity.connection.added", &serde_json::json!({})).unwrap(),
            None
        );
        assert!(integration_event(event.event_type(), &serde_json::json!({ "title": 1 })).is_err());
    }
}
