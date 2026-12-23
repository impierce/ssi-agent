//! The catalog: a named list of templates, private or public, from its creation to its deletion. Subject
//! `/library/catalog/{catalog_id}`.
//!
//! Every command declares "state as read": each decision depends on the catalog read, and creating requires a subject
//! without events, which the decider checks (`catalog-created-once`), so that two creations under one ID at the same
//! time end with one conflict.

use crate::error::CatalogError::{
    self, CatalogAlreadyCreated, CatalogNotFound, CatalogTooLarge, MissingCatalogName, TemplateNotFound,
};
use crate::schemas::event;
use crate::subjects::{CATALOGS, TEMPLATES};
use crate::values::{CatalogDisplay, CatalogVisibility};
use crate::Id;
use architecturekit::{Command, Decider, Events, Precondition, Revision, State, Subject};
use eventsourcingdb::EventSize;
use serde::{Deserialize, Serialize};
use shared_kernel::authorization::CommandOperation;
use std::collections::BTreeMap;
use tracing::debug;

// Events. Their data repeats the ID, which the subject already says, and the visibility each of the two visibility
// events sets, because the model's scenarios expect the data the `cqrs-es` events wrote.

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CatalogCreated {
    pub id: String,
    pub display: CatalogDisplay,
    pub visibility: CatalogVisibility,
}
event!(CatalogCreated, "com.impierce.unicore.library.catalog.created");

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CatalogAppearanceChanged {
    pub id: String,
    pub display: CatalogDisplay,
}
event!(
    CatalogAppearanceChanged,
    "com.impierce.unicore.library.catalog.appearance-changed"
);

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CatalogMadePublic {
    pub id: String,
    pub visibility: CatalogVisibility,
}
event!(CatalogMadePublic, "com.impierce.unicore.library.catalog.made-public");

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CatalogMadePrivate {
    pub id: String,
    pub visibility: CatalogVisibility,
}
event!(CatalogMadePrivate, "com.impierce.unicore.library.catalog.made-private");

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TemplateIdsAdded {
    pub id: String,
    pub template_ids: Vec<String>,
}
event!(
    TemplateIdsAdded,
    "com.impierce.unicore.library.catalog.template-ids-added"
);

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TemplateIdsRemoved {
    pub id: String,
    pub template_ids: Vec<String>,
}
event!(
    TemplateIdsRemoved,
    "com.impierce.unicore.library.catalog.template-ids-removed"
);

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CatalogDeleted {
    pub id: String,
}
event!(CatalogDeleted, "com.impierce.unicore.library.catalog.deleted");

#[derive(Clone, Debug, PartialEq, Events)]
pub enum CatalogEvent {
    Created(CatalogCreated),
    AppearanceChanged(CatalogAppearanceChanged),
    MadePublic(CatalogMadePublic),
    MadePrivate(CatalogMadePrivate),
    TemplateIdsAdded(TemplateIdsAdded),
    TemplateIdsRemoved(TemplateIdsRemoved),
    Deleted(CatalogDeleted),
}

/// What the decisions on a catalog need.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Catalog {
    pub created: bool,
    pub deleted: bool,
    pub template_ids: Vec<String>,
}

impl State for Catalog {
    type Event = CatalogEvent;

    fn evolve(mut self, event: &CatalogEvent) -> Self {
        match event {
            CatalogEvent::Created(_) => self.created = true,
            CatalogEvent::TemplateIdsAdded(added) => self.template_ids.extend(added.template_ids.iter().cloned()),
            CatalogEvent::TemplateIdsRemoved(removed) => {
                self.template_ids.retain(|id| !removed.template_ids.contains(id));
            }
            CatalogEvent::Deleted(_) => self.deleted = true,
            CatalogEvent::AppearanceChanged(_) | CatalogEvent::MadePublic(_) | CatalogEvent::MadePrivate(_) => {}
        }
        self
    }
}

/// The type of the deciders of a catalog.
pub type CatalogDecider<C> = Decider<C, Catalog, CatalogError>;

fn subject(catalog_id: &Id) -> Subject {
    CATALOGS.build(&[catalog_id])
}

/// Refuses a command on a catalog that was never created, or is deleted.
fn require_catalog(catalog: &Catalog, catalog_id: &Id) -> Result<(), CatalogError> {
    if catalog.created && !catalog.deleted {
        Ok(())
    } else {
        Err(CatalogNotFound(catalog_id.to_string()))
    }
}

fn require_name(display: &CatalogDisplay) -> Result<(), CatalogError> {
    if display.name.trim().is_empty() {
        return Err(MissingCatalogName("Catalog name cannot be empty".to_string()));
    }
    Ok(())
}

/// The events, or [`CatalogTooLarge`] if one would not fit into the database.
fn fitting(size: &EventSize, catalog_id: &Id, events: Vec<CatalogEvent>) -> Result<Vec<CatalogEvent>, CatalogError> {
    if size.all_fit(&subject(catalog_id), &events) {
        Ok(events)
    } else {
        Err(CatalogTooLarge)
    }
}

/// Implements the command traits of a command of a catalog, which holds its ID in `catalog_id` and declares "state as
/// read", with the operation name the `cqrs-es` implementation before the cut-over gives it.
macro_rules! catalog_command {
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
                subject(&self.catalog_id)
            }

            fn preconditions(&self) -> Vec<Precondition> {
                vec![Precondition::on_state_read()]
            }
        }
    };
}

/// Creates a catalog with a display and a visibility, without templates.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateCatalog {
    pub catalog_id: Id,
    pub display: CatalogDisplay,
    pub visibility: CatalogVisibility,
}
catalog_command!(CreateCatalog, "library.catalogs.create");

#[must_use]
pub fn create_catalog(size: EventSize) -> CatalogDecider<CreateCatalog> {
    Decider::new(move |command: CreateCatalog, catalog: Catalog| {
        let size = size.clone();
        async move {
            if catalog.created {
                return Err(CatalogAlreadyCreated(command.catalog_id.to_string()));
            }
            require_name(&command.display)?;
            let event = CatalogEvent::Created(CatalogCreated {
                id: command.catalog_id.to_string(),
                display: command.display,
                visibility: command.visibility,
            });
            fitting(&size, &command.catalog_id, vec![event])
        }
    })
}

/// Replaces the display of a catalog.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeCatalogAppearance {
    pub catalog_id: Id,
    pub display: CatalogDisplay,
}
catalog_command!(ChangeCatalogAppearance, "library.catalogs.appearance.update");

#[must_use]
pub fn change_catalog_appearance(size: EventSize) -> CatalogDecider<ChangeCatalogAppearance> {
    Decider::new(move |command: ChangeCatalogAppearance, catalog: Catalog| {
        let size = size.clone();
        async move {
            require_catalog(&catalog, &command.catalog_id)?;
            require_name(&command.display)?;
            let event = CatalogEvent::AppearanceChanged(CatalogAppearanceChanged {
                id: command.catalog_id.to_string(),
                display: command.display,
            });
            fitting(&size, &command.catalog_id, vec![event])
        }
    })
}

/// Makes a catalog public.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MakeCatalogPublic {
    pub catalog_id: Id,
}
catalog_command!(MakeCatalogPublic, "library.catalogs.visibility.make_public");

#[must_use]
pub fn make_catalog_public() -> CatalogDecider<MakeCatalogPublic> {
    Decider::new(|command: MakeCatalogPublic, catalog: Catalog| async move {
        require_catalog(&catalog, &command.catalog_id)?;
        Ok(vec![CatalogEvent::MadePublic(CatalogMadePublic {
            id: command.catalog_id.to_string(),
            visibility: CatalogVisibility::Public,
        })])
    })
}

/// Makes a catalog private.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MakeCatalogPrivate {
    pub catalog_id: Id,
}
catalog_command!(MakeCatalogPrivate, "library.catalogs.visibility.make_private");

#[must_use]
pub fn make_catalog_private() -> CatalogDecider<MakeCatalogPrivate> {
    Decider::new(|command: MakeCatalogPrivate, catalog: Catalog| async move {
        require_catalog(&catalog, &command.catalog_id)?;
        Ok(vec![CatalogEvent::MadePrivate(CatalogMadePrivate {
            id: command.catalog_id.to_string(),
            visibility: CatalogVisibility::Private,
        })])
    })
}

/// The templates that exist among those a command names, each with the ID of its last event, as their events said
/// when they were read. A template that was never created, or is deleted, is not among them.
pub type ExistingTemplates = BTreeMap<Id, Revision>;

/// Adds templates to a catalog, by their IDs.
///
/// Which of them exist is not part of the command's data: the facade reads it from the events of the templates before
/// the command is decided (see [`crate::facade::Library::add_templates_to_catalog`]). Besides "state as read", the
/// command requires that none of these templates has an event newer than the one read, so that a template deleted in
/// the meantime is not added.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddTemplateIds {
    pub catalog_id: Id,
    pub template_ids: Vec<String>,
    #[serde(skip)]
    pub existing_templates: ExistingTemplates,
}

impl AddTemplateIds {
    /// The operation name of the command, for authorization and the log, as the `cqrs-es` implementation before the cut-over names it.
    pub const OPERATION: &'static str = "library.catalogs.templates.add";
}

impl CommandOperation for AddTemplateIds {
    fn operation_name(&self) -> &'static str {
        Self::OPERATION
    }
}

impl Command for AddTemplateIds {
    fn subject(&self) -> Subject {
        subject(&self.catalog_id)
    }

    fn preconditions(&self) -> Vec<Precondition> {
        let mut preconditions = vec![Precondition::on_state_read()];
        preconditions.extend(
            self.existing_templates
                .iter()
                .map(|(template_id, revision)| Precondition::on_event_id(TEMPLATES.build(&[template_id]), *revision)),
        );
        preconditions
    }
}

/// Refuses IDs that name no existing template, every one of them in the error; adds the IDs the catalog does not list
/// yet, in the given order, duplicates included. Nothing is published if no ID is new.
#[must_use]
pub fn add_template_ids(size: EventSize) -> CatalogDecider<AddTemplateIds> {
    Decider::new(move |command: AddTemplateIds, catalog: Catalog| {
        let size = size.clone();
        async move {
            require_catalog(&catalog, &command.catalog_id)?;

            let missing: Vec<&str> = command
                .template_ids
                .iter()
                .filter(|template_id| {
                    !Id::new(template_id.as_str()).is_ok_and(|id| command.existing_templates.contains_key(&id))
                })
                .map(String::as_str)
                .collect();
            if !missing.is_empty() {
                return Err(TemplateNotFound(missing.join(", ")));
            }

            let new_template_ids: Vec<String> = command
                .template_ids
                .iter()
                .filter(|id| !catalog.template_ids.contains(id))
                .cloned()
                .collect();
            if new_template_ids.is_empty() {
                debug!("No new template IDs to add, ignoring AddTemplateIds command");
                return Ok(vec![]);
            }

            let event = CatalogEvent::TemplateIdsAdded(TemplateIdsAdded {
                id: command.catalog_id.to_string(),
                template_ids: new_template_ids,
            });
            fitting(&size, &command.catalog_id, vec![event])
        }
    })
}

/// Whether the event `add-template-ids` would write for `template_ids` fits into the database, for a catalog that lists
/// `listed`: the IDs it does not list, in the given order, duplicates included, as [`add_template_ids`] decides. The
/// facade asks it before it reads the templates, which bounds the reads a request can cause.
#[must_use]
pub fn template_ids_added_fit(size: &EventSize, catalog_id: &Id, listed: &[String], template_ids: &[String]) -> bool {
    let event = CatalogEvent::TemplateIdsAdded(TemplateIdsAdded {
        id: catalog_id.to_string(),
        template_ids: template_ids.iter().filter(|id| !listed.contains(id)).cloned().collect(),
    });
    size.all_fit(&subject(catalog_id), &[event])
}

/// Removes templates from a catalog, by their IDs.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoveTemplateIds {
    pub catalog_id: Id,
    pub template_ids: Vec<String>,
}
catalog_command!(RemoveTemplateIds, "library.catalogs.templates.remove");

/// Removes the IDs the catalog lists, in the given order, duplicates included; nothing is published if it lists none
/// of them.
#[must_use]
pub fn remove_template_ids(size: EventSize) -> CatalogDecider<RemoveTemplateIds> {
    Decider::new(move |command: RemoveTemplateIds, catalog: Catalog| {
        let size = size.clone();
        async move {
            require_catalog(&catalog, &command.catalog_id)?;

            let to_remove: Vec<String> = command
                .template_ids
                .into_iter()
                .filter(|id| catalog.template_ids.contains(id))
                .collect();
            if to_remove.is_empty() {
                debug!("No matching template IDs to remove, ignoring RemoveTemplateIds command");
                return Ok(vec![]);
            }

            let event = CatalogEvent::TemplateIdsRemoved(TemplateIdsRemoved {
                id: command.catalog_id.to_string(),
                template_ids: to_remove,
            });
            fitting(&size, &command.catalog_id, vec![event])
        }
    })
}

/// Deletes a catalog. Its events are kept.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteCatalog {
    pub catalog_id: Id,
}
catalog_command!(DeleteCatalog, "library.catalogs.delete");

#[must_use]
pub fn delete_catalog() -> CatalogDecider<DeleteCatalog> {
    Decider::new(|command: DeleteCatalog, catalog: Catalog| async move {
        require_catalog(&catalog, &command.catalog_id)?;
        Ok(vec![CatalogEvent::Deleted(CatalogDeleted {
            id: command.catalog_id.to_string(),
        })])
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use architecturekit::testing::given;
    use architecturekit::ExecuteError;

    fn created() -> CatalogEvent {
        CatalogEvent::Created(CatalogCreated {
            id: "catalog-1".to_string(),
            display: CatalogDisplay {
                name: "Diplomas".to_string(),
                description: String::new(),
                icon: None,
            },
            visibility: CatalogVisibility::Private,
        })
    }

    /// An icon too large for an event is refused before anything is written.
    #[tokio::test]
    async fn refuses_an_appearance_too_large_for_an_event() {
        let command = ChangeCatalogAppearance {
            catalog_id: Id::new("catalog-1").unwrap(),
            display: CatalogDisplay {
                name: "Diplomas".to_string(),
                description: String::new(),
                icon: Some(format!("data:image/png;base64,{}", "A".repeat(64 * 1024))),
            },
        };
        given(
            &change_catalog_appearance(EventSize::new("https://unicore.test")),
            [created()],
        )
        .when(command)
        .await
        .then_failed_matching(|error| matches!(error, ExecuteError::Decider(CatalogTooLarge)));
    }

    /// One listed ID repeated until the event of the removal would not fit is refused before anything is written.
    #[tokio::test]
    async fn refuses_a_removal_too_large_for_an_event() {
        let added = CatalogEvent::TemplateIdsAdded(TemplateIdsAdded {
            id: "catalog-1".to_string(),
            template_ids: vec!["template-1".to_string()],
        });
        let command = RemoveTemplateIds {
            catalog_id: Id::new("catalog-1").unwrap(),
            template_ids: vec!["template-1".to_string(); 6_000],
        };
        given(
            &remove_template_ids(EventSize::new("https://unicore.test")),
            [created(), added],
        )
        .when(command)
        .await
        .then_failed_matching(|error| matches!(error, ExecuteError::Decider(CatalogTooLarge)));
    }

    /// The templates a command found are guarded by a precondition on the last event of each.
    #[test]
    fn guards_the_templates_found() {
        let command = AddTemplateIds {
            catalog_id: Id::new("catalog-1").unwrap(),
            template_ids: vec!["template-1".to_string()],
            existing_templates: [(Id::new("template-1").unwrap(), Revision::from(7))].into(),
        };
        let preconditions = command.preconditions();
        assert_eq!(preconditions.len(), 2);
        assert!(preconditions[0].is_on_state_read());
        assert!(preconditions[1].database().is_some());
    }
}
