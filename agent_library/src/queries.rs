//! Read-side queries of the library.
//!
//! Inbound adapters read templates and catalogs through these queries instead of the view repositories in
//! [`LibraryState`], so that soft-deleted entities are consistently treated as missing, and a resource the
//! authorization checker hides from the caller reads exactly like a missing one.

use crate::catalog::views::{view_all_catalogs::AllCatalogsView, CatalogView};
use crate::state::LibraryState;
use crate::template::views::{all_templates::AllTemplatesView, TemplateView};
use agent_shared::handlers::{query_handler, QueryHandlerError};
use shared_kernel::authorization::{Caller, CallerAccess, FilteredRead, QueryOperation, ReadDecision, ReadRequest};
use shared_kernel::view_repository::load_by_id;
use std::collections::HashSet;
use tracing::error;

/// A view as read on behalf of a caller, with what the authorization checker reports the caller may do with it.
#[derive(Debug, Clone)]
pub struct Viewed<V> {
    /// The view, as the caller may see it.
    pub view: V,
    /// What the caller may do with the resource; `None` only when the authorization checker doesn't report it.
    pub caller_access: Option<CallerAccess>,
}

impl<V> Viewed<V> {
    /// `view` as the caller may read it, or `None` if `decision` hides it from them.
    fn if_allowed(view: V, decision: ReadDecision) -> Option<Self> {
        match decision {
            ReadDecision::Allowed(caller_access) => Some(Self { view, caller_access }),
            ReadDecision::Hidden => None,
        }
    }

    /// `view` as its writer sees it right after changing it: never hidden. If `decision` hides it, the writer holds no
    /// access to it, since every operation on a hidden resource answers as for a missing one.
    fn changed(view: V, decision: ReadDecision) -> Self {
        let caller_access = match decision {
            ReadDecision::Allowed(caller_access) => caller_access,
            ReadDecision::Hidden => Some(CallerAccess::none()),
        };
        Self { view, caller_access }
    }
}

/// Returns the template with the given ID, or `None` if it doesn't exist, has been deleted, or is hidden from the
/// caller.
pub async fn get_template(
    state: &LibraryState,
    caller: Caller,
    template_id: &str,
) -> Result<Option<Viewed<TemplateView>>, QueryHandlerError> {
    let ReadDecision::Allowed(caller_access) = authorize_read(state, &caller, template_read(template_id)).await? else {
        return Ok(None);
    };

    Ok(load(state.query.template.as_ref(), template_id)
        .await?
        .map(|view| Viewed { view, caller_access }))
}

/// Returns the template with the given ID as the caller sees it right after creating or changing it, or `None` if it
/// doesn't exist or has been deleted. Changing it settled their right to read it, so it is never hidden; when the
/// authorization checker hides it from the caller, its caller access holds no attributes.
pub async fn get_changed_template(
    state: &LibraryState,
    caller: Caller,
    template_id: &str,
) -> Result<Option<Viewed<TemplateView>>, QueryHandlerError> {
    let Some(view) = load(state.query.template.as_ref(), template_id).await? else {
        return Ok(None);
    };

    // Filtered rather than authorized: filtering hides at most, where authorizing could refuse the read.
    let mut reads = [FilteredRead::new(template_read(template_id))];
    filter_reads(state, &caller, &mut reads).await?;
    let [read] = reads;
    Ok(Some(Viewed::changed(view, read.decision)))
}

/// Returns the catalog with the given ID, or `None` if it doesn't exist, has been deleted, or is hidden from the
/// caller. Its `template_ids` hold only the templates the authorization checker doesn't hide from the caller.
pub async fn get_catalog(
    state: &LibraryState,
    caller: Caller,
    catalog_id: &str,
) -> Result<Option<Viewed<CatalogView>>, QueryHandlerError> {
    // Decided before loading, so a caller who may not read catalogs can't tell missing ones from others.
    let ReadDecision::Allowed(caller_access) = authorize_read(state, &caller, catalog_read(catalog_id)).await? else {
        return Ok(None);
    };
    let Some(mut view) = load(state.query.catalog.as_ref(), catalog_id).await? else {
        return Ok(None);
    };

    view.template_ids = readable_template_ids(state, caller, view.template_ids).await?;
    Ok(Some(Viewed { view, caller_access }))
}

/// Returns the catalog with the given ID as the caller sees it right after changing it, or `None` if it doesn't exist
/// or has been deleted. Changing it settled their right to read it, so it is never hidden; only its `template_ids` are
/// filtered, as for [`get_catalog`]. When the authorization checker hides it from the caller, its caller access holds
/// no attributes.
pub async fn get_changed_catalog(
    state: &LibraryState,
    caller: Caller,
    catalog_id: &str,
) -> Result<Option<Viewed<CatalogView>>, QueryHandlerError> {
    let Some(mut view) = load(state.query.catalog.as_ref(), catalog_id).await? else {
        return Ok(None);
    };

    let decision = filter_catalog(state, &caller, &mut view).await?;
    Ok(Some(Viewed::changed(view, decision)))
}

/// Returns the templates the caller may read, in no particular order.
pub async fn list_templates(
    state: &LibraryState,
    caller: Caller,
) -> Result<Vec<Viewed<TemplateView>>, QueryHandlerError> {
    let Some(all_templates) = query_handler::<_, AllTemplatesView>(
        state.authorization_checker.clone(),
        caller.clone(),
        "all_templates",
        None,
        &state.query.all_templates,
    )
    .await?
    else {
        return Ok(Vec::new());
    };

    let templates: Vec<TemplateView> = all_templates.templates.into_values().collect();
    let decisions = read_decisions(
        state,
        &caller,
        templates.iter().map(|template| template_read(&template.template_id)),
    )
    .await?;

    Ok(templates
        .into_iter()
        .zip(decisions)
        .filter_map(|(view, decision)| Viewed::if_allowed(view, decision))
        .collect())
}

/// Returns the catalogs the caller may read, in the order they were created, oldest first. Their
/// `template_ids` hold only the templates the authorization checker doesn't hide from the caller.
pub async fn list_catalogs(
    state: &LibraryState,
    caller: Caller,
) -> Result<Vec<Viewed<CatalogView>>, QueryHandlerError> {
    let Some(all_catalogs) = query_handler::<_, AllCatalogsView>(
        state.authorization_checker.clone(),
        caller.clone(),
        "all_catalogs",
        None,
        &state.query.all_catalogs,
    )
    .await?
    else {
        return Ok(Vec::new());
    };

    let mut catalogs: Vec<CatalogView> = all_catalogs.catalogs.into_values().collect();
    let decisions = filter_catalogs(state, &caller, &mut catalogs).await?;
    Ok(catalogs
        .into_iter()
        .zip(decisions)
        .filter_map(|(view, decision)| Viewed::if_allowed(view, decision))
        .collect())
}

/// Returns the IDs among `template_ids` that the caller can't add anywhere, in the given order: templates that don't
/// exist, have been deleted, or are hidden from the caller.
pub async fn templates_not_found(
    state: &LibraryState,
    caller: Caller,
    template_ids: &[String],
) -> Result<Vec<String>, QueryHandlerError> {
    let decisions = read_decisions(
        state,
        &caller,
        template_ids.iter().map(|template_id| template_read(template_id)),
    )
    .await?;

    let mut not_found = Vec::new();
    for (template_id, decision) in template_ids.iter().zip(decisions) {
        let exists = match decision {
            ReadDecision::Allowed(_) => load(state.query.template.as_ref(), template_id).await?.is_some(),
            ReadDecision::Hidden => false,
        };
        if !exists {
            not_found.push(template_id.clone());
        }
    }

    Ok(not_found)
}

fn template_read(template_id: &str) -> ReadRequest<'_> {
    ReadRequest {
        operation_name: TemplateView::OPERATION_NAME,
        resource_id: template_id,
    }
}

fn catalog_read(catalog_id: &str) -> ReadRequest<'_> {
    ReadRequest {
        operation_name: CatalogView::OPERATION_NAME,
        resource_id: catalog_id,
    }
}

/// Returns the IDs among `template_ids` that the authorization checker doesn't hide from the caller, in the given
/// order. Whether a template exists isn't checked, so a missing one is kept.
pub async fn readable_template_ids(
    state: &LibraryState,
    caller: Caller,
    template_ids: Vec<String>,
) -> Result<Vec<String>, QueryHandlerError> {
    let decisions = read_decisions(
        state,
        &caller,
        template_ids.iter().map(|template_id| template_read(template_id)),
    )
    .await?;

    Ok(template_ids
        .into_iter()
        .zip(decisions)
        .filter(|(_, decision)| matches!(decision, ReadDecision::Allowed(_)))
        .map(|(template_id, _)| template_id)
        .collect())
}

/// Filters the `template_ids` of `catalog` and decides the catalog itself, in one call to the authorization checker.
async fn filter_catalog(
    state: &LibraryState,
    caller: &Caller,
    catalog: &mut CatalogView,
) -> Result<ReadDecision, QueryHandlerError> {
    let decisions = filter_catalogs(state, caller, std::slice::from_mut(catalog)).await?;
    let Ok([decision]) = <[ReadDecision; 1]>::try_from(decisions) else {
        unreachable!("`filter_catalogs` decides each catalog once");
    };
    Ok(decision)
}

/// Filters the `template_ids` of each of `catalogs` and decides each catalog, all in one call to the authorization
/// checker. Returns the decision of each catalog, in the given order.
async fn filter_catalogs(
    state: &LibraryState,
    caller: &Caller,
    catalogs: &mut [CatalogView],
) -> Result<Vec<ReadDecision>, QueryHandlerError> {
    let catalog_ids: Vec<String> = catalogs.iter().map(|catalog| catalog.catalog_id.clone()).collect();
    let template_ids: Vec<String> = catalogs
        .iter()
        .flat_map(|catalog| catalog.template_ids.iter().cloned())
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    let catalog_reads = catalog_ids.iter().map(|catalog_id| catalog_read(catalog_id));
    let template_reads = template_ids.iter().map(|template_id| template_read(template_id));
    let decisions = read_decisions(state, caller, catalog_reads.chain(template_reads)).await?;

    // The first `catalogs.len()` decisions are for the catalogs, the rest for their templates.
    let (catalog_decisions, template_decisions) = decisions.split_at(catalogs.len());
    let readable_templates: HashSet<&str> = template_ids
        .iter()
        .zip(template_decisions)
        .filter(|(_, decision)| matches!(decision, ReadDecision::Allowed(_)))
        .map(|(template_id, _)| template_id.as_str())
        .collect();
    for catalog in catalogs.iter_mut() {
        catalog
            .template_ids
            .retain(|template_id| readable_templates.contains(template_id.as_str()));
    }

    Ok(catalog_decisions.to_vec())
}

async fn authorize_read(
    state: &LibraryState,
    caller: &Caller,
    read: ReadRequest<'_>,
) -> Result<ReadDecision, QueryHandlerError> {
    state
        .authorization_checker
        .authorize_read(caller, read)
        .await
        .map_err(QueryHandlerError::Authorization)
}

/// The caller's decision on each of `reads`, in the given order, from one call to the authorization checker.
async fn read_decisions<'a>(
    state: &LibraryState,
    caller: &Caller,
    reads: impl IntoIterator<Item = ReadRequest<'a>>,
) -> Result<Vec<ReadDecision>, QueryHandlerError> {
    let mut reads: Vec<FilteredRead> = reads.into_iter().map(FilteredRead::new).collect();
    filter_reads(state, caller, &mut reads).await?;
    Ok(reads.into_iter().map(|read| read.decision).collect())
}

async fn filter_reads(
    state: &LibraryState,
    caller: &Caller,
    reads: &mut [FilteredRead<'_>],
) -> Result<(), QueryHandlerError> {
    state
        .authorization_checker
        .filter_reads(caller, reads)
        .await
        .map_err(QueryHandlerError::Authorization)
}

async fn load<V, A>(
    repository: &dyn shared_kernel::view_repository::DynViewRepository<V, A>,
    view_id: &str,
) -> Result<Option<V>, QueryHandlerError>
where
    V: cqrs_es::View<A> + shared_kernel::view_repository::SoftDeletable,
    A: cqrs_es::Aggregate,
{
    load_by_id(repository, view_id).await.map_err(|error| {
        error!(%error, view_id, "Failed to load view");
        QueryHandlerError::Persistence(error)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::{
        aggregate::{CatalogDisplay, CatalogVisibility},
        command::CatalogCommand,
    };
    use crate::state::library_state;
    use crate::template::{
        aggregate::{DataModel, Expiration, HolderType, Status, Visibility},
        command::TemplateCommand,
    };
    use agent_store::in_memory::InMemory;
    use shared_kernel::{
        async_trait,
        authorization::{
            Actor, AuthorizationChecker, AuthorizationError, AuthorizationOperation, AuthorizationRequest,
        },
    };
    use std::{collections::HashMap, sync::Arc};

    const VISIBLE_TEMPLATE: &str = "visible-template";
    const HIDDEN_TEMPLATE: &str = "hidden-template";
    const CATALOG: &str = "catalog";

    /// Allows every request and hides the resources with the given IDs, as an extension may.
    struct Hiding(&'static [&'static str]);

    #[async_trait]
    impl AuthorizationChecker for Hiding {
        async fn is_authorized(&self, _request: &AuthorizationRequest) -> Result<(), AuthorizationError> {
            Ok(())
        }

        async fn authorize_read(
            &self,
            _caller: &Caller,
            read: ReadRequest<'_>,
        ) -> Result<ReadDecision, AuthorizationError> {
            Ok(if self.0.contains(&read.resource_id) {
                ReadDecision::Hidden
            } else {
                ReadDecision::Allowed(None)
            })
        }

        async fn filter_reads(
            &self,
            _caller: &Caller,
            reads: &mut [FilteredRead<'_>],
        ) -> Result<(), AuthorizationError> {
            for read in reads.iter_mut().filter(|read| self.0.contains(&read.read.resource_id)) {
                read.decision = ReadDecision::Hidden;
            }
            Ok(())
        }
    }

    /// Allows listing but denies getting any one template, without overriding how reads are decided.
    struct DeniesGettingTemplates;

    #[async_trait]
    impl AuthorizationChecker for DeniesGettingTemplates {
        async fn is_authorized(&self, request: &AuthorizationRequest) -> Result<(), AuthorizationError> {
            match request.operation {
                AuthorizationOperation::Query {
                    operation_name: TemplateView::OPERATION_NAME,
                    ..
                } => Err(AuthorizationError::Forbidden),
                _ => Ok(()),
            }
        }
    }

    /// Denies every request.
    struct Denying;

    #[async_trait]
    impl AuthorizationChecker for Denying {
        async fn is_authorized(&self, _request: &AuthorizationRequest) -> Result<(), AuthorizationError> {
            Err(AuthorizationError::Forbidden)
        }
    }

    /// The templates [`VISIBLE_TEMPLATE`] and [`HIDDEN_TEMPLATE`], and [`CATALOG`] listing both, read through
    /// `checker`.
    async fn library(checker: impl AuthorizationChecker + 'static) -> LibraryState {
        let mut state = library_state(&InMemory, &Default::default(), vec![]).await;
        for template_id in [VISIBLE_TEMPLATE, HIDDEN_TEMPLATE] {
            state
                .command
                .template
                .execute_with_metadata(template_id, create_template(template_id), HashMap::new())
                .await
                .unwrap();
        }
        let catalog_commands = [
            CatalogCommand::CreateCatalog {
                catalog_id: CATALOG.to_string(),
                display: CatalogDisplay {
                    name: "Catalog".to_string(),
                    description: String::new(),
                    icon: None,
                },
                visibility: CatalogVisibility::Private,
            },
            CatalogCommand::AddTemplateIds {
                catalog_id: CATALOG.to_string(),
                template_ids: vec![VISIBLE_TEMPLATE.to_string(), HIDDEN_TEMPLATE.to_string()],
            },
        ];
        for command in catalog_commands {
            state
                .command
                .catalog
                .execute_with_metadata(CATALOG, command, HashMap::new())
                .await
                .unwrap();
        }

        state.authorization_checker = Arc::new(checker);
        state
    }

    fn create_template(template_id: &str) -> TemplateCommand {
        TemplateCommand::CreateNewTemplate {
            template_id: template_id.to_string(),
            source_template_id: None,
            title: template_id.to_string(),
            display: Box::new(None),
            data_model: DataModel::W3CVcDataModelV1_1,
            holder_type: HolderType::Individual,
            tags: None,
            status: Status::Draft,
            visibility: Visibility::Private,
            credential_expiration: Some(Expiration::Never),
            signing_algorithm: None,
            description: None,
            r#type: vec!["VerifiableCredential".to_string()],
            schema: Box::new(None),
            schema_properties_attributes: None,
            holder_authorization: agent_shared::config::Authorization::default(),
            origin: None,
        }
    }

    fn caller() -> Caller {
        Caller::Actor(Actor::user("alice@example.test"))
    }

    fn sorted_template_ids(templates: Vec<Viewed<TemplateView>>) -> Vec<String> {
        let mut template_ids: Vec<String> = templates
            .into_iter()
            .map(|template| template.view.template_id)
            .collect();
        template_ids.sort();
        template_ids
    }

    #[tokio::test]
    async fn without_an_extension_template_and_catalog_behaviour_is_unchanged() {
        let state = library(DeniesGettingTemplates).await;

        let templates = list_templates(&state, caller()).await.unwrap();

        assert_eq!(sorted_template_ids(templates), [HIDDEN_TEMPLATE, VISIBLE_TEMPLATE]);
    }

    #[tokio::test]
    async fn a_list_returns_only_items_the_extension_allows() {
        let state = library(Hiding(&[HIDDEN_TEMPLATE])).await;

        let templates = list_templates(&state, caller()).await.unwrap();

        assert_eq!(sorted_template_ids(templates), [VISIBLE_TEMPLATE]);
    }

    #[tokio::test]
    async fn a_catalog_list_returns_only_catalogs_the_extension_allows() {
        let state = library(Hiding(&[CATALOG])).await;

        let catalogs = list_catalogs(&state, caller()).await.unwrap();

        assert!(catalogs.is_empty());
    }

    #[tokio::test]
    async fn a_hidden_template_answers_like_a_missing_one() {
        let state = library(Hiding(&[HIDDEN_TEMPLATE])).await;

        let template = get_template(&state, caller(), HIDDEN_TEMPLATE).await;

        assert!(matches!(template, Ok(None)));
    }

    #[tokio::test]
    async fn adding_a_hidden_template_to_a_catalog_answers_like_a_missing_one() {
        let state = library(Hiding(&[HIDDEN_TEMPLATE])).await;
        let template_ids = [HIDDEN_TEMPLATE, VISIBLE_TEMPLATE, "missing-template"].map(str::to_string);

        let not_found = templates_not_found(&state, caller(), &template_ids).await.unwrap();

        assert_eq!(not_found, [HIDDEN_TEMPLATE, "missing-template"]);
    }

    #[tokio::test]
    async fn catalog_contents_omit_templates_the_extension_hides() {
        let state = library(Hiding(&[HIDDEN_TEMPLATE])).await;

        let catalog = get_catalog(&state, caller(), CATALOG).await.unwrap().unwrap();

        assert_eq!(catalog.view.template_ids, [VISIBLE_TEMPLATE]);
    }

    #[tokio::test]
    async fn catalog_write_responses_omit_templates_the_extension_hides() {
        let state = library(Hiding(&[HIDDEN_TEMPLATE])).await;

        let catalog = get_changed_catalog(&state, caller(), CATALOG).await.unwrap().unwrap();

        assert_eq!(catalog.view.template_ids, [VISIBLE_TEMPLATE]);
    }

    #[tokio::test]
    async fn a_changed_catalog_hidden_from_its_writer_is_still_returned() {
        let state = library(Hiding(&[CATALOG])).await;

        let catalog = get_changed_catalog(&state, caller(), CATALOG).await.unwrap();

        assert!(catalog.is_some());
    }

    #[tokio::test]
    async fn a_changed_template_is_returned_to_a_caller_who_may_not_get_templates() {
        let state = library(DeniesGettingTemplates).await;

        let template = get_changed_template(&state, caller(), VISIBLE_TEMPLATE).await.unwrap();

        assert!(template.is_some());
    }

    #[tokio::test]
    async fn a_changed_template_hidden_from_its_writer_is_still_returned() {
        let state = library(Hiding(&[HIDDEN_TEMPLATE])).await;

        let template = get_changed_template(&state, caller(), HIDDEN_TEMPLATE).await.unwrap();

        assert!(template.is_some());
    }

    #[tokio::test]
    async fn a_changed_template_hidden_from_its_writer_shows_no_caller_access() {
        let state = library(Hiding(&[HIDDEN_TEMPLATE])).await;

        let template = get_changed_template(&state, caller(), HIDDEN_TEMPLATE)
            .await
            .unwrap()
            .unwrap();

        assert_eq!(template.caller_access, Some(CallerAccess::none()));
    }

    #[tokio::test]
    async fn a_changed_template_shows_caller_access_only_when_the_checker_reports_it() {
        let state = library(Hiding(&[])).await;

        let template = get_changed_template(&state, caller(), VISIBLE_TEMPLATE)
            .await
            .unwrap()
            .unwrap();

        assert_eq!(template.caller_access, None);
    }

    #[tokio::test]
    async fn a_missing_catalog_is_authorized_like_any_other() {
        let state = library(Denying).await;

        let catalog = get_catalog(&state, caller(), "missing-catalog").await;

        assert!(matches!(
            catalog,
            Err(QueryHandlerError::Authorization(AuthorizationError::Forbidden))
        ));
    }
}
