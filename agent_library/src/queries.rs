//! Read-side queries of the library.
//!
//! Inbound adapters read templates and catalogs through these queries instead of the view repositories in
//! [`LibraryState`], so that soft-deleted entities are consistently treated as missing, and a resource the
//! authorization checker hides from the caller reads exactly like a missing one.

use crate::catalog::views::{view_all_catalogs::AllCatalogsView, CatalogView};
use crate::state::LibraryState;
use crate::template::views::{all_templates::AllTemplatesView, TemplateView};
use agent_shared::handlers::{query_handler, QueryHandlerError};
use shared_kernel::authorization::{
    AuthorizationError, Caller, CallerAccess, QueryOperation, ReadDecision, ReadRequest,
};
use shared_kernel::view_repository::load_by_id;
use std::collections::HashSet;
use tracing::error;

/// A view as read on behalf of a caller, with what the authorization checker reports the caller may do with it.
#[derive(Debug, Clone)]
pub struct Viewed<V> {
    /// The view, as the caller may see it.
    pub view: V,
    /// What the caller may do with the resource; `None` when the authorization checker doesn't report it.
    pub caller_access: Option<CallerAccess>,
}

/// Returns the template with the given ID, or `None` if it doesn't exist, has been deleted, or is hidden from the
/// caller.
pub async fn get_template(
    state: &LibraryState,
    caller: Caller,
    template_id: &str,
) -> Result<Option<Viewed<TemplateView>>, QueryHandlerError> {
    let read = ReadRequest {
        operation_name: TemplateView::OPERATION_NAME,
        resource_id: template_id,
    };
    let ReadDecision::Allowed(caller_access) = authorize_reads(state, &caller, &[read]).await?.remove(0) else {
        return Ok(None);
    };

    Ok(load(state.query.template.as_ref(), template_id)
        .await?
        .map(|view| Viewed { view, caller_access }))
}

/// Returns the catalog with the given ID, or `None` if it doesn't exist, has been deleted, or is hidden from the
/// caller. Its `template_ids` hold only the templates the caller may read.
pub async fn get_catalog(
    state: &LibraryState,
    caller: Caller,
    catalog_id: &str,
) -> Result<Option<Viewed<CatalogView>>, QueryHandlerError> {
    let Some(catalog) = load(state.query.catalog.as_ref(), catalog_id).await? else {
        // Decided all the same, so a caller who may not read catalogs can't tell missing ones from others.
        let read = ReadRequest {
            operation_name: CatalogView::OPERATION_NAME,
            resource_id: catalog_id,
        };
        authorize_reads(state, &caller, &[read]).await?;
        return Ok(None);
    };

    Ok(readable_catalogs(state, &caller, vec![catalog]).await?.pop())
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
    let reads: Vec<ReadRequest> = templates
        .iter()
        .map(|template| ReadRequest {
            operation_name: TemplateView::OPERATION_NAME,
            resource_id: &template.template_id,
        })
        .collect();
    let decisions = authorize_reads(state, &caller, &reads).await?;

    Ok(templates
        .into_iter()
        .zip(decisions)
        .filter_map(|(view, decision)| match decision {
            ReadDecision::Allowed(caller_access) => Some(Viewed { view, caller_access }),
            ReadDecision::Hidden => None,
        })
        .collect())
}

/// Returns the catalogs the caller may read, oldest first. Their `template_ids` hold only the templates the caller may
/// read.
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

    readable_catalogs(state, &caller, all_catalogs.catalogs.into_values().collect()).await
}

/// Returns the IDs among `template_ids` that the caller can't add anywhere, in the given order: templates that don't
/// exist, have been deleted, or are hidden from the caller.
pub async fn templates_not_found(
    state: &LibraryState,
    caller: Caller,
    template_ids: &[String],
) -> Result<Vec<String>, QueryHandlerError> {
    let reads: Vec<ReadRequest> = template_ids
        .iter()
        .map(|template_id| ReadRequest {
            operation_name: TemplateView::OPERATION_NAME,
            resource_id: template_id,
        })
        .collect();
    let decisions = authorize_reads(state, &caller, &reads).await?;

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

/// Keeps the catalogs the caller may read and, in each, the templates the caller may read. All of them are decided
/// in one call to the authorization checker.
async fn readable_catalogs(
    state: &LibraryState,
    caller: &Caller,
    catalogs: Vec<CatalogView>,
) -> Result<Vec<Viewed<CatalogView>>, QueryHandlerError> {
    let template_ids: Vec<String> = catalogs
        .iter()
        .flat_map(|catalog| catalog.template_ids.iter().cloned())
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    let catalog_reads = catalogs.iter().map(|catalog| ReadRequest {
        operation_name: CatalogView::OPERATION_NAME,
        resource_id: &catalog.catalog_id,
    });
    let template_reads = template_ids.iter().map(|template_id| ReadRequest {
        operation_name: TemplateView::OPERATION_NAME,
        resource_id: template_id,
    });
    let reads: Vec<ReadRequest> = catalog_reads.chain(template_reads).collect();
    let mut decisions = authorize_reads(state, caller, &reads).await?;

    let template_decisions = decisions.split_off(catalogs.len());
    let readable_templates: HashSet<String> = template_ids
        .into_iter()
        .zip(template_decisions)
        .filter_map(|(template_id, decision)| matches!(decision, ReadDecision::Allowed(_)).then_some(template_id))
        .collect();

    Ok(catalogs
        .into_iter()
        .zip(decisions)
        .filter_map(|(mut view, decision)| match decision {
            ReadDecision::Allowed(caller_access) => {
                view.template_ids
                    .retain(|template_id| readable_templates.contains(template_id));
                Some(Viewed { view, caller_access })
            }
            ReadDecision::Hidden => None,
        })
        .collect())
}

/// Asks the authorization checker about `reads`, and fails loudly if it doesn't answer each of them.
async fn authorize_reads(
    state: &LibraryState,
    caller: &Caller,
    reads: &[ReadRequest<'_>],
) -> Result<Vec<ReadDecision>, QueryHandlerError> {
    let decisions = state
        .authorization_checker
        .authorize_reads(caller, reads)
        .await
        .map_err(QueryHandlerError::Authorization)?;
    if decisions.len() != reads.len() {
        error!(
            reads = reads.len(),
            decisions = decisions.len(),
            "The authorization checker answered a different number of reads than it was asked"
        );
        return Err(QueryHandlerError::Authorization(AuthorizationError::Unavailable));
    }

    Ok(decisions)
}

async fn load<V, A>(
    repository: &dyn shared_kernel::view_repository::DynViewRepository<V, A>,
    view_id: &str,
) -> Result<Option<V>, QueryHandlerError>
where
    V: cqrs_es::View<A> + shared_kernel::view_repository::SoftDeletable,
    A: cqrs_es::Aggregate,
{
    load_by_id(repository, view_id).await.map_err(|err| {
        error!(error = %err, view_id, "Failed to load view");
        QueryHandlerError::Persistence(err)
    })
}
