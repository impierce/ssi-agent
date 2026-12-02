//! The queries of `model/library/queries.esdm.yaml`, each answered by a function that reads a view. They take any view
//! of the items, the one in memory as well as one in a database, and return its error. They answer with the types of
//! `agent_library` the callers use today: the template as `agent_library` keeps it, and its view of a catalog. A
//! deleted template or catalog is missing.

use crate::projections::{CatalogItem, TemplateItem};
use agent_library::catalog::views::CatalogView;
use agent_library::template::aggregate::{Status, Template, Visibility};
use architecturekit::query::QueryExt as _;
use architecturekit::{KeyedView, View};
use futures::{future, TryStreamExt as _};
use std::cmp::Ordering;

/// Newest change first; a template without a change last; ties by ID in ascending order.
fn newest_change_first(left: &TemplateItem, right: &TemplateItem) -> Ordering {
    right
        .changed_at
        .cmp(&left.changed_at)
        .then_with(|| left.template.template_id.cmp(&right.template.template_id))
}

/// `get-template-by-id`.
///
/// # Errors
///
/// If the view fails.
pub async fn template<V: KeyedView<str, TemplateItem>>(
    view: &V,
    template_id: &str,
) -> Result<Option<Template>, V::Error> {
    Ok(view
        .get(template_id)
        .await?
        .filter(|item| !item.is_deleted())
        .map(|item| item.template))
}

/// `get-all-templates`, newest change first.
///
/// # Errors
///
/// If the view fails.
pub async fn templates<V: View<TemplateItem>>(view: &V) -> Result<Vec<Template>, V::Error> {
    view.all()
        .try_filter(|item| future::ready(!item.is_deleted()))
        .order_by_with(newest_change_first)
        .map_ok(|item| item.template)
        .try_collect()
        .await
}

/// `get-public-templates`: the published and public templates, newest change first.
///
/// # Errors
///
/// If the view fails.
pub async fn public_templates<V: View<TemplateItem>>(view: &V) -> Result<Vec<Template>, V::Error> {
    view.all()
        .try_filter(|item| {
            future::ready(item.template.visibility == Visibility::Public && item.template.status == Status::Published)
        })
        .order_by_with(newest_change_first)
        .map_ok(|item| item.template)
        .try_collect()
        .await
}

/// `get-catalog-by-id`.
///
/// # Errors
///
/// If the view fails.
pub async fn catalog<V: KeyedView<str, CatalogItem>>(
    view: &V,
    catalog_id: &str,
) -> Result<Option<CatalogView>, V::Error> {
    Ok(view
        .get(catalog_id)
        .await?
        .filter(|item| !item.catalog.deleted)
        .map(|item| item.catalog))
}

/// `get-all-catalogs`, by when they were created, the newest first.
///
/// # Errors
///
/// If the view fails.
pub async fn catalogs<V: View<CatalogItem>>(view: &V) -> Result<Vec<CatalogView>, V::Error> {
    view.all()
        .try_filter(|item| future::ready(!item.catalog.deleted))
        .order_by_descending(|item| item.created_at)
        .map_ok(|item| item.catalog)
        .try_collect()
        .await
}
