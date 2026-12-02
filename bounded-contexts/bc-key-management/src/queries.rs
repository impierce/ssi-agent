//! The queries of `model/key-management/queries.esdm.yaml`, each answered by a function that reads a view. They take
//! any view of the items, the one in memory as well as one in a database, and return its error.

use crate::projections::{KeyItem, KeyProviderItem};
use crate::values::{is_visible, KeyReference};
use architecturekit::query::QueryExt as _;
use architecturekit::{KeyedView, View};
use futures::{future, TryStreamExt as _};

/// `get-all-key-providers`: the added providers in the order they were added, those that may not be used under the
/// profile left out.
///
/// # Errors
///
/// If the view fails.
pub async fn key_providers<V: View<KeyProviderItem>>(
    view: &V,
    development_providers_allowed: bool,
) -> Result<Vec<KeyProviderItem>, V::Error> {
    view.all()
        .try_filter(|item| future::ready(is_visible(item.provider_type, development_providers_allowed)))
        .order_by(|item| item.added_at)
        .try_collect()
        .await
}

/// `get-all-keys`: the recorded keys that are not deleted, in the order they were recorded, whatever the profile.
///
/// # Errors
///
/// If the view fails.
pub async fn keys<V: View<KeyItem>>(view: &V) -> Result<Vec<KeyItem>, V::Error> {
    view.all().order_by(|item| item.recorded_at).try_collect().await
}

/// `get-key-by-id`: the reference of a recorded key that is not deleted.
///
/// # Errors
///
/// If the view fails.
pub async fn key<V: KeyedView<str, KeyItem>>(view: &V, id: &str) -> Result<Option<KeyReference>, V::Error> {
    Ok(view.get(id).await?.map(|item| item.reference))
}
