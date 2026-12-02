//! The queries of `model/identity/queries.esdm.yaml`, each answered by a function that reads a view. They take any
//! view of the items, the one in memory as well as one in a database, and return its error.

use crate::projections::{ConnectionItem, ProfileItem};
use crate::PROFILE_ID;
use architecturekit::query::QueryExt as _;
use architecturekit::{KeyedView, View};
use futures::{future, TryStreamExt as _};
use identity_kit::did::Did;
use url::Url;

/// `get-profile`: the profile, if there is one.
///
/// # Errors
///
/// If the view fails.
pub async fn profile<V: KeyedView<str, ProfileItem>>(view: &V) -> Result<Option<ProfileItem>, V::Error> {
    view.get(PROFILE_ID).await
}

/// `get-all-connections`: the connections that are listed, newest first by the event that listed them, those of `url`
/// (the URL as it was parsed) and with `did` only, if given.
///
/// # Errors
///
/// If the view fails.
pub async fn connections<V: View<ConnectionItem>>(
    view: &V,
    url: Option<&Url>,
    did: Option<&Did>,
) -> Result<Vec<ConnectionItem>, V::Error> {
    view.all()
        .try_filter(|item| {
            future::ready(
                item.listed
                    && url.is_none_or(|url| url.as_str() == item.url)
                    && did.is_none_or(|did| item.dids.contains(did)),
            )
        })
        .order_by_descending(|item| item.listed_at)
        .try_collect()
        .await
}

/// `get-connection-by-id`: the connection, if it was never removed.
///
/// # Errors
///
/// If the view fails.
pub async fn connection<V: KeyedView<str, ConnectionItem>>(
    view: &V,
    connection_id: &str,
) -> Result<Option<ConnectionItem>, V::Error> {
    Ok(view.get(connection_id).await?.filter(|item| !item.deleted))
}
