//! The queries of `model/verification/queries.esdm.yaml`, each answered by a function that reads a view. They take
//! any view of the items, the one in memory as well as one in a database, and return its error.

use crate::projections::AuthorizationRequestItem;
use crate::subjects;
use architecturekit::{KeyedView, View};
use futures::TryStreamExt as _;

/// `get-authorization-request`: the request `authorization_request_id`.
///
/// # Errors
///
/// If the view fails.
pub async fn authorization_request<V: KeyedView<str, AuthorizationRequestItem>>(
    view: &V,
    authorization_request_id: &str,
) -> Result<Option<AuthorizationRequestItem>, V::Error> {
    view.get(&subjects::segment(authorization_request_id)).await
}

/// `list-authorization-requests`: every request, newest first by its first event.
///
/// # Errors
///
/// If the view fails.
pub async fn authorization_requests<V: View<AuthorizationRequestItem>>(
    view: &V,
) -> Result<Vec<AuthorizationRequestItem>, V::Error> {
    let mut items: Vec<AuthorizationRequestItem> = view.all().try_collect().await?;
    items.reverse();
    Ok(items)
}

/// `get-request-object`: the signed request object of the request `request_id`, `None` for a request never created or
/// not signed.
///
/// # Errors
///
/// If the view fails.
pub async fn request_object<V: KeyedView<str, AuthorizationRequestItem>>(
    view: &V,
    request_id: &str,
) -> Result<Option<String>, V::Error> {
    Ok(view
        .get(&subjects::segment(request_id))
        .await?
        .and_then(|item| item.signed_authorization_request_object))
}
