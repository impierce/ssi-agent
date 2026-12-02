//! The queries of `model/identity/queries.esdm.yaml`, each answered by a function that reads a view. They take any
//! view of the items, the one in memory as well as one in a database, and return its error.

use crate::projections::ProfileItem;
use crate::PROFILE_ID;
use architecturekit::KeyedView;

/// `get-profile`: the profile, if there is one.
///
/// # Errors
///
/// If the view fails.
pub async fn profile<V: KeyedView<str, ProfileItem>>(view: &V) -> Result<Option<ProfileItem>, V::Error> {
    view.get(PROFILE_ID).await
}
