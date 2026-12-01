//! The queries of `model/holder/queries.esdm.yaml`, each answered by a function that reads a view. They take any view
//! of the items, the one in memory as well as one in a database, and return its error.

use crate::data::PresentationJwt;
use crate::projections::{HolderCredentialItem, PresentationItem, ReceivedOfferItem};
use architecturekit::{KeyedView, View};
use futures::TryStreamExt as _;

/// Every item of `view`, newest first, as the list queries of the model ask. The view hands out its items in the
/// order in which they were added, and a vector is reversed with its own method.
async fn newest_first<T, V: View<T>>(view: &V) -> Result<Vec<T>, V::Error> {
    let mut items: Vec<T> = view.all().try_collect().await?;
    items.reverse();
    Ok(items)
}

/// `get-all-holder-credential-offers`.
///
/// # Errors
///
/// If the view fails.
pub async fn received_offers<V: View<ReceivedOfferItem>>(view: &V) -> Result<Vec<ReceivedOfferItem>, V::Error> {
    newest_first(view).await
}

/// `get-holder-offer-by-id`.
///
/// # Errors
///
/// If the view fails.
pub async fn received_offer<V: KeyedView<str, ReceivedOfferItem>>(
    view: &V,
    received_offer_id: &str,
) -> Result<Option<ReceivedOfferItem>, V::Error> {
    view.get(received_offer_id).await
}

/// `get-all-holder-credentials`.
///
/// # Errors
///
/// If the view fails.
pub async fn holder_credentials<V: View<HolderCredentialItem>>(
    view: &V,
) -> Result<Vec<HolderCredentialItem>, V::Error> {
    newest_first(view).await
}

/// `get-holder-credential-by-id`.
///
/// # Errors
///
/// If the view fails.
pub async fn holder_credential<V: KeyedView<str, HolderCredentialItem>>(
    view: &V,
    holder_credential_id: &str,
) -> Result<Option<HolderCredentialItem>, V::Error> {
    view.get(holder_credential_id).await
}

/// `get-all-holder-presentations`.
///
/// # Errors
///
/// If the view fails.
pub async fn presentations<V: View<PresentationItem>>(view: &V) -> Result<Vec<PresentationItem>, V::Error> {
    newest_first(view).await
}

/// `get-holder-presentation-by-id`.
///
/// # Errors
///
/// If the view fails.
pub async fn presentation<V: KeyedView<str, PresentationItem>>(
    view: &V,
    presentation_id: &str,
) -> Result<Option<PresentationItem>, V::Error> {
    view.get(presentation_id).await
}

/// `get-signed-holder-presentation`.
///
/// # Errors
///
/// If the view fails.
pub async fn signed_presentation<V: KeyedView<str, PresentationItem>>(
    view: &V,
    presentation_id: &str,
) -> Result<Option<PresentationJwt>, V::Error> {
    Ok(view
        .get(presentation_id)
        .await?
        .and_then(|presentation| presentation.signed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::CredentialData;
    use crate::holder_credential::{CredentialAdded, HolderCredentialEvent};
    use crate::projections::tests::credential;
    use crate::projections::{HolderCredentials, ReceivedOffers};
    use crate::subjects::HOLDER_CREDENTIALS;
    use architecturekit::testing::{project, stored_events_at};

    #[tokio::test]
    async fn lists_newest_first_and_reads_by_id() {
        let credentials = HolderCredentials::default();
        let added = |id: &str, event_id: u32| {
            stored_events_at(
                &HOLDER_CREDENTIALS.build(&[id]),
                event_id,
                chrono::Utc::now(),
                [HolderCredentialEvent::CredentialAdded(CredentialAdded {
                    holder_credential_id: id.to_string(),
                    received_offer_id: None,
                    credential: credential(),
                    data: CredentialData {
                        raw: serde_json::json!({}),
                    },
                })],
            )
        };
        project(
            &credentials,
            [added("credential-1", 0), added("credential-2", 1)].concat(),
        )
        .await
        .unwrap();

        let Ok(all) = holder_credentials(&credentials.view).await;
        let ids: Vec<&str> = all.iter().map(|item| item.holder_credential_id.as_str()).collect();
        assert_eq!(ids, ["credential-2", "credential-1"]);
        let Ok(one) = holder_credential(&credentials.view, "credential-1").await;
        assert_eq!(
            one.map(|item| item.holder_credential_id),
            Some("credential-1".to_string())
        );
        let Ok(none) = holder_credential(&credentials.view, "credential-3").await;
        assert_eq!(none, None);

        let Ok(none) = received_offers(&ReceivedOffers::default().view).await;
        assert!(none.is_empty());
    }
}
