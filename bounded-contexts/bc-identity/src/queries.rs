//! The queries of `model/identity/queries.esdm.yaml`, each answered by a function that reads a view. They take any
//! view of the items, the one in memory as well as one in a database, and return its error.

use crate::projections::{ConnectionItem, DocumentItem, ProfileItem};
use crate::PROFILE_ID;
use agent_identity::document::aggregate::{Document, Status};
use agent_shared::config::SupportedDidMethod;
use architecturekit::query::QueryExt as _;
use architecturekit::{KeyedView, View};
use futures::{future, TryStreamExt as _};
use identity_kit::did::Did;
use identity_kit::did::{DidDocument, DidUrl};
use indexmap::IndexMap;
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

/// Every document, by ID, in the order of their first events, as `agent_identity` keeps its view of all documents.
///
/// # Errors
///
/// If the view fails.
pub async fn all_documents<V: View<DocumentItem>>(view: &V) -> Result<IndexMap<String, Document>, V::Error> {
    let items: Vec<DocumentItem> = view.all().order_by(|item| item.first_event).try_collect().await?;
    Ok(items.into_iter().map(|item| (item.id, item.state.document)).collect())
}

/// `get-all-documents`: the documents, newest first, those of `did_method` only, if given.
///
/// # Errors
///
/// If the view fails.
pub async fn documents<V: View<DocumentItem>>(
    view: &V,
    did_method: Option<SupportedDidMethod>,
) -> Result<Vec<Document>, V::Error> {
    Ok(all_documents(view)
        .await?
        .into_values()
        .rev()
        .filter(|document| did_method.is_none_or(|method| document.did_method == Some(method)))
        .collect())
}

/// `get-document-by-id`: the document, if it has an event.
///
/// # Errors
///
/// If the view fails.
pub async fn document<V: KeyedView<str, DocumentItem>>(
    view: &V,
    document_id: &str,
) -> Result<Option<Document>, V::Error> {
    Ok(view.get(document_id).await?.map(|item| item.state.document))
}

/// `get-did-web-document`: the DID document of the first enabled `did:web` document that has one.
///
/// # Errors
///
/// If the view fails.
pub async fn did_web_document<V: View<DocumentItem>>(view: &V) -> Result<Option<DidDocument>, V::Error> {
    Ok(all_documents(view).await?.into_values().find_map(|document| {
        let did_document = document.document?;
        (document.status != Status::Disabled && document.did_method == Some(SupportedDidMethod::Web))
            .then_some(did_document)
    }))
}

/// `get-verification-method-of-key`: the verification method the key `key_id` of the Key Management System was added
/// as, in any document, selected to sign or not.
///
/// # Errors
///
/// If the view fails.
pub async fn verification_method_of_key<V: View<DocumentItem>>(
    view: &V,
    key_id: &str,
) -> Result<Option<DidUrl>, V::Error> {
    Ok(all_documents(view).await?.into_values().find_map(|document| {
        document
            .added_keys
            .into_iter()
            .find(|(_, added)| added == key_id)
            .map(|(method, _)| method)
    }))
}
