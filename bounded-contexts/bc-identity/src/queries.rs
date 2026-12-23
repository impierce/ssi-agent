//! The queries of `model/identity/queries.esdm.yaml`, each answered by a function that reads a view. They take any
//! view of the items, the one in memory as well as one in a database, and return its error.

use crate::projections::{ConnectionItem, DocumentItem, ProfileItem, ServiceItem};
use crate::values::document::{Document, Status};
use crate::values::service::{Service, ServiceResource};
use crate::PROFILE_ID;
use crate::{LINKED_DOMAINS_SERVICE_ID, LINKED_VERIFIABLE_PRESENTATION_SERVICE_ID};
use agent_shared::config::SupportedDidMethod;
use architecturekit::query::QueryExt as _;
use architecturekit::{KeyedView, View};
use futures::{future, TryStreamExt as _};
use identity_kit::did::Did;
use identity_kit::did::{DidDocument, DidUrl};
use identity_kit::domain_linkage::DomainLinkageConfiguration;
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

/// Every document, by ID, in the order of their first events, as the context before keeps its view of all documents.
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
    Ok(method_of_key(all_documents(view).await?.into_values(), key_id))
}

/// The verification method the key `key_id` was added as in one of `documents`.
pub(crate) fn method_of_key(mut documents: impl Iterator<Item = Document>, key_id: &str) -> Option<DidUrl> {
    documents.find_map(|document| {
        document
            .added_keys
            .into_iter()
            .find(|(_, added)| added == key_id)
            .map(|(method, _)| method)
    })
}

/// Every service, deleted ones included, by ID, in the order of their first events.
///
/// # Errors
///
/// If the view fails.
pub async fn all_services<V: View<ServiceItem>>(view: &V) -> Result<IndexMap<String, Service>, V::Error> {
    let items: Vec<ServiceItem> = view.all().order_by(|item| item.first_event).try_collect().await?;
    Ok(items.into_iter().map(|item| (item.id, item.state.0)).collect())
}

/// `list-identity-services`: the services that are not deleted, newest first.
///
/// # Errors
///
/// If the view fails.
pub async fn services<V: View<ServiceItem>>(view: &V) -> Result<Vec<Service>, V::Error> {
    Ok(all_services(view)
        .await?
        .into_values()
        .rev()
        .filter(|service| !service.is_deleted)
        .collect())
}

/// `get-identity-service`: the service, if it is not deleted.
///
/// # Errors
///
/// If the view fails.
pub async fn service<V: KeyedView<str, ServiceItem>>(view: &V, service_id: &str) -> Result<Option<Service>, V::Error> {
    Ok(view
        .get(service_id)
        .await?
        .map(|item| item.state.0)
        .filter(|service| !service.is_deleted))
}

/// `get-did-configuration`: the DID configuration of the linked domains, if any are linked.
///
/// # Errors
///
/// If the view fails.
pub async fn did_configuration<V: KeyedView<str, ServiceItem>>(
    view: &V,
) -> Result<Option<DomainLinkageConfiguration>, V::Error> {
    Ok(view
        .get(LINKED_DOMAINS_SERVICE_ID)
        .await?
        .and_then(|item| match item.state.0 {
            Service {
                is_deleted: false,
                resource: Some(ServiceResource::LinkedDomains(configuration)),
                ..
            } => Some(configuration),
            _ => None,
        }))
}

/// Whether the presentation `presentation_id` is published, for `get-linked-verifiable-presentation`, which serves
/// it from the holder only then.
///
/// # Errors
///
/// If the view fails.
pub async fn is_published<V: KeyedView<str, ServiceItem>>(view: &V, presentation_id: &str) -> Result<bool, V::Error> {
    Ok(view
        .get(LINKED_VERIFIABLE_PRESENTATION_SERVICE_ID)
        .await?
        .is_some_and(|item| item.state.0.is_published(presentation_id)))
}
