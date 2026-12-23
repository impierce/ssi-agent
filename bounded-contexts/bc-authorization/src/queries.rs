//! The queries of `model/authorization/queries.esdm.yaml`, each answered by a function that reads a view. They take any
//! view of the items, the one in memory as well as one in a database, and return its error.

use crate::failures::ConsentQueryError;
use crate::projections::{ClientItem, CodeItem, RequestItem, TokenItem};
use crate::values::ConsentPageViewModel;
use architecturekit::KeyedView;
use oid4vci::authorization_details::AuthorizationDetailsObject;

/// `get-client-by-id`.
///
/// # Errors
///
/// If the view fails.
pub async fn client<V: KeyedView<str, ClientItem>>(view: &V, client_id: &str) -> Result<Option<ClientItem>, V::Error> {
    view.get(client_id).await
}

/// `get-oauth2-authorization-request-by-id`.
///
/// # Errors
///
/// If the view fails.
pub async fn request<V: KeyedView<str, RequestItem>>(view: &V, id: &str) -> Result<Option<RequestItem>, V::Error> {
    view.get(id).await
}

/// `get-authorization-code-by-id`.
///
/// # Errors
///
/// If the view fails.
pub async fn code<V: KeyedView<str, CodeItem>>(view: &V, code: &str) -> Result<Option<CodeItem>, V::Error> {
    view.get(code).await
}

/// `get-access-token-by-id`.
///
/// # Errors
///
/// If the view fails.
pub async fn access_token<V: KeyedView<str, TokenItem>>(view: &V, id: &str) -> Result<Option<TokenItem>, V::Error> {
    view.get(id).await
}

/// `get-consent-page`: what the consent page shows of the request `request_uri` at `now`, Unix seconds, whatever its
/// consent status. A request whose expiry has passed by `now` is refused as unknown, whether the read model still has
/// it or has taken it out.
///
/// # Errors
///
/// If there is no such request, its expiry has passed, its client is not registered, or a view fails.
pub async fn consent_page<R, C>(
    requests: &R,
    clients: &C,
    request_uri: &str,
    now: i64,
) -> Result<ConsentPageViewModel, ConsentQueryError>
where
    R: KeyedView<str, RequestItem>,
    C: KeyedView<str, ClientItem>,
    R::Error: std::fmt::Display,
    C::Error: std::fmt::Display,
{
    let request = requests
        .get(request_uri)
        .await
        .map_err(|error| ConsentQueryError::Internal(error.to_string()))?
        .filter(|request| now <= request.expires_at)
        .ok_or(ConsentQueryError::RequestNotFound)?;
    let client = clients
        .get(&request.client_id)
        .await
        .map_err(|error| ConsentQueryError::Internal(error.to_string()))?
        .ok_or(ConsentQueryError::ClientNotFound)?;
    Ok(consent_page_view(client, request.authorization_details, request_uri))
}

/// What the consent page shows of the request `request_uri` of `client`.
pub(crate) fn consent_page_view(
    client: ClientItem,
    authorization_details: Option<Vec<AuthorizationDetailsObject>>,
    request_uri: &str,
) -> ConsentPageViewModel {
    ConsentPageViewModel {
        client_id: client.client_id.clone(),
        client_name: client.client_name.unwrap_or(client.client_id),
        authorization_details,
        request_uri: request_uri.to_string(),
    }
}
