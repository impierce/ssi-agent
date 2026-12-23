//! The read models of the authorization context (`model/authorization/read-models.esdm.yaml`), in memory. Each
//! projection reads the subjects of one aggregate and keeps one item per instance, by the ID its events carry, in the
//! shape in which the services of the routes read the views before the move to `EventSourcingDB`. The read models take
//! histories the deciders do not write, as the views did.
//!
//! The facade runs [`Clients`], rebuilt from the first event on every start. [`Requests`], [`Codes`] and [`Tokens`] are
//! not kept by a running instance: no use case reads them; they answer the model's queries of a request, a code and a
//! token, which have no route. Requests above all, since anyone can push them: kept in memory, and rebuilt at every
//! start, they would let anyone exhaust the memory of an instance for good. [`Requests`] keeps only the requests whose
//! expiry has not passed by the time of the latest event it applied.

use crate::client::{ClientEvent, ClientRegistered};
use crate::code::CodeEvent;
use crate::request::RequestEvent;
use crate::token::TokenEvent;
use crate::values::ConsentStatus;
use architecturekit::{Envelope, InMemoryView, Projection, Revision, ViewError};
use oid4vci::authorization_details::AuthorizationDetailsObject;
use oid4vci::authorization_request::CodeChallengeMethod;
use serde::{Deserialize, Serialize};
use url::Url;

/// An item of `clients`: the registration of a client, `id` for its client ID.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ClientItem {
    #[serde(rename = "id")]
    pub client_id: String,
    pub client_secret: Option<String>,
    pub client_name: Option<String>,
    pub logo_uri: Option<String>,
    pub policy_uri: Option<String>,
    pub tos_uri: Option<String>,
    pub redirect_uris: Vec<Url>,
    pub grant_types: Vec<String>,
    pub response_types: Vec<String>,
    pub token_endpoint_auth_method: String,
    pub require_pkce: bool,
    pub code_challenge_methods_supported: Vec<CodeChallengeMethod>,
    pub require_pushed_authorization_request: bool,
}

/// An item of `oauth2-authorization-requests`: a request with its consent status, `id` for its ID.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct RequestItem {
    #[serde(rename = "id")]
    pub oauth2_authorization_request_id: String,
    pub response_type: String,
    pub state: String,
    pub client_id: String,
    pub redirect_uri: Option<Url>,
    pub scope: Option<String>,
    pub issuer_state: Option<String>,
    pub authorization_details: Option<Vec<AuthorizationDetailsObject>>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<CodeChallengeMethod>,
    pub expires_at: i64,
    pub consent_status: ConsentStatus,
    pub openid4vp_request: Option<serde_json::Value>,
}

/// An item of `authorization-codes`: a code with whether it is redeemed, `id` for the code.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct CodeItem {
    #[serde(rename = "id")]
    pub authorization_code_id: String,
    pub client_id: String,
    pub redirect_uri: Option<Url>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<CodeChallengeMethod>,
    pub issuer_state: Option<String>,
    pub expires_at: Option<i64>,
    pub is_redeemed: bool,
}

/// An item of `access-tokens`: a token as issued, `id` for its ID.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct TokenItem {
    #[serde(rename = "id")]
    pub access_token_id: String,
    pub user_id: String,
    pub client_id: String,
    pub scopes: Option<String>,
    pub issued_at: u64,
    pub access_token_expires_at: u64,
    pub refresh_token_expires_at: Option<u64>,
    pub issuer_state: Option<String>,
}

macro_rules! read_model {
    ($name:ident, $item:ident, $key:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Debug)]
        pub struct $name {
            pub(crate) view: InMemoryView<String, $item>,
        }

        impl Default for $name {
            fn default() -> Self {
                Self {
                    view: InMemoryView::new(|item: &$item| item.$key.clone()),
                }
            }
        }
    };
}

read_model!(
    Clients,
    ClientItem,
    client_id,
    "`clients`: every registered client, by its client ID."
);
read_model!(
    Requests,
    RequestItem,
    oauth2_authorization_request_id,
    "`oauth2-authorization-requests`: every request whose expiry has not passed by the time of the latest event applied, \
     by its ID. Not kept by a running instance."
);
read_model!(
    Codes,
    CodeItem,
    authorization_code_id,
    "`authorization-codes`: every code, by the code. Not kept by a running instance."
);
read_model!(
    Tokens,
    TokenItem,
    access_token_id,
    "`access-tokens`: every issued token, by its ID. Not kept by a running instance."
);

impl Projection for Clients {
    type Event = ClientEvent;
    type Error = ViewError;

    async fn apply(&self, event: Envelope<ClientEvent>) -> Result<(), ViewError> {
        let ClientEvent::Registered(ClientRegistered(registration)) = &event.data;
        self.view.upsert(&registration.client_id, &event, |item| {
            *item = ClientItem {
                client_id: registration.client_id.clone(),
                client_secret: registration.client_secret.clone(),
                client_name: registration.client_name.clone(),
                logo_uri: registration.logo_uri.clone(),
                policy_uri: registration.policy_uri.clone(),
                tos_uri: registration.tos_uri.clone(),
                redirect_uris: registration.redirect_uris.clone(),
                grant_types: registration.grant_types.clone(),
                response_types: registration.response_types.clone(),
                token_endpoint_auth_method: registration.token_endpoint_auth_method.clone(),
                require_pkce: registration.require_pkce,
                code_challenge_methods_supported: registration.code_challenge_methods_supported.clone(),
                require_pushed_authorization_request: registration.require_pushed_authorization_request,
            };
        })?;
        Ok(())
    }

    fn seen(&self, event_id: Revision) {
        self.view.seen(event_id);
    }
}

impl Projection for Requests {
    type Event = RequestEvent;
    type Error = ViewError;

    /// Applies `event`, and takes out every request whose expiry has passed by the time of `event`, its own included:
    /// a request no route can use any more. The time is that of the event, so that a rebuild keeps the same requests.
    /// An event of a request that is not kept changes nothing.
    async fn apply(&self, event: Envelope<RequestEvent>) -> Result<(), ViewError> {
        let time = event.time.timestamp();
        let expired = |expires_at: i64| expires_at < time;
        self.view.delete_where(|item| expired(item.expires_at), &event);
        match &event.data {
            RequestEvent::Created(created) => {
                let id = &created.oauth2_authorization_request_id;
                if expired(created.expires_at) {
                    self.view.delete(id, &event);
                    return Ok(());
                }
                self.view.upsert(id, &event, |item| {
                    *item = RequestItem {
                        oauth2_authorization_request_id: id.clone(),
                        response_type: created.response_type.clone(),
                        state: created.state.clone(),
                        client_id: created.client_id.clone(),
                        redirect_uri: created.redirect_uri.clone(),
                        scope: created.scope.clone(),
                        issuer_state: created.issuer_state.clone(),
                        authorization_details: created.authorization_details.clone(),
                        code_challenge: created.code_challenge.clone(),
                        code_challenge_method: created.code_challenge_method.clone(),
                        expires_at: created.expires_at,
                        consent_status: item.consent_status,
                        openid4vp_request: created.openid4vp_request.clone(),
                    };
                })?;
            }
            RequestEvent::Expired(crate::request::RequestExpired(changed))
            | RequestEvent::ConsentGranted(crate::request::ConsentGranted(changed))
            | RequestEvent::ConsentRejected(crate::request::ConsentRejected(changed)) => {
                self.view
                    .update(&changed.oauth2_authorization_request_id, &event, |item| {
                        item.consent_status = changed.consent_status;
                    })?;
            }
        }
        Ok(())
    }

    fn seen(&self, event_id: Revision) {
        self.view.seen(event_id);
    }
}

impl Projection for Codes {
    type Event = CodeEvent;
    type Error = ViewError;

    async fn apply(&self, event: Envelope<CodeEvent>) -> Result<(), ViewError> {
        match &event.data {
            CodeEvent::Created(created) => {
                self.view.upsert(&created.authorization_code_id, &event, |item| {
                    *item = CodeItem {
                        authorization_code_id: created.authorization_code_id.clone(),
                        client_id: created.client_id.clone(),
                        redirect_uri: created.redirect_uri.clone(),
                        code_challenge: created.code_challenge.clone(),
                        code_challenge_method: created.code_challenge_method.clone(),
                        issuer_state: created.issuer_state.clone(),
                        expires_at: Some(created.expires_at),
                        is_redeemed: item.is_redeemed,
                    };
                })?;
            }
            CodeEvent::Redeemed(redeemed) => {
                self.view.upsert(&redeemed.authorization_code_id, &event, |item| {
                    item.authorization_code_id.clone_from(&redeemed.authorization_code_id);
                    item.is_redeemed = redeemed.redeemed;
                })?;
            }
        }
        Ok(())
    }

    fn seen(&self, event_id: Revision) {
        self.view.seen(event_id);
    }
}

impl Projection for Tokens {
    type Event = TokenEvent;
    type Error = ViewError;

    async fn apply(&self, event: Envelope<TokenEvent>) -> Result<(), ViewError> {
        let TokenEvent::Issued(issued) = &event.data;
        self.view.upsert(&issued.access_token_id, &event, |item| {
            *item = TokenItem {
                access_token_id: issued.access_token_id.clone(),
                user_id: issued.user_id.clone(),
                client_id: issued.client_id.clone(),
                scopes: issued.scopes.clone(),
                issued_at: issued.issued_at,
                access_token_expires_at: issued.access_token_expires_at,
                refresh_token_expires_at: issued.refresh_token_expires_at,
                issuer_state: issued.issuer_state.clone(),
            };
        })?;
        Ok(())
    }

    fn seen(&self, event_id: Revision) {
        self.view.seen(event_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::request::{subject, ConsentChanged, ConsentGranted, RequestCreated};
    use architecturekit::testing::{project, stored_events_at};
    use chrono::{DateTime, TimeDelta, Utc};

    fn created(id: &str, expires_at: i64) -> RequestEvent {
        RequestEvent::Created(RequestCreated {
            oauth2_authorization_request_id: id.to_string(),
            response_type: "code".to_string(),
            state: String::new(),
            client_id: "unime".to_string(),
            redirect_uri: None,
            scope: None,
            issuer_state: None,
            authorization_details: None,
            code_challenge: None,
            code_challenge_method: None,
            expires_at,
            openid4vp_request: None,
            presentation_request_state: None,
        })
    }

    fn granted(id: &str) -> RequestEvent {
        RequestEvent::ConsentGranted(ConsentGranted(ConsentChanged {
            oauth2_authorization_request_id: id.to_string(),
            consent_status: ConsentStatus::Granted,
        }))
    }

    async fn apply_at(requests: &Requests, id: u32, at: DateTime<Utc>, event: RequestEvent) {
        let request_id = match &event {
            RequestEvent::Created(created) => created.oauth2_authorization_request_id.clone(),
            RequestEvent::ConsentGranted(ConsentGranted(changed)) => changed.oauth2_authorization_request_id.clone(),
            _ => unreachable!("not used here"),
        };
        project(requests, stored_events_at(&subject(&request_id), id, at, [event]))
            .await
            .unwrap();
    }

    async fn kept(requests: &Requests, id: &str) -> Option<RequestItem> {
        let Ok(item) = crate::queries::request(&requests.view, id).await;
        item
    }

    #[tokio::test]
    async fn a_request_is_taken_out_by_the_first_event_after_its_expiry() {
        let start = DateTime::from_timestamp(1_767_225_600, 0).unwrap();
        let expires_at = start.timestamp() + 3600;
        let requests = Requests::default();

        apply_at(&requests, 1, start, created("first", expires_at)).await;
        apply_at(
            &requests,
            2,
            start + TimeDelta::seconds(3600),
            created("second", expires_at + 3600),
        )
        .await;
        assert!(kept(&requests, "first").await.is_some(), "kept up to its expiry");

        apply_at(&requests, 3, start + TimeDelta::seconds(3601), granted("second")).await;
        assert!(kept(&requests, "first").await.is_none(), "taken out after it");
        assert_eq!(
            kept(&requests, "second").await.map(|item| item.consent_status),
            Some(ConsentStatus::Granted)
        );
    }

    #[tokio::test]
    async fn a_request_expired_at_its_own_event_is_not_kept_and_a_decision_on_it_adds_nothing() {
        let start = DateTime::from_timestamp(1_767_225_600, 0).unwrap();
        let requests = Requests::default();

        apply_at(&requests, 1, start, created("late", start.timestamp() - 1)).await;
        apply_at(&requests, 2, start, granted("late")).await;

        assert!(kept(&requests, "late").await.is_none());
    }
}
