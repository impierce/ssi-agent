//! The read models of the authorization context (`model/authorization/read-models.esdm.yaml`), in memory, rebuilt from
//! the first event on every start. Each projection reads the subjects of one aggregate and keeps one item per
//! instance, by the ID its events carry, in the shape in which the services of the routes read the views before the
//! move to `EventSourcingDB`. An event changes the item of its ID, or makes one from the defaults: the read models take
//! histories the deciders do not write, as the views did.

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
    "`oauth2-authorization-requests`: every request, by its ID. Requests are never taken out."
);
read_model!(
    Codes,
    CodeItem,
    authorization_code_id,
    "`authorization-codes`: every code, by the code. Codes are never taken out."
);
read_model!(
    Tokens,
    TokenItem,
    access_token_id,
    "`access-tokens`: every issued token, by its ID. Tokens are never taken out, also after they expire."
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

    async fn apply(&self, event: Envelope<RequestEvent>) -> Result<(), ViewError> {
        match &event.data {
            RequestEvent::Created(created) => {
                self.view
                    .upsert(&created.oauth2_authorization_request_id, &event, |item| {
                        *item = RequestItem {
                            oauth2_authorization_request_id: created.oauth2_authorization_request_id.clone(),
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
            other => {
                let (id, status) = match other {
                    RequestEvent::Expired(crate::request::RequestExpired(changed))
                    | RequestEvent::ConsentGranted(crate::request::ConsentGranted(changed))
                    | RequestEvent::ConsentRejected(crate::request::ConsentRejected(changed)) => {
                        (&changed.oauth2_authorization_request_id, changed.consent_status)
                    }
                    RequestEvent::Created(_) => unreachable!("handled above"),
                };
                self.view.upsert(id, &event, |item| {
                    item.oauth2_authorization_request_id.clone_from(id);
                    item.consent_status = status;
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
