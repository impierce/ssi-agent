//! Values of the authorization context that its events, its use cases and the routes share.

use oid4vci::authorization_details::AuthorizationDetailsObject;
use oid4vci::authorization_request::CodeChallengeMethod;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use url::Url;

// TODO: usually in traditional OAuth2/OIDC apps the client_id is provided by the authorization server
// when registering the app. For now we are hardcoding it here, but in the future we should provide a way to configure it.
// See: https://github.com/openid/OpenID4VCI/issues/94
pub const UNIME_CLIENT_ID: &str = "unime";

// This is the custom URI scheme that the app will use to receive the authorization code from the authorization server.
pub const UNIME_REDIRECT_URI: &str = "unime://callback";

#[allow(clippy::doc_markdown, reason = "the wording of the code before, kept")]
/// This is the only interaction type that is currently supported by the Interactive Authorization Service. Will also stay the only type for the foreseeable future since it's the only one well-defined by OID4VCI 1.1 spec https://openid.github.io/OpenID4VCI/openid-4-verifiable-credential-issuance-1_1-wg-draft.html
pub const INTERACTION_TYPE_OPENID4VP: &str = "urn:openid:dcp:iae:openid4vp_presentation";

/// Where an `OAuth2` authorization request stands.
#[derive(Serialize, Deserialize, Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum ConsentStatus {
    #[default]
    Pending,
    Granted,
    Rejected,
    Expired,
}

impl ConsentStatus {
    /// Whether consent is decided: `Granted` or `Rejected`. `Expired` is no decision.
    #[must_use]
    pub fn is_decided(self) -> bool {
        matches!(self, Self::Granted | Self::Rejected)
    }
}

/// The registration of a client: everything the authorization server checks its requests against.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClientRegistration {
    pub client_id: String,
    /// The secret for confidential clients. `None` for public clients.
    pub client_secret: Option<String>,
    /// The human-readable name of the client application.
    pub client_name: Option<String>,
    pub logo_uri: Option<String>,
    pub policy_uri: Option<String>,
    pub tos_uri: Option<String>,
    pub redirect_uris: Vec<Url>,
    // TODO: implement strong types in `oid4vc` that can be used here.
    pub grant_types: Vec<String>,
    pub response_types: Vec<String>,
    pub token_endpoint_auth_method: String,
    pub require_pkce: bool,
    pub code_challenge_methods_supported: Vec<CodeChallengeMethod>,
    pub require_pushed_authorization_request: bool,
}

impl ClientRegistration {
    /// The registration of the wallet `UniMe`, which the instance registers at start.
    ///
    /// # Panics
    ///
    /// Never: the redirect URI is a URL.
    #[must_use]
    pub fn unime() -> Self {
        Self {
            client_id: UNIME_CLIENT_ID.to_string(),
            client_secret: None,
            client_name: Some("UniMe".to_string()),
            // TODO: Add UniMe logo URI
            logo_uri: None,
            policy_uri: None,
            tos_uri: None,
            redirect_uris: vec![UNIME_REDIRECT_URI.parse().expect("a URL")],
            grant_types: vec![
                "authorization_code".to_string(),
                "urn:ietf:params:oauth:grant-type:pre-authorized_code".to_string(),
            ],
            response_types: vec!["code".to_string()],
            token_endpoint_auth_method: "none".to_string(),
            require_pkce: true,
            code_challenge_methods_supported: vec![CodeChallengeMethod::S256],
            require_pushed_authorization_request: true,
        }
    }
}

/// The claims of an access token the token endpoint signs. The issuance context checks the tokens with a type of its
/// own of the same form.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AccessTokenClaims {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub exp: u64,
    pub iat: u64,
    pub jti: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    pub client_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer_state: Option<String>,
}

// TODO: Add support for `scope` claim.
/// What the consent page shows of a pushed authorization request.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct ConsentPageViewModel {
    pub client_id: String,
    pub client_name: String,
    pub authorization_details: Option<Vec<AuthorizationDetailsObject>>,
    pub request_uri: String,
}

/// The time now, in Unix seconds. The facade and the deciders take every time a decision compares or records from it.
pub type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

/// The clock of the machine.
#[must_use]
pub fn system_clock() -> Clock {
    Arc::new(|| {
        i64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
        )
        .unwrap_or(i64::MAX)
    })
}
