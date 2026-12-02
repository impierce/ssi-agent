//! What the HTTP API holds of the authorization context: the facade its routes call. The routes are public and ask
//! the context no question of authorization.

use bc_authorization::facade::Authorization;
use std::sync::Arc;

/// The authorization context as the routes under `/auth` serve it.
#[derive(Clone, Debug)]
pub struct AuthorizationState {
    pub authorization: Arc<Authorization>,
}

impl AuthorizationState {
    #[must_use]
    pub fn new(authorization: Arc<Authorization>) -> Self {
        Self { authorization }
    }
}
