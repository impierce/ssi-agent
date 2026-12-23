//! What the HTTP API holds of the identity context: the facade it calls and the checker that authorizes each call.

use bc_identity::access::Access;
use bc_identity::facade::Identity;
use shared_kernel::authorization::{AllowAllAuthorizationChecker, AuthorizationChecker, Caller};
use std::sync::Arc;

/// The identity context as the routes serve it. A deployment replaces the checker after start by cloning the state
/// and assigning `authorization_checker`.
#[derive(Clone)]
pub struct IdentityState {
    pub authorization_checker: Arc<dyn AuthorizationChecker>,
    pub identity: Arc<Identity>,
}

impl IdentityState {
    /// The state of `identity`, which allows every caller until the checker is replaced.
    #[must_use]
    pub fn new(identity: Arc<Identity>) -> Self {
        Self {
            authorization_checker: Arc::new(AllowAllAuthorizationChecker),
            identity,
        }
    }

    /// The access of `caller` with the checker of this state.
    #[must_use]
    pub fn access(&self, caller: Caller) -> Access {
        Access::new(Arc::clone(&self.authorization_checker), caller)
    }
}
