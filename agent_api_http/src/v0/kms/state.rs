//! What the HTTP API holds of the key management context: the facade it calls and the checker that authorizes each
//! call.

use bc_key_management::access::Access;
use bc_key_management::facade::KeyManagement;
use shared_kernel::authorization::{AllowAllAuthorizationChecker, AuthorizationChecker, Caller};
use std::sync::Arc;

/// The key management context as the routes serve it. A deployment replaces the checker after start by cloning the
/// state and assigning `authorization_checker`.
#[derive(Clone)]
pub struct KmsState {
    pub authorization_checker: Arc<dyn AuthorizationChecker>,
    pub key_management: Arc<KeyManagement>,
}

impl KmsState {
    /// The state of `key_management`, which allows every caller until the checker is replaced.
    #[must_use]
    pub fn new(key_management: Arc<KeyManagement>) -> Self {
        Self {
            authorization_checker: Arc::new(AllowAllAuthorizationChecker),
            key_management,
        }
    }

    /// The access of `caller` with the checker of this state.
    #[must_use]
    pub fn access(&self, caller: Caller) -> Access {
        Access::new(Arc::clone(&self.authorization_checker), caller)
    }
}
