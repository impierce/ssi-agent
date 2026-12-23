//! What the HTTP API holds of the verification context: the facade its routes call, and the checker the management
//! routes ask, which a deployment may replace.

use bc_verification::access::Access;
use bc_verification::facade::Verification;
use shared_kernel::authorization::{Actor, AllowAllAuthorizationChecker, AuthorizationChecker};
use std::sync::Arc;

/// The verification context as the routes serve it.
#[derive(Clone)]
pub struct VerificationState {
    pub verification: Arc<Verification>,
    pub authorization_checker: Arc<dyn AuthorizationChecker>,
}

impl VerificationState {
    /// The routes on `verification`, with a checker that allows every caller, as before.
    #[must_use]
    pub fn new(verification: Arc<Verification>) -> Self {
        Self {
            verification,
            authorization_checker: Arc::new(AllowAllAuthorizationChecker),
        }
    }

    /// What `actor` may do through the management routes.
    pub(crate) fn access(&self, actor: Option<Actor>) -> Access {
        Access::new(Arc::clone(&self.authorization_checker), crate::handlers::caller(actor))
    }
}
