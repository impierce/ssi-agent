//! What the HTTP API holds of the issuance context: the facade its routes call, and the checker the management routes
//! ask, which a deployment may replace.

use bc_issuance::access::Access;
use bc_issuance::facade::Issuance;
use shared_kernel::authorization::{Actor, AllowAllAuthorizationChecker, AuthorizationChecker};
use std::sync::Arc;

/// The issuance context as the routes serve it.
#[derive(Clone)]
pub struct IssuanceState {
    pub issuance: Arc<Issuance>,
    pub authorization_checker: Arc<dyn AuthorizationChecker>,
}

impl IssuanceState {
    /// The routes on `issuance`, with a checker that allows every caller, as before.
    #[must_use]
    pub fn new(issuance: Arc<Issuance>) -> Self {
        Self {
            issuance,
            authorization_checker: Arc::new(AllowAllAuthorizationChecker),
        }
    }

    /// What `actor` may do through the management routes.
    pub(crate) fn access(&self, actor: Option<Actor>) -> Access {
        Access::new(Arc::clone(&self.authorization_checker), crate::handlers::caller(actor))
    }
}
