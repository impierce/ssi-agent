use crate::facade::Holder;
use shared_kernel::authorization::{AllowAllAuthorizationChecker, AuthorizationChecker};
use std::sync::Arc;

/// What the HTTP API holds of the holder context: the facade it calls, and the checker that authorizes each call. A
/// deployment replaces the checker after start by cloning the state and assigning `authorization_checker`.
#[derive(Clone)]
pub struct HolderState {
    pub authorization_checker: Arc<dyn AuthorizationChecker>,
    pub holder: Arc<Holder>,
}

impl HolderState {
    /// The state of `holder`, which allows every caller until the checker is replaced.
    #[must_use]
    pub fn new(holder: Arc<Holder>) -> Self {
        Self {
            authorization_checker: Arc::new(AllowAllAuthorizationChecker),
            holder,
        }
    }
}
