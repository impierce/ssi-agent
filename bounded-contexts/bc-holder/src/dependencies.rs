use agent_holder::services::HolderServices;
use std::fmt;
use std::sync::Arc;

/// What the deciders of the holder context need besides the command and the state: the services of `agent_holder`
/// (the holder's keys and the `OpenID4VCI` wallet, which calls the credential issuer) and a generator of IDs.
///
/// `ArchitectureKit` calls a decider with the command and the state alone, so each decider captures a clone of this.
/// A decider that calls the credential issuer is not idempotent: a token request redeems the pre-authorized code.
/// The store therefore must not decide again on a conflict (`StoreBuilder::conflict_retries` stays 0), or it would
/// call the issuer again.
#[derive(Clone)]
pub struct Dependencies {
    pub services: Arc<HolderServices>,
    pub generate_id: Arc<dyn Fn() -> String + Send + Sync>,
}

impl Dependencies {
    /// Dependencies that generate UUIDs.
    #[must_use]
    pub fn new(services: Arc<HolderServices>) -> Self {
        Self {
            services,
            generate_id: Arc::new(|| uuid::Uuid::new_v4().to_string()),
        }
    }

    /// The same dependencies, generating IDs with `generate_id`, e.g. a fixed one in a test.
    #[must_use]
    pub fn with_id_generator(self, generate_id: impl Fn() -> String + Send + Sync + 'static) -> Self {
        Self {
            generate_id: Arc::new(generate_id),
            ..self
        }
    }
}

impl fmt::Debug for Dependencies {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Dependencies").finish_non_exhaustive()
    }
}
