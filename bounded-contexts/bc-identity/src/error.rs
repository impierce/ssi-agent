//! The errors the deciders refuse a command with. The variants and messages that `agent_identity` has are kept, since
//! the invariants of the model name them and the HTTP API answers with the messages; the variants added by this crate
//! (`AlreadyCreated`, `NotFound`, `TooLarge`, ...) are refusals `agent_identity` did not make, documented in
//! `model/identity/BEHAVIOUR-CHANGES.md`. Each enum implements [`Categorized`]: every refusal is `Domain`.

use architecturekit::{Categorized, Category};
use thiserror::Error;

/// Why the profile refused a command.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ProfileError {
    #[error("The resource cannot be modified at runtime because it was provisioned")]
    ConfigurationConflict,
    /// The profile is created once.
    #[error("The profile has been created already")]
    AlreadyCreated,
    /// The profile has not been created.
    #[error("There is no profile")]
    NotFound,
    /// The event of the profile would exceed the size limit of an event.
    #[error("The profile is too large to be kept")]
    TooLarge,
}

impl Categorized for ProfileError {
    fn category(&self) -> Option<Category> {
        Some(Category::Domain)
    }
}
