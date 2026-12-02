//! The errors the deciders refuse a command with. The variants and messages are those of the `cqrs-es`
//! implementation, since the invariants of the model name them and the HTTP API answers with the messages; the
//! variants added by this crate (`TooLarge`) are refusals the implementation before it did not make, documented in
//! `model/key-management/BEHAVIOUR-CHANGES.md`. Each enum implements [`Categorized`]: every refusal is `Domain`.

use crate::values::KeyProviderType;
use architecturekit::{Categorized, Category};
use thiserror::Error;

/// Why the list of key providers refused a command.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum KeyProviderError {
    #[error("A `{0}` key provider has already been added")]
    AlreadyAdded(KeyProviderType),
    #[error("No `{0}` key provider has been added")]
    NotFound(KeyProviderType),
    #[error("The `{0}` key provider is only available in the development profile")]
    DevelopmentOnly(KeyProviderType),
    #[error("A key provider name is required")]
    MissingName,
    #[error("Another key provider is already named `{0}`")]
    NameTaken(String),
    /// The provider type needs settings, and none were given.
    #[error("A `{0}` key provider needs its settings")]
    MissingSettings(KeyProviderType),
    /// The settings are for another provider type, or the provider type takes none.
    #[error("These settings are not for a `{0}` key provider")]
    WrongSettings(KeyProviderType),
    /// The event of the provider would exceed the size limit of an event.
    #[error("The key provider is too large to be kept")]
    TooLarge,
}

impl Categorized for KeyProviderError {
    fn category(&self) -> Option<Category> {
        Some(Category::Domain)
    }
}

/// Why a key refused a command.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum KeyError {
    /// The key is recorded already. A key is recorded once at a time; a deleted key may be recorded again.
    #[error("The key is already recorded")]
    AlreadyRecorded,
    /// The key was never recorded, or has been deleted.
    #[error("There is no such key")]
    NotFound,
    /// The event of the key would exceed the size limit of an event.
    #[error("The key is too large to be kept")]
    TooLarge,
}

impl Categorized for KeyError {
    fn category(&self) -> Option<Category> {
        Some(Category::Domain)
    }
}
