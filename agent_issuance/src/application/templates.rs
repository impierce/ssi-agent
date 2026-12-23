//! The templates issuance reads: the port through which issuing and reissuing a credential read the template it is
//! issued from. Issuance owns it and needs nothing of the library context but its values; the composition implements
//! it over the facade of the library context, and tests over a map.

use agent_shared::handlers::QueryHandlerError;
use async_trait::async_trait;
use bc_library::views::Template;
use shared_kernel::authorization::Caller;

#[async_trait]
pub trait Templates: Send + Sync {
    /// The template `template_id`, read as `caller`: `None` if it was never created or is deleted.
    ///
    /// # Errors
    ///
    /// If `caller` may not read it, or it could not be read.
    async fn template(&self, caller: Caller, template_id: &str) -> Result<Option<Template>, QueryHandlerError>;
}

/// Templates in memory, for tests: every caller may read every template.
#[cfg(feature = "test_utils")]
#[derive(Default)]
pub struct InMemoryTemplates {
    templates: std::sync::RwLock<std::collections::HashMap<String, Template>>,
}

#[cfg(feature = "test_utils")]
impl InMemoryTemplates {
    /// Keeps `template` under its ID, replacing the one there.
    ///
    /// # Panics
    ///
    /// If the lock is poisoned.
    pub fn insert(&self, template: Template) {
        self.templates
            .write()
            .unwrap()
            .insert(template.template_id.clone(), template);
    }
}

#[cfg(feature = "test_utils")]
#[async_trait]
impl Templates for InMemoryTemplates {
    async fn template(&self, _caller: Caller, template_id: &str) -> Result<Option<Template>, QueryHandlerError> {
        Ok(self
            .templates
            .read()
            .unwrap()
            .get(template_id)
            .filter(|template| template.status != bc_library::values::Status::Deleted)
            .cloned())
    }
}
