//! What the policies ask of the rest of the application: which templates exist, and which algorithms can sign.

use agent_shared::algorithm_policies::{system_clock, Clock};
use agent_shared::config::SupportedDidMethod;
use agent_shared::signing_algorithms::JWT_VC_JSON_SIGNING_ALGORITHMS;
use async_trait::async_trait;
use cqrs_es::persist::PersistenceError;
use identity_kit::jose::JwsAlgorithm;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use strum::Display;
use utoipa::ToSchema;

/// The status of a template a policy can know of. A deleted template isn't known.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Display, ToSchema)]
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
pub enum TemplateStatus {
    Draft,
    Published,
    Archived,
}

/// The format the credentials of a template are issued in, as far as it limits what signs them. It doesn't change
/// during a template's life.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Display)]
pub enum CredentialFormat {
    /// Signed once, with one of [`JWT_VC_JSON_SIGNING_ALGORITHMS`].
    #[strum(serialize = "jwt_vc_json")]
    JwtVcJson,
    /// Signed with any algorithm policies name, once or twice.
    #[strum(serialize = "vc+sd-jwt")]
    SdJwt,
}

impl CredentialFormat {
    /// Why `algorithms` can't sign a credential of this format together, each with the algorithm it is about, if it
    /// is about one. Empty when they can.
    #[must_use]
    pub fn obstacles(self, algorithms: &[JwsAlgorithm]) -> Vec<(Option<JwsAlgorithm>, String)> {
        match self {
            Self::SdJwt => Vec::new(),
            Self::JwtVcJson => {
                let mut obstacles = Vec::new();
                if algorithms.len() > 1 {
                    obstacles.push((None, "can't be signed with two algorithms".to_string()));
                }
                obstacles.extend(
                    algorithms
                        .iter()
                        .filter(|algorithm| !JWT_VC_JSON_SIGNING_ALGORITHMS.contains(algorithm))
                        .map(|algorithm| (Some(*algorithm), format!("can't be signed with {algorithm}"))),
                );
                obstacles
            }
        }
    }
}

/// The logo a template shows with its credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemplateLogo {
    pub uri: String,
    pub alt_text: Option<String>,
}

/// What the policies know of a template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemplateInfo {
    pub id: String,
    pub title: String,
    pub status: TemplateStatus,
    pub format: CredentialFormat,
    pub logo: Option<TemplateLogo>,
}

/// Tells the policies which templates exist.
#[async_trait]
pub trait TemplateCatalog: Send + Sync {
    /// The name of the operation that reading one template is authorized as, with the template as its resource. A
    /// caller sees a template in policies when authorized for it.
    fn read_operation(&self) -> &'static str;

    /// Every template that isn't deleted.
    ///
    /// # Errors
    ///
    /// Only when the templates can't be loaded.
    async fn templates(&self) -> Result<Vec<TemplateInfo>, PersistenceError>;
}

/// Tells the policies whether a key of an algorithm can sign credentials, without telling where keys live.
#[async_trait]
pub trait SigningReadiness: Send + Sync {
    /// The DID method credentials are issued with.
    fn issuing_did_method(&self) -> SupportedDidMethod;

    /// Why no key of `algorithm` can sign for the issuing DID now, or `None` when one can.
    async fn obstacle(&self, algorithm: JwsAlgorithm) -> Option<String>;
}

/// What the policies are connected to.
#[derive(Clone)]
pub struct PolicyPorts {
    /// Tells the entry of a Schedule in force, and where an entry "from now" starts.
    pub clock: Clock,
    pub templates: Arc<dyn TemplateCatalog>,
    pub readiness: Arc<dyn SigningReadiness>,
}

impl Default for PolicyPorts {
    /// The clock of the system, no templates, and no algorithm ready to sign: for a Key Management System that isn't
    /// connected to templates and issuer keys.
    fn default() -> Self {
        Self {
            clock: system_clock(),
            templates: Arc::new(NoTemplates),
            readiness: Arc::new(NothingReady),
        }
    }
}

/// No template exists.
pub struct NoTemplates;

#[async_trait]
impl TemplateCatalog for NoTemplates {
    fn read_operation(&self) -> &'static str {
        "library.templates.get"
    }

    async fn templates(&self) -> Result<Vec<TemplateInfo>, PersistenceError> {
        Ok(Vec::new())
    }
}

/// No key of any algorithm can sign.
pub struct NothingReady;

#[async_trait]
impl SigningReadiness for NothingReady {
    fn issuing_did_method(&self) -> SupportedDidMethod {
        agent_shared::config::get_preferred_did_method()
    }

    async fn obstacle(&self, _algorithm: JwsAlgorithm) -> Option<String> {
        Some("No issuer keys are connected".to_string())
    }
}

/// Doubles of the ports, for testing the policies on their own.
#[cfg(any(test, feature = "test_utils"))]
pub mod test_utils {
    use super::{
        async_trait, Arc, Clock, CredentialFormat, JwsAlgorithm, PersistenceError, SigningReadiness,
        SupportedDidMethod, TemplateCatalog, TemplateInfo, TemplateStatus,
    };
    use chrono::{DateTime, Utc};
    use std::sync::Mutex;

    /// A clock that tells the time it was last set to.
    #[derive(Clone)]
    pub struct TestClock(Arc<Mutex<DateTime<Utc>>>);

    impl TestClock {
        /// A clock that tells `now`, an RFC 3339 date-time.
        ///
        /// # Panics
        ///
        /// When `now` isn't an RFC 3339 date-time.
        #[must_use]
        pub fn at(now: &str) -> Self {
            Self(Arc::new(Mutex::new(now.parse().expect("an RFC 3339 date-time"))))
        }

        /// Makes the clock tell `now` from here on.
        ///
        /// # Panics
        ///
        /// When `now` isn't an RFC 3339 date-time.
        pub fn set(&self, now: &str) {
            *self.0.lock().expect("clock lock poisoned") = now.parse().expect("an RFC 3339 date-time");
        }

        /// The time the clock tells.
        ///
        /// # Panics
        ///
        /// When a thread panicked while setting the clock.
        #[must_use]
        pub fn now(&self) -> DateTime<Utc> {
            *self.0.lock().expect("clock lock poisoned")
        }

        #[must_use]
        pub fn clock(&self) -> Clock {
            let clock = self.clone();
            Arc::new(move || clock.now())
        }
    }

    /// The templates it was last given.
    #[derive(Default)]
    pub struct Templates(pub Mutex<Vec<TemplateInfo>>);

    impl Templates {
        /// Templates whose credentials are issued as SD-JWTs.
        #[must_use]
        pub fn of(templates: &[(&str, &str, TemplateStatus)]) -> Self {
            let catalog = Self::default();
            catalog.set(templates_of(templates));
            catalog
        }

        /// Replaces the templates.
        ///
        /// # Panics
        ///
        /// When a thread panicked while setting the templates.
        pub fn set(&self, templates: Vec<TemplateInfo>) {
            *self.0.lock().expect("templates lock poisoned") = templates;
        }

        /// Adds a template.
        ///
        /// # Panics
        ///
        /// When a thread panicked while setting the templates.
        pub fn add(&self, template: TemplateInfo) {
            self.0.lock().expect("templates lock poisoned").push(template);
        }
    }

    fn templates_of(templates: &[(&str, &str, TemplateStatus)]) -> Vec<TemplateInfo> {
        templates
            .iter()
            .map(|(id, title, status)| TemplateInfo {
                id: (*id).to_string(),
                title: (*title).to_string(),
                status: *status,
                format: CredentialFormat::SdJwt,
                logo: None,
            })
            .collect()
    }

    #[async_trait]
    impl TemplateCatalog for Templates {
        fn read_operation(&self) -> &'static str {
            "library.templates.get"
        }

        async fn templates(&self) -> Result<Vec<TemplateInfo>, PersistenceError> {
            Ok(self.0.lock().expect("templates lock poisoned").clone())
        }
    }

    /// Keys of the algorithms it was last given can sign, for one issuing DID method.
    pub struct Ready {
        pub did_method: SupportedDidMethod,
        pub algorithms: Mutex<Vec<JwsAlgorithm>>,
    }

    impl Ready {
        #[must_use]
        pub fn with(did_method: SupportedDidMethod, algorithms: &[JwsAlgorithm]) -> Self {
            Self {
                did_method,
                algorithms: Mutex::new(algorithms.to_vec()),
            }
        }

        /// Replaces the algorithms that can sign.
        ///
        /// # Panics
        ///
        /// When a thread panicked while setting the algorithms.
        pub fn set(&self, algorithms: &[JwsAlgorithm]) {
            *self.algorithms.lock().expect("readiness lock poisoned") = algorithms.to_vec();
        }
    }

    #[async_trait]
    impl SigningReadiness for Ready {
        fn issuing_did_method(&self) -> SupportedDidMethod {
            self.did_method
        }

        async fn obstacle(&self, algorithm: JwsAlgorithm) -> Option<String> {
            let ready = self
                .algorithms
                .lock()
                .expect("readiness lock poisoned")
                .contains(&algorithm);
            (!ready).then(|| format!("The `{}` document has no signing key for {algorithm}", self.did_method))
        }
    }
}
