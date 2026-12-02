//! Process-local state other contexts read, which the identity context maintains: the copy of the profile in the
//! display of the global configuration, which issuance and verification read, and the signing cache of the shared
//! secret manager (`Subject`), which every context signs through.
//!
//! The context before, on `cqrs-es`, copied the profile after every `PATCH /v0/profile` and at start
//! (`state::query_profile`). The facade calls a [`ProfileObserver`] at the same points, with the profile as its events
//! say; [`ConfigurationDisplay`] copies it as the context before did, and [`crate::facade::Settings::new`] chooses it.

use crate::keys::{set_loaded_keys, synchronize_subject_with, unavailability};
use crate::profile::Profile;
use crate::values::document::Document;
use agent_secret_manager::subject::{MethodKey, Subject};
use agent_shared::config::{config, config_mut, Display};
use async_trait::async_trait;
use identity_kit::did::DidUrl;
use indexmap::IndexMap;
use std::sync::Arc;

/// Told the profile after each use case that may have changed it.
pub trait ProfileObserver: Send + Sync {
    fn profile_changed(&self, profile: &Profile);
}

/// Tells nobody, for tests of the context on its own.
#[cfg(any(test, feature = "test_utils"))]
pub struct NoProfileObserver;

#[cfg(any(test, feature = "test_utils"))]
impl ProfileObserver for NoProfileObserver {
    fn profile_changed(&self, _profile: &Profile) {}
}

// TODO: This function is a temporary workaround and violates DDD principles.
// It directly mutates the global configuration state, which is an impure side effect.
//
// The correct long-term solution is to establish the Identity Bounded Context as the single
// source of truth for display data (name, logo). Other contexts, like Issuance and
// Verification, should subscribe to events published by the Identity Bounded Context to receive these
// updates, rather than reading from a shared, mutable global state.
/// Copies display name, description and logo of the profile into the first display of the global configuration, as
/// `query_profile` of the context before does: a profile without display name clears the name of an existing
/// display, and a configuration without display gets one, named after the host of the application URL if the profile
/// has no display name. A profile never created is not copied.
pub struct ConfigurationDisplay;

impl ProfileObserver for ConfigurationDisplay {
    fn profile_changed(&self, profile: &Profile) {
        if !profile.created {
            return;
        }
        let hostname = config().application_url.host_str().unwrap_or_default().to_string();
        let display = &mut config_mut().display;
        if let Some(display) = display.first_mut() {
            display.name = profile.display_name.clone().unwrap_or_default();
            display.description.clone_from(&profile.description);
            display.logo.clone_from(&profile.logo);
        } else {
            display.push(Display {
                name: profile.display_name.clone().unwrap_or(hostname),
                description: profile.description.clone(),
                logo: profile.logo.clone(),
                ..Default::default()
            });
        }
    }
}

/// Told every document after each use case that changed the documents' keys or selected signing keys, and at start.
///
/// The context before, on `cqrs-es`, kept the signing cache of the shared `Subject` in step with its documents: it forgets the keys of
/// verification methods that left them, withholds the key of every added method it holds no key for, and points the
/// cache of every enabled document at the method that signs for each algorithm (`keys::synchronize_subject`), after
/// adding, removing, selecting or deselecting a key, at start and on every retry of an unavailable key; and it writes
/// the cache inside `update-public-keys`. [`SubjectSigningCache`] does the same from the documents of this crate.
#[async_trait]
pub trait SigningCache: Send + Sync {
    /// Makes the cache agree with `documents`, every document by ID.
    async fn documents_changed(&self, documents: &IndexMap<String, Document>);
    /// Keeps the keys of added verification methods, as a key source gave them, but for those it holds available.
    async fn keys_loaded(&self, keys: Vec<(DidUrl, MethodKey)>);
    /// Why the key of the added verification method `method` cannot sign, or `None` when it can.
    async fn unavailability(&self, method: &DidUrl) -> Option<String>;
    /// Whether the key of the added verification method `method` cannot sign now but may again once it is asked for
    /// again, such as one whose provider did not answer or that failed to sign.
    async fn retriable(&self, method: &DidUrl) -> bool;
    /// Notified whenever a key that could sign fails to sign; a failure while nobody waits is kept for the next wait.
    fn key_failures(&self) -> Arc<tokio::sync::Notify>;
}

/// Keeps no cache, for tests of the context on its own: every key can sign.
#[cfg(any(test, feature = "test_utils"))]
pub struct NoSigningCache;

#[cfg(any(test, feature = "test_utils"))]
#[async_trait]
impl SigningCache for NoSigningCache {
    async fn documents_changed(&self, _documents: &IndexMap<String, Document>) {}

    async fn keys_loaded(&self, _keys: Vec<(DidUrl, MethodKey)>) {}

    async fn unavailability(&self, _method: &DidUrl) -> Option<String> {
        None
    }

    async fn retriable(&self, _method: &DidUrl) -> bool {
        false
    }

    fn key_failures(&self) -> Arc<tokio::sync::Notify> {
        Arc::default()
    }
}

/// Keeps the signing cache of `self.0` in step with the documents, as the context before keeps that of its subject.
pub struct SubjectSigningCache(pub Arc<Subject>);

#[async_trait]
impl SigningCache for SubjectSigningCache {
    async fn documents_changed(&self, documents: &IndexMap<String, Document>) {
        synchronize_subject_with(documents, &self.0).await;
    }

    async fn keys_loaded(&self, keys: Vec<(DidUrl, MethodKey)>) {
        set_loaded_keys(&self.0, keys).await;
    }

    async fn unavailability(&self, method: &DidUrl) -> Option<String> {
        unavailability(&self.0, method).await
    }

    async fn retriable(&self, method: &DidUrl) -> bool {
        matches!(self.0.method_key(method).await, Some(MethodKey::Unavailable(_)))
    }

    fn key_failures(&self) -> Arc<tokio::sync::Notify> {
        self.0.key_failures()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::Source;

    /// Changes the display of the global configuration, as the tests of the start do; it puts the display back.
    #[test]
    #[serial_test::serial]
    fn copies_the_profile_into_the_first_display() {
        let before = config().display.clone();
        ConfigurationDisplay.profile_changed(&Profile {
            created: true,
            display_name: Some("Example Organisation".to_string()),
            description: Some("Issues diplomas.".to_string()),
            source: Source::Runtime,
            ..Profile::default()
        });
        let first = config().display.first().cloned().unwrap();
        config_mut().display = before;

        assert_eq!(first.name, "Example Organisation");
        assert_eq!(first.description.as_deref(), Some("Issues diplomas."));
        assert_eq!(first.logo, None);
    }
}
