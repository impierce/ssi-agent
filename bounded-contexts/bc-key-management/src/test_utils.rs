//! Helpers for the tests of this crate and of the crates that run the key management context (feature `test_utils`).

#![allow(
    clippy::missing_panics_doc,
    clippy::must_use_candidate,
    clippy::struct_excessive_bools,
    reason = "test helpers, which panic on what a test does not expect"
)]

use crate::values::{ConnectionError, InMemoryKeyStore, KeyProviderAdapter, KeyRefusal, ProviderKeys};
use async_trait::async_trait;
use identity_kit::jose::{Jwk, JwsAlgorithm};
use identity_kit::keys::{KeyId, KeySpec, KeyStore, KeyStoreCapabilities, KeyStoreError};
use std::sync::{Arc, Mutex};
use tokio::sync::Notify;

/// What a [`FakeProvider`] fails or refuses.
#[derive(Clone, Debug, Default)]
pub struct Failures {
    pub test_connection: bool,
    pub list_keys: bool,
    pub refusal: Option<KeyRefusal>,
    pub create_key: bool,
    pub find_key: bool,
    pub public_jwk: bool,
    pub exists: bool,
    pub delete: bool,
    /// Holds every creation of a key, once the provider holds the key, until the test releases it.
    pub creation_gate: Option<Arc<Gate>>,
    /// Holds every deletion of a key, once the provider no longer holds the key, until the test releases it.
    pub deletion_gate: Option<Arc<Gate>>,
}

/// Where a test holds a call of a [`FakeProvider`]: the call signals that it has entered, and waits until the test
/// releases it. Either side may come first.
#[derive(Debug, Default)]
pub struct Gate {
    entered: Notify,
    released: Notify,
}

impl Gate {
    /// Waits until a call has entered the gate.
    pub async fn entered(&self) {
        self.entered.notified().await;
    }

    /// Lets the call through, also one that has not entered yet.
    pub fn release(&self) {
        self.released.notify_one();
    }

    async fn pass(&self) {
        self.entered.notify_one();
        self.released.notified().await;
    }
}

/// A key provider in memory that records every call it is asked, in order, by the name of the method of the port
/// (`test_connection`, `list_keys`, `check_spec`, `create_key`, `find_key`, `public_jwk`, `exists`, `sign`, `delete`),
/// and fails or refuses what [`Failures`] says. With `versioned`, an id `<key>/<version>` names one key in every
/// version, as STACKIT KMS names keys: [`KeyProviderAdapter::create_key`] answers with version 1, and
/// [`FakeProvider::find_key`] with version 2, as for a key rotated since it was created.
///
/// It checks what the context asks of a provider, and in which order: that nothing is asked before every
/// authorization question, what is left in the provider when a step after a call fails, and which ID a key gets.
#[derive(Default)]
pub struct FakeProvider {
    pub store: InMemoryKeyStore,
    pub versioned: bool,
    failures: Mutex<Failures>,
    calls: Mutex<Vec<&'static str>>,
}

fn failure(method: &str) -> KeyStoreError {
    KeyStoreError::backend(std::io::Error::other(format!("the fake provider fails `{method}`")))
}

impl FakeProvider {
    /// A provider that names keys by version.
    pub fn versioned() -> Self {
        Self {
            versioned: true,
            ..Self::default()
        }
    }

    /// Fails or refuses from now on what `failures` says.
    pub fn fail(&self, failures: Failures) {
        *self.failures.lock().unwrap() = failures;
    }

    /// The calls made so far, in order.
    pub fn calls(&self) -> Vec<&'static str> {
        self.calls.lock().unwrap().clone()
    }

    /// The keys the provider holds.
    pub fn key_ids(&self) -> Vec<KeyId> {
        self.store.key_ids()
    }

    fn call(&self, method: &'static str) -> Failures {
        self.calls.lock().unwrap().push(method);
        self.failures.lock().unwrap().clone()
    }

    /// The id the store knows a key by: without its version.
    fn stored(&self, key: &KeyId) -> KeyId {
        if self.versioned {
            KeyId::new(key.as_str().split('/').next().unwrap_or_default())
        } else {
            key.clone()
        }
    }

    fn versioned_id(&self, key: KeyId, version: u32) -> KeyId {
        if self.versioned {
            KeyId::new(format!("{key}/{version}"))
        } else {
            key
        }
    }
}

#[async_trait]
impl KeyStore for FakeProvider {
    fn capabilities(&self) -> KeyStoreCapabilities {
        self.store.capabilities()
    }

    async fn public_jwk(&self, key: &KeyId) -> Result<Jwk, KeyStoreError> {
        if self.call("public_jwk").public_jwk {
            return Err(failure("public_jwk"));
        }
        self.store.public_jwk(&self.stored(key)).await
    }

    async fn sign(&self, key: &KeyId, alg: JwsAlgorithm, data: &[u8]) -> Result<Vec<u8>, KeyStoreError> {
        self.call("sign");
        self.store.sign(&self.stored(key), alg, data).await
    }

    async fn exists(&self, key: &KeyId) -> Result<bool, KeyStoreError> {
        if self.call("exists").exists {
            return Err(failure("exists"));
        }
        self.store.exists(&self.stored(key)).await
    }

    async fn generate(&self, spec: KeySpec) -> Result<KeyId, KeyStoreError> {
        self.store.generate(spec).await
    }

    async fn delete(&self, key: &KeyId) -> Result<(), KeyStoreError> {
        let failures = self.call("delete");
        if failures.delete {
            return Err(failure("delete"));
        }
        let deleted = self.store.delete(&self.stored(key)).await;
        if let Some(gate) = &failures.deletion_gate {
            gate.pass().await;
        }
        deleted
    }
}

#[async_trait]
impl KeyProviderAdapter for FakeProvider {
    async fn test_connection(&self) -> Result<(), ConnectionError> {
        if self.call("test_connection").test_connection {
            return Err(ConnectionError("the fake provider cannot be reached".to_string()));
        }
        Ok(())
    }

    async fn list_keys(&self) -> Result<ProviderKeys, ConnectionError> {
        if self.call("list_keys").list_keys {
            return Err(ConnectionError("the fake provider cannot be reached".to_string()));
        }
        Ok(ProviderKeys::default())
    }

    fn check_spec(&self, _spec: &KeySpec) -> Result<(), KeyRefusal> {
        self.call("check_spec").refusal.map_or(Ok(()), Err)
    }

    async fn create_key(&self, spec: KeySpec) -> Result<KeyId, KeyStoreError> {
        let failures = self.call("create_key");
        if failures.create_key {
            return Err(failure("create_key"));
        }
        let key = self.store.generate(spec).await?;
        if let Some(gate) = &failures.creation_gate {
            gate.pass().await;
        }
        Ok(self.versioned_id(key, 1))
    }

    async fn find_key(&self, label: &str) -> Result<Option<KeyId>, KeyStoreError> {
        if self.call("find_key").find_key {
            return Err(failure("find_key"));
        }
        let key = KeyId::new(label);
        if self.store.exists(&key).await? {
            Ok(Some(self.versioned_id(key, 2)))
        } else {
            Ok(None)
        }
    }

    fn key_identity(&self, key: &KeyId) -> String {
        self.stored(key).as_str().to_string()
    }
}
