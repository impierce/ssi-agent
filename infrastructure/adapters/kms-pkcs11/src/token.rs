//! The connection to the token: opened on first use, opened again after a failure, and never waited for forever.

use agent_shared::signing_algorithms::CREDENTIAL_SIGNING_ALGORITHMS;
use identity_kit::{
    jose::JwsAlgorithm,
    keys::{KeyStore as _, KeyStoreError, Pkcs11Error, Pkcs11KeyStore, Pkcs11KeyStoreOptions},
};
use std::{
    future::Future,
    io,
    path::PathBuf,
    sync::{Arc, PoisonError, RwLock},
    time::Duration,
};
use thiserror::Error;
use tokio::sync::{Mutex, Semaphore};
use tracing::{debug, info, warn};
use zeroize::Zeroizing;

/// How many sessions are kept open on the token, and so how many operations run at the same time.
const SESSIONS: usize = 4;

/// Why the token can't be used, apart from what the token itself reports.
#[derive(Debug, Error)]
pub enum TokenError {
    #[error("The HSM's PIN file `{}` can't be read: {source}", path.display())]
    PinFile { path: PathBuf, source: io::Error },
    #[error("The HSM's PIN file `{}` is empty", .0.display())]
    EmptyPin(PathBuf),
    /// The PIN isn't tried again, since a token locks after a few wrong ones.
    #[error(
        "The HSM refused the PIN in `{}`. UniCore tries it again once the file has another PIN, or after a restart",
        .0.display()
    )]
    PinRefused(PathBuf),
    #[error("The HSM did not respond within {} seconds", .0.as_secs_f32())]
    Timeout(Duration),
    /// The key may be on the token, but isn't recorded.
    #[error(
        "The HSM did not create the key within {} seconds. It may still do so: list the provider's keys, and adopt \
         the key by its label",
        .0.as_secs_f32()
    )]
    CreationTimeout(Duration),
}

/// The token of one PKCS#11 module.
#[derive(Clone)]
pub struct Token(Arc<Inner>);

struct Inner {
    module: PathBuf,
    label: String,
    pin_file: PathBuf,
    connection: Mutex<Connection>,
    /// The algorithms the token signs credentials with, known once it has been opened.
    algorithms: RwLock<Option<Vec<JwsAlgorithm>>>,
    /// One permit for each session. A call into a PKCS#11 module can't be cancelled, so its permit is only returned
    /// when it ends: an HSM that hangs keeps at most this many threads.
    calls: Arc<Semaphore>,
}

#[derive(Default)]
struct Connection {
    open: Option<Open>,
    /// The PIN the token refused last, which isn't tried again.
    refused_pin: Option<Zeroizing<String>>,
}

#[derive(Clone)]
struct Open {
    store: Arc<Pkcs11KeyStore>,
    pin: Zeroizing<String>,
}

impl Token {
    pub fn new(module: PathBuf, label: String, pin_file: PathBuf) -> Self {
        Self(Arc::new(Inner {
            module,
            label,
            pin_file,
            connection: Mutex::default(),
            algorithms: RwLock::default(),
            calls: Arc::new(Semaphore::new(SESSIONS)),
        }))
    }

    /// The algorithms the token signs credentials with, or `None` before it has been opened.
    pub fn algorithms(&self) -> Option<Vec<JwsAlgorithm>> {
        self.0.algorithms.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// Runs `operation` on the opened token, failing with `timeout` once `deadline` passes. The operation then still
    /// runs to its end, also when the returned future is dropped, unless it was still waiting for its turn.
    pub async fn run<T, F>(
        &self,
        deadline: Duration,
        timeout: fn(Duration) -> TokenError,
        operation: impl FnOnce(Arc<Pkcs11KeyStore>) -> F + Send + 'static,
    ) -> Result<T, KeyStoreError>
    where
        T: Send + 'static,
        F: Future<Output = Result<T, KeyStoreError>> + Send,
    {
        let running = async {
            let permit = self
                .0
                .calls
                .clone()
                .acquire_owned()
                .await
                .map_err(KeyStoreError::backend)?;
            let inner = self.0.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let open = inner.open().await?;
                let result = match operation(open.store.clone()).await {
                    Err(error) => Err(inner.failed(&open, error).await),
                    Ok(value) => Ok(value),
                };
                // This may be the last use of a store that was replaced, whose sessions are then closed, which blocks.
                tokio::task::spawn_blocking(move || drop(open));
                result
            })
            .await
            .unwrap_or_else(|error| std::panic::resume_unwind(error.into_panic()))
        };
        tokio::time::timeout(deadline, running)
            .await
            .unwrap_or_else(|_| Err(KeyStoreError::backend(timeout(deadline))))
    }
}

impl Inner {
    /// The opened token, opening it when it isn't.
    async fn open(&self) -> Result<Open, KeyStoreError> {
        let mut connection = self.connection.lock().await;
        if let Some(open) = &connection.open {
            return Ok(open.clone());
        }

        let pin = self.read_pin().await.map_err(KeyStoreError::backend)?;
        if connection.refused_pin.as_ref() == Some(&pin) {
            return Err(KeyStoreError::backend(TokenError::PinRefused(self.pin_file.clone())));
        }

        let (module, label, given) = (self.module.clone(), self.label.clone(), pin.clone());
        let opened = tokio::task::spawn_blocking(move || {
            let options = Pkcs11KeyStoreOptions::new()
                .sessions(SESSIONS)
                .algorithms(CREDENTIAL_SIGNING_ALGORITHMS);
            Pkcs11KeyStore::open_with(&module, label.as_str(), Some(&given), options)
        })
        .await
        .unwrap_or_else(|error| std::panic::resume_unwind(error.into_panic()));

        match opened {
            Ok(store) => {
                let algorithms = store.capabilities().algorithms;
                info!(slot = store.slot(), ?algorithms, "Connected to the HSM");
                *self.algorithms.write().unwrap_or_else(PoisonError::into_inner) = Some(algorithms);
                let open = Open {
                    store: Arc::new(store),
                    pin,
                };
                *connection = Connection {
                    open: Some(open.clone()),
                    refused_pin: None,
                };
                Ok(open)
            }
            Err(error) if refuses_pin(&error) => {
                warn!("The HSM refused the PIN");
                connection.refused_pin = Some(pin);
                Err(KeyStoreError::backend(TokenError::PinRefused(self.pin_file.clone())))
            }
            Err(error) => Err(error),
        }
    }

    /// Handles `error` of an operation on `open`. After an error of the token itself, the token is opened again on
    /// next use, since it may have moved to another slot or have another PIN.
    async fn failed(&self, open: &Open, error: KeyStoreError) -> KeyStoreError {
        if !matches!(error, KeyStoreError::Backend(_)) {
            return error;
        }
        let refused = refuses_pin(&error);
        let mut connection = self.connection.lock().await;
        if connection
            .open
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(&current.store, &open.store))
        {
            debug!("Reconnecting to the HSM on next use");
            connection.open = None;
            if refused {
                connection.refused_pin = Some(open.pin.clone());
            }
        }
        if refused {
            KeyStoreError::backend(TokenError::PinRefused(self.pin_file.clone()))
        } else {
            error
        }
    }

    /// The PIN in the PIN file, without the line break it may end in.
    async fn read_pin(&self) -> Result<Zeroizing<String>, TokenError> {
        let content = tokio::fs::read_to_string(&self.pin_file)
            .await
            .map(Zeroizing::new)
            .map_err(|source| TokenError::PinFile {
                path: self.pin_file.clone(),
                source,
            })?;
        let pin = content.trim_end_matches(['\r', '\n']);
        if pin.is_empty() {
            return Err(TokenError::EmptyPin(self.pin_file.clone()));
        }
        Ok(Zeroizing::new(pin.to_string()))
    }
}

fn refuses_pin(error: &KeyStoreError) -> bool {
    matches!(error, KeyStoreError::Backend(source)
        if source.downcast_ref::<Pkcs11Error>().is_some_and(Pkcs11Error::is_pin_refused))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The operations wait for the connection, as they do while a module hangs in opening the token.
    #[tokio::test]
    async fn a_hanging_module_keeps_no_more_calls_than_there_are_sessions() {
        let token = Token::new(PathBuf::new(), String::new(), PathBuf::new());
        let _hanging = token.0.connection.lock().await;

        for _ in 0..=SESSIONS {
            let result = token
                .run(Duration::from_millis(10), TokenError::Timeout, |_| async { Ok(()) })
                .await;
            assert_eq!(
                result.unwrap_err().to_string(),
                "key store backend error: The HSM did not respond within 0.01 seconds"
            );
        }

        assert_eq!(token.0.calls.available_permits(), 0);
        assert_eq!(Arc::strong_count(&token.0), SESSIONS + 1);
    }
}
