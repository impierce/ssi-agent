//! The keys a Signature Policy can name: the built-in keys of the issuer and the keys of the Key Management System,
//! each with whether it can sign for the issuing DID.

use crate::key::aggregate::KeyReference;
use crate::key::publication::PublishedKey;
use crate::policy::schedule::{self, EntryKey};
use crate::policy::service::load_signature_policies;
use crate::state::{all_keys, KmsState};
use cqrs_es::persist::PersistenceError;
use identity_kit::jose::{Jwk, JwsAlgorithm};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use strum::Display;
use utoipa::ToSchema;

/// A key a Signature Policy can name.
#[derive(Debug, Clone, PartialEq)]
pub struct SigningKey {
    pub id: String,
    pub algorithm: JwsAlgorithm,
    /// Where a key of the Key Management System is. `None` for a built-in key.
    pub reference: Option<KeyReference>,
    pub public_key: Option<Jwk>,
    /// The verification method the key signs as.
    pub verification_method: Option<String>,
    /// Why the key can't sign for the issuing DID now.
    pub obstacle: Option<String>,
}

impl SigningKey {
    #[must_use]
    pub fn is_built_in(&self) -> bool {
        self.reference.is_none()
    }

    /// What the key is called in messages: its label, or else its ID.
    #[must_use]
    pub fn name(&self) -> &str {
        self.reference
            .as_ref()
            .and_then(|reference| reference.label.as_deref())
            .unwrap_or(&self.id)
    }

    /// The key as messages tell it, such as "The built-in ES256 key".
    #[must_use]
    pub fn described(&self) -> String {
        if self.is_built_in() {
            format!("The built-in {} key", self.algorithm)
        } else {
            format!("The key `{}`", self.name())
        }
    }

    /// The key as an entry names it.
    #[must_use]
    pub fn entry_key(&self) -> EntryKey {
        EntryKey {
            id: self.id.clone(),
            algorithm: self.algorithm,
        }
    }
}

/// How the Signature Policies use a key, told by the entry that uses it most: one in force, else one yet to start,
/// else one of the past.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Display, ToSchema)]
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
pub enum KeyUsage {
    /// An entry in force names the key.
    Signing,
    /// Only entries yet to start name the key.
    Scheduled,
    /// Only entries that ended name the key: credentials signed with it may still be verified.
    Past,
    /// No entry names the key.
    Unused,
}

/// A key with how the Signature Policies use it.
#[derive(Debug, Clone, PartialEq)]
pub struct ListedKey {
    pub key: SigningKey,
    pub usage: KeyUsage,
    /// Whether the key was replaced by another in the Signature Policies. A new entry can't name it.
    pub retired: bool,
}

/// The key of the Key Management System `id` as a policy can name it, published as `published`.
pub(crate) async fn kms_key(
    state: &KmsState,
    id: String,
    reference: KeyReference,
    published: Option<PublishedKey>,
) -> SigningKey {
    let verification_method = published.map(|key| key.name);
    let obstacle = match &verification_method {
        None => Some("It isn't in the `did:web` document".to_string()),
        Some(verification_method) => state.policy.readiness.obstacle(verification_method).await,
    };
    SigningKey {
        id,
        algorithm: reference.algorithm,
        public_key: Some(reference.public_key.clone()),
        reference: Some(reference),
        verification_method,
        obstacle,
    }
}

/// Every key a Signature Policy can name, by ID: the built-in keys, then the keys of the Key Management System in
/// the order they were recorded.
///
/// # Errors
///
/// Fails when the keys or what they are published in can't be loaded.
pub(crate) async fn signing_keys(state: &KmsState) -> Result<IndexMap<String, SigningKey>, PersistenceError> {
    let mut keys: IndexMap<String, SigningKey> = state
        .policy
        .readiness
        .built_in_keys()
        .await
        .into_iter()
        .map(|key| {
            let key = SigningKey {
                id: key.id,
                algorithm: key.algorithm,
                reference: None,
                public_key: key.public_key,
                verification_method: key.verification_method,
                obstacle: key.obstacle,
            };
            (key.id.clone(), key)
        })
        .collect();

    let mut published = state.key_publication.published_keys().await?;
    for (id, reference) in all_keys(state).await?.keys {
        let published = published.remove(&id);
        keys.insert(id.clone(), kms_key(state, id, reference, published).await);
    }
    Ok(keys)
}

/// Every key a Signature Policy can name, with how the policies use it now.
///
/// # Errors
///
/// Fails when the keys, what they are published in, or the policies can't be loaded.
pub(crate) async fn listed_keys(state: &KmsState) -> Result<Vec<ListedKey>, PersistenceError> {
    let policies = load_signature_policies(state).await?;
    let now = schedule::whole_seconds((state.policy.clock)());
    Ok(signing_keys(state)
        .await?
        .into_values()
        .map(|key| ListedKey {
            usage: policies.usage(&key.id, now).0,
            retired: policies.retired_keys.contains_key(&key.id),
            key,
        })
        .collect())
}
