//! A key in one of the instance's key providers, from its recording, when it was created or adopted, to its deletion.
//! Subject `/key-management/key/{key_id}`.
//!
//! The ID of a key is derived from where the key is ([`key_id`]), so that one provider key has one subject. Every
//! command declares "state as read": two records of one provider key at the same time end with one conflict, and a
//! record of a key that is recorded is refused (`KeyError::AlreadyRecorded`). A deleted key may be recorded again
//! under its ID, as when a key whose deletion was cancelled in its provider is adopted again. A command that records a
//! key also requires that the list of providers is still at the event it was read at, so that a key is never recorded
//! with the settings of a provider that was removed or changed meanwhile.

use crate::error::KeyError::{self, AlreadyRecorded, NotFound, TooLarge};
use crate::schemas::event;
use crate::subjects::{KEYS, KEY_PROVIDERS};
use crate::values::{KeyProviderSettings, KeyProviderType, KeyReference, StackitRegion};
use crate::Id;
use architecturekit::{Command, Decider, Events, Precondition, Revision, State, Subject};
use eventsourcingdb::EventSize;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use shared_kernel::authorization::CommandOperation;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct KeyCreated {
    pub reference: KeyReference,
}
event!(KeyCreated, "com.impierce.unicore.key-management.key.created");

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct KeyAdopted {
    pub reference: KeyReference,
}
event!(KeyAdopted, "com.impierce.unicore.key-management.key.adopted");

/// Its data are empty: the subject names the key.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyDeleted {}
event!(KeyDeleted, "com.impierce.unicore.key-management.key.deleted");

#[derive(Clone, Debug, PartialEq, Events)]
pub enum KeyEvent {
    Created(KeyCreated),
    Adopted(KeyAdopted),
    Deleted(KeyDeleted),
}

impl KeyEvent {
    /// The key this event records, or `None` when it ends the key's life.
    #[must_use]
    pub fn recorded(&self) -> Option<&KeyReference> {
        match self {
            Self::Created(KeyCreated { reference }) | Self::Adopted(KeyAdopted { reference }) => Some(reference),
            Self::Deleted(_) => None,
        }
    }
}

/// Where a key stands.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Status {
    #[default]
    Unrecorded,
    Recorded,
    Deleted,
}

/// A key as its events say: where it stands, and, while it is recorded, its reference, which signing and deleting
/// read.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Key {
    pub status: Status,
    pub reference: Option<KeyReference>,
}

impl State for Key {
    type Event = KeyEvent;

    fn evolve(mut self, event: &KeyEvent) -> Self {
        if let Some(reference) = event.recorded() {
            self.status = Status::Recorded;
            self.reference = Some(reference.clone());
        } else {
            self.status = Status::Deleted;
            self.reference = None;
        }
        self
    }
}

/// The type of the deciders of a key.
pub type KeyDecider<C> = Decider<C, Key, KeyError>;

/// The subject of the key `key_id`.
#[must_use]
pub fn subject(key_id: &Id) -> Subject {
    KEYS.build(&[key_id])
}

/// The namespace of the names [`key_id`] hashes, which also versions how they are built.
const KEY_ID_NAMESPACE: &str = "unicore/key-management/key-id/v1";

/// The name of a provider type in the names [`key_id`] hashes. It is fixed here, apart from its name in the API, so
/// that renaming a type does not change the ID of any key.
fn provider_type_name(provider_type: KeyProviderType) -> &'static str {
    match provider_type {
        KeyProviderType::InMemory => "in-memory",
        KeyProviderType::AwsKmsAmbient => "aws-kms-ambient",
        KeyProviderType::StackitKms => "stackit-kms",
    }
}

/// The name of a STACKIT region in the names [`key_id`] hashes, fixed as [`provider_type_name`].
fn region_name(region: StackitRegion) -> &'static str {
    match region {
        StackitRegion::Eu01 => "eu01",
    }
}

/// `value` as a UUID in lowercase with hyphens if it is one in any form STACKIT may be given it in, else as it is.
fn canonical_uuid(value: &str) -> String {
    uuid::Uuid::try_parse(value.trim()).map_or_else(|_| value.to_string(), |uuid| uuid.hyphenated().to_string())
}

/// The ID of the key a provider names `identity` (see `KeyProviderAdapter::key_identity`), in a provider of
/// `provider_type` with `settings`: a name-based UUID (version 8, from SHA-256, as RFC 9562 describes it) of
/// [`KEY_ID_NAMESPACE`], the provider type, the location the settings name (STACKIT KMS: project, region and key ring,
/// project and key ring as UUIDs in lowercase), and the identity. Each part is hashed after its length in bytes (eight
/// bytes, big-endian), in this fixed order, so that no two lists of parts hash the same input. The account the
/// instance signs in as is not part of it: a key is one key whoever reaches it.
///
/// # Panics
///
/// Never: a UUID is an ID.
#[must_use]
pub fn key_id(provider_type: KeyProviderType, settings: Option<&KeyProviderSettings>, identity: &str) -> Id {
    let mut parts = vec![
        KEY_ID_NAMESPACE.to_string(),
        provider_type_name(provider_type).to_string(),
    ];
    if let Some(KeyProviderSettings::StackitKms(settings)) = settings {
        parts.extend([
            canonical_uuid(&settings.project_id),
            region_name(settings.region).to_string(),
            canonical_uuid(&settings.key_ring_id),
        ]);
    }
    parts.push(identity.to_string());
    let mut hasher = Sha256::new();
    for part in &parts {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part.as_bytes());
    }
    let digest = hasher.finalize();
    let mut bytes = [0_u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    let uuid = uuid::Builder::from_custom_bytes(bytes).into_uuid();
    Id::new(uuid.to_string()).expect("a UUID is an ID")
}

/// Implements the traits of a command that records a key: "state as read" on its subject and, if the list of
/// providers was read for it, that the list is still at that event.
macro_rules! record_command {
    ($command:ident, $operation:literal) => {
        impl $command {
            /// The operation name of the command, for authorization and the log, as published before.
            pub const OPERATION: &'static str = $operation;
        }

        impl CommandOperation for $command {
            fn operation_name(&self) -> &'static str {
                Self::OPERATION
            }
        }

        impl Command for $command {
            fn subject(&self) -> Subject {
                subject(&self.key_id)
            }

            fn preconditions(&self) -> Vec<Precondition> {
                let mut preconditions = vec![Precondition::on_state_read()];
                preconditions.extend(
                    self.providers_read_at
                        .map(|revision| Precondition::on_event_id(KEY_PROVIDERS.clone(), revision)),
                );
                preconditions
            }
        }
    };
}

/// Records a key the instance has just created in one of its providers.
#[derive(Clone, Debug)]
pub struct CreateKey {
    pub key_id: Id,
    pub reference: KeyReference,
    /// The last event of the list of providers when the provider was read, if it was.
    pub providers_read_at: Option<Revision>,
}
record_command!(CreateKey, "kms.keys.create");

/// Records a key that one of the instance's providers already holds.
#[derive(Clone, Debug)]
pub struct AdoptKey {
    pub key_id: Id,
    pub reference: KeyReference,
    /// The last event of the list of providers when the provider was read, if it was.
    pub providers_read_at: Option<Revision>,
}
record_command!(AdoptKey, "kms.keys.adopt");

/// The events, or [`KeyError::TooLarge`] if one would not fit into the database.
fn fitting(size: &EventSize, key_id: &Id, events: Vec<KeyEvent>) -> Result<Vec<KeyEvent>, KeyError> {
    if size.all_fit(&subject(key_id), &events) {
        Ok(events)
    } else {
        Err(TooLarge)
    }
}

/// Records a key that is not recorded: never, or not since it was deleted.
#[must_use]
pub fn create_key(size: EventSize) -> KeyDecider<CreateKey> {
    Decider::new(move |command: CreateKey, key: Key| {
        let size = size.clone();
        async move {
            if key.status == Status::Recorded {
                return Err(AlreadyRecorded);
            }
            let events = vec![KeyEvent::Created(KeyCreated {
                reference: command.reference,
            })];
            fitting(&size, &command.key_id, events)
        }
    })
}

/// Records a key that is not recorded: never, or not since it was deleted.
#[must_use]
pub fn adopt_key(size: EventSize) -> KeyDecider<AdoptKey> {
    Decider::new(move |command: AdoptKey, key: Key| {
        let size = size.clone();
        async move {
            if key.status == Status::Recorded {
                return Err(AlreadyRecorded);
            }
            let events = vec![KeyEvent::Adopted(KeyAdopted {
                reference: command.reference,
            })];
            fitting(&size, &command.key_id, events)
        }
    })
}

/// Records that a key was deleted from its provider. The key is named by its ID alone.
#[derive(Clone, Debug)]
pub struct DeleteKey {
    pub key_id: Id,
    /// The last event of the key when it was read before the provider deleted it, if it was: the deletion records
    /// only the deletion of that record of the key, not of one recorded since.
    pub read_at: Option<Revision>,
}

impl DeleteKey {
    /// The operation name of the command, for authorization and the log, as published before.
    pub const OPERATION: &'static str = "kms.keys.delete";
}

impl CommandOperation for DeleteKey {
    fn operation_name(&self) -> &'static str {
        Self::OPERATION
    }
}

impl Command for DeleteKey {
    fn subject(&self) -> Subject {
        subject(&self.key_id)
    }

    fn preconditions(&self) -> Vec<Precondition> {
        let mut preconditions = vec![Precondition::on_state_read()];
        preconditions.extend(
            self.read_at
                .map(|revision| Precondition::on_event_id(subject(&self.key_id), revision)),
        );
        preconditions
    }
}

/// Deletes a key that is recorded.
#[must_use]
pub fn delete_key() -> KeyDecider<DeleteKey> {
    Decider::new(|_: DeleteKey, key: Key| async move {
        if key.status != Status::Recorded {
            return Err(NotFound);
        }
        Ok(vec![KeyEvent::Deleted(KeyDeleted {})])
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::values::{StackitKmsSettings, StackitRegion};
    use architecturekit::testing::given;
    use architecturekit::ExecuteError;
    use identity_kit::jose::JwsAlgorithm;
    use identity_kit::keys::KeyId;
    use serde_json::json;

    /// An ES256 key in the in-memory provider.
    pub(crate) fn reference() -> KeyReference {
        KeyReference {
            provider_type: KeyProviderType::InMemory,
            settings: None,
            provider_key_id: KeyId::new("issuer"),
            label: Some("issuer".to_string()),
            algorithm: JwsAlgorithm::ES256,
            public_key: serde_json::from_value(json!({
                "kty": "EC",
                "crv": "P-256",
                "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
                "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"
            }))
            .unwrap(),
        }
    }

    const PROJECT: &str = "4a1d2f6e-0f33-4c55-9b56-6f8e8a2b1c3d";
    const KEY_RING: &str = "9c0e7b52-5d2a-4f0e-8a51-3b6d1e2f4a7c";
    const STACKIT_KEY: &str = "0b6a7f8e-3f4c-4d2a-9b1e-5c8d7e6f5a4b";
    const AWS_KEY: &str = "arn:aws:kms:eu-central-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab";

    fn stackit_in(project_id: &str, key_ring_id: &str, service_account_email: &str) -> KeyProviderSettings {
        KeyProviderSettings::StackitKms(StackitKmsSettings {
            project_id: project_id.to_string(),
            region: StackitRegion::Eu01,
            key_ring_id: key_ring_id.to_string(),
            service_account_email: service_account_email.to_string(),
        })
    }

    fn stackit(key_ring_id: &str, service_account_email: &str) -> KeyProviderSettings {
        stackit_in(PROJECT, key_ring_id, service_account_email)
    }

    /// The IDs of keys recorded once stay theirs: one fixed ID per provider type. A change of how IDs are derived
    /// fails here, and needs a new [`KEY_ID_NAMESPACE`].
    #[test]
    fn a_key_id_is_fixed_per_provider_type() {
        assert_eq!(
            key_id(KeyProviderType::InMemory, None, "issuer").as_str(),
            "fd13c56d-f563-8e51-8be1-12769a97dae6"
        );
        assert_eq!(
            key_id(KeyProviderType::AwsKmsAmbient, None, AWS_KEY).as_str(),
            "cddcfb68-e6f8-8ef4-bbac-3c294b13e3f5"
        );
        assert_eq!(
            key_id(
                KeyProviderType::StackitKms,
                Some(&stackit(KEY_RING, "unicore-kms@sa.stackit.cloud")),
                STACKIT_KEY
            )
            .as_str(),
            "84497a7f-2286-8144-b27a-243f8a391613"
        );
    }

    #[test]
    fn a_key_id_is_a_uuid_of_where_the_key_is() {
        let id = key_id(KeyProviderType::AwsKmsAmbient, None, "arn:aws:kms:eu-central-1:1:key/a");

        assert_eq!(
            id,
            key_id(KeyProviderType::AwsKmsAmbient, None, "arn:aws:kms:eu-central-1:1:key/a")
        );
        assert_eq!(uuid::Uuid::parse_str(id.as_str()).unwrap().get_version_num(), 8);
        assert_ne!(
            id,
            key_id(KeyProviderType::AwsKmsAmbient, None, "arn:aws:kms:eu-central-1:1:key/b")
        );
        assert_ne!(
            id,
            key_id(KeyProviderType::InMemory, None, "arn:aws:kms:eu-central-1:1:key/a")
        );
    }

    #[test]
    fn a_key_id_names_the_key_ring_but_not_the_account_signed_in_as() {
        let in_ring =
            |ring: &str, account: &str| key_id(KeyProviderType::StackitKms, Some(&stackit(ring, account)), STACKIT_KEY);

        assert_eq!(
            in_ring(KEY_RING, "a@sa.stackit.cloud"),
            in_ring(KEY_RING, "b@sa.stackit.cloud")
        );
        assert_ne!(
            in_ring(KEY_RING, "a@sa.stackit.cloud"),
            in_ring("1d2c3b4a-0f33-4c55-9b56-6f8e8a2b1c3d", "a@sa.stackit.cloud")
        );
    }

    /// A project or key ring given in another form of the same UUID is the same location.
    #[test]
    fn a_key_id_takes_a_stackit_location_in_any_form_of_its_uuids() {
        let at = |project: &str, ring: &str| {
            key_id(
                KeyProviderType::StackitKms,
                Some(&stackit_in(project, ring, "unicore-kms@sa.stackit.cloud")),
                STACKIT_KEY,
            )
        };

        let expected = at(PROJECT, KEY_RING);
        assert_eq!(at(&PROJECT.to_uppercase(), &KEY_RING.to_uppercase()), expected);
        assert_eq!(at(&PROJECT.replace('-', ""), &format!("{{{KEY_RING}}}")), expected);
        assert_eq!(at(&format!(" {PROJECT} "), KEY_RING), expected);
    }

    /// Parts are hashed with their lengths, so that moving a character from one part to the next is another key.
    #[test]
    fn a_key_id_tells_its_parts_apart() {
        assert_ne!(
            key_id(
                KeyProviderType::StackitKms,
                Some(&stackit_in("project", "ring", "a@sa.stackit.cloud")),
                "key"
            ),
            key_id(
                KeyProviderType::StackitKms,
                Some(&stackit_in("project", "rin", "a@sa.stackit.cloud")),
                "gkey"
            )
        );
    }

    #[tokio::test]
    async fn refuses_a_key_too_large_for_an_event() {
        let command = CreateKey {
            key_id: Id::new("key-1").unwrap(),
            reference: KeyReference {
                label: Some("a".repeat(64 * 1024)),
                ..reference()
            },
            providers_read_at: None,
        };
        given(
            &create_key(EventSize::new("https://unicore.test")),
            Vec::<KeyEvent>::new(),
        )
        .when(command)
        .await
        .then_failed_matching(|error| matches!(error, ExecuteError::Decider(TooLarge)));
    }

    #[test]
    fn a_record_requires_the_providers_as_read() {
        let command = AdoptKey {
            key_id: Id::new("key-1").unwrap(),
            reference: reference(),
            providers_read_at: Some(Revision::from(3)),
        };

        let preconditions = command.preconditions();

        assert_eq!(preconditions.len(), 2);
        assert!(preconditions[0].is_on_state_read());
        assert!(preconditions[1].database().is_some());
    }
}
