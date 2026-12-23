//! The key providers the instance is connected to, all in one aggregate on the subject `/key-management/key-providers`,
//! so that "one provider per type" and "unique names" are decided against every provider in the same write.
//!
//! Whether development providers may be used is the instance's profile, given to the deciders when they are built,
//! not state. Every command declares "state as read", so that two additions at the same time end with one conflict.

use crate::error::KeyProviderError::{
    self, AlreadyAdded, DevelopmentOnly, MissingName, MissingSettings, NameTaken, NotFound, TooLarge, WrongSettings,
};
use crate::schemas::event;
use crate::subjects::KEY_PROVIDERS;
use crate::values::{is_visible, KeyProviderSettings, KeyProviderType};
use architecturekit::{Command, Decider, Events, Precondition, State, Subject};
use eventsourcingdb::EventSize;
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use shared_kernel::authorization::CommandOperation;

/// The ID under which the authorization of the commands of the list of providers is asked, as before the move to
/// `EventSourcingDB`.
pub const AGGREGATE_ID: &str = "key_providers";

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct KeyProviderAdded {
    pub provider_type: KeyProviderType,
    /// Trimmed.
    pub name: String,
    /// `None` for a provider type without settings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<KeyProviderSettings>,
}
event!(
    KeyProviderAdded,
    "com.impierce.unicore.key-management.key-providers.added"
);

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct KeyProviderRemoved {
    pub provider_type: KeyProviderType,
}
event!(
    KeyProviderRemoved,
    "com.impierce.unicore.key-management.key-providers.removed"
);

#[derive(Clone, Debug, PartialEq, Events)]
pub enum KeyProvidersEvent {
    Added(KeyProviderAdded),
    Removed(KeyProviderRemoved),
}

/// A provider as added: its name and its settings.
#[derive(Clone, Debug, PartialEq)]
pub struct AddedProvider {
    pub name: String,
    pub settings: Option<KeyProviderSettings>,
}

/// Every added provider, by type, in the order they were added. A development provider added under the `development`
/// profile stays here under any other profile, where the decisions treat it as hidden.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct KeyProviders {
    pub providers: IndexMap<KeyProviderType, AddedProvider>,
}

impl KeyProviders {
    /// The providers that may be used under the profile, by type, in the order they were added.
    pub fn visible(
        &self,
        development_providers_allowed: bool,
    ) -> impl Iterator<Item = (&KeyProviderType, &AddedProvider)> {
        self.providers
            .iter()
            .filter(move |(provider_type, _)| is_visible(**provider_type, development_providers_allowed))
    }

    /// The provider of `provider_type`, if it is added and may be used under the profile.
    #[must_use]
    pub fn visible_provider(
        &self,
        provider_type: KeyProviderType,
        development_providers_allowed: bool,
    ) -> Option<&AddedProvider> {
        self.providers
            .get(&provider_type)
            .filter(|_| is_visible(provider_type, development_providers_allowed))
    }
}

impl State for KeyProviders {
    type Event = KeyProvidersEvent;

    fn evolve(mut self, event: &KeyProvidersEvent) -> Self {
        match event {
            KeyProvidersEvent::Added(added) => {
                self.providers.insert(
                    added.provider_type,
                    AddedProvider {
                        name: added.name.clone(),
                        settings: added.settings.clone(),
                    },
                );
            }
            KeyProvidersEvent::Removed(removed) => {
                self.providers.shift_remove(&removed.provider_type);
            }
        }
        self
    }
}

/// The type of the deciders of the list of key providers.
pub type KeyProvidersDecider<C> = Decider<C, KeyProviders, KeyProviderError>;

/// The form in which a provider name is stored.
#[must_use]
pub fn normalize_name(name: &str) -> String {
    name.trim().to_string()
}

/// Implements the command traits of a command of the list of providers, which declares "state as read".
macro_rules! key_providers_command {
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
                KEY_PROVIDERS.clone()
            }

            fn preconditions(&self) -> Vec<Precondition> {
                vec![Precondition::on_state_read()]
            }
        }
    };
}

/// Connects the instance to a key provider of a type, under a name.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddKeyProvider {
    pub provider_type: KeyProviderType,
    pub name: String,
    /// Required for, and only taken by, the provider types that need settings.
    #[serde(default)]
    pub settings: Option<KeyProviderSettings>,
}
key_providers_command!(AddKeyProvider, "kms.key_providers.add");

/// The checks run in a fixed order: development only, one per type, name present, name unique, settings, size.
#[must_use]
pub fn add_key_provider(size: EventSize, development_providers_allowed: bool) -> KeyProvidersDecider<AddKeyProvider> {
    Decider::new(move |command: AddKeyProvider, providers: KeyProviders| {
        let size = size.clone();
        async move {
            let AddKeyProvider {
                provider_type,
                name,
                settings,
            } = command;
            if !is_visible(provider_type, development_providers_allowed) {
                return Err(DevelopmentOnly(provider_type));
            }
            if providers.providers.contains_key(&provider_type) {
                return Err(AlreadyAdded(provider_type));
            }
            let name = normalize_name(&name);
            if name.is_empty() {
                return Err(MissingName);
            }
            // A hidden provider's name is free, as nothing shows it. Its type cannot be added meanwhile.
            if providers
                .visible(development_providers_allowed)
                .any(|(_, existing)| existing.name == name)
            {
                return Err(NameTaken(name));
            }
            match &settings {
                None if provider_type.needs_settings() => return Err(MissingSettings(provider_type)),
                Some(settings) if settings.provider_type() != provider_type => {
                    return Err(WrongSettings(provider_type));
                }
                _ => {}
            }

            let events = vec![KeyProvidersEvent::Added(KeyProviderAdded {
                provider_type,
                name,
                settings,
            })];
            if !size.all_fit(&KEY_PROVIDERS, &events) {
                return Err(TooLarge);
            }
            Ok(events)
        }
    })
}

/// Disconnects the instance from the key provider of a type.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoveKeyProvider {
    pub provider_type: KeyProviderType,
}
key_providers_command!(RemoveKeyProvider, "kms.key_providers.remove");

/// Removes a provider that is added and visible under the profile.
#[must_use]
pub fn remove_key_provider(development_providers_allowed: bool) -> KeyProvidersDecider<RemoveKeyProvider> {
    Decider::new(move |command: RemoveKeyProvider, providers: KeyProviders| async move {
        let provider_type = command.provider_type;
        if providers
            .visible_provider(provider_type, development_providers_allowed)
            .is_none()
        {
            return Err(NotFound(provider_type));
        }
        Ok(vec![KeyProvidersEvent::Removed(KeyProviderRemoved { provider_type })])
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use architecturekit::testing::given;
    use architecturekit::ExecuteError;

    #[tokio::test]
    async fn refuses_a_provider_too_large_for_an_event() {
        let command = AddKeyProvider {
            provider_type: KeyProviderType::AwsKmsAmbient,
            name: "a".repeat(64 * 1024),
            settings: None,
        };
        given(
            &add_key_provider(EventSize::new("https://unicore.test"), false),
            Vec::<KeyProvidersEvent>::new(),
        )
        .when(command)
        .await
        .then_failed_matching(|error| matches!(error, ExecuteError::Decider(TooLarge)));
    }
}
