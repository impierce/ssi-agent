//! The profile of the organisation: one per instance, subject `/identity/profile`. Every command declares "state as
//! read", so two changes at the same time end with one conflict. The profile is created once, and changed only once
//! created; a runtime change of a provisioned profile is refused.

use crate::error::ProfileError::{self, AlreadyCreated, ConfigurationConflict, NotFound, TooLarge};
use crate::schemas::event;
use crate::subjects::PROFILE;
use agent_shared::config::Logo;
use architecturekit::{Command, Decider, Events, Precondition, State, Subject};
use eventsourcingdb::EventSize;
use serde::{Deserialize, Serialize};
use shared_kernel::authorization::CommandOperation;

// Who set the profile last: the configuration of a provisioned display, the default configuration, a caller at
// runtime, or nobody yet. Not a doc comment, which the OpenAPI documents would publish as the description of `Source`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default, PartialEq, Eq, utoipa::ToSchema)]
pub enum Source {
    Provisioned,
    Default,
    Runtime,
    #[default]
    None,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ProfileCreated {
    pub profile_id: String,
    pub display_name: Option<String>,
    pub description: Option<String>,
    pub logo: Option<Logo>,
    pub country: Option<String>,
    pub source: Source,
}
event!(ProfileCreated, "com.impierce.unicore.identity.profile.created");

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DisplayNameUpdated {
    pub display_name: String,
    pub source: Source,
}
event!(
    DisplayNameUpdated,
    "com.impierce.unicore.identity.profile.display-name-updated"
);

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DescriptionUpdated {
    pub description: Option<String>,
    pub source: Source,
}
event!(
    DescriptionUpdated,
    "com.impierce.unicore.identity.profile.description-updated"
);

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LogoUpdated {
    pub logo: Option<Logo>,
    pub source: Source,
}
event!(LogoUpdated, "com.impierce.unicore.identity.profile.logo-updated");

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CountryUpdated {
    pub country: Option<String>,
    pub source: Source,
}
event!(CountryUpdated, "com.impierce.unicore.identity.profile.country-updated");

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SourceUpdated {
    pub source: Source,
}
event!(SourceUpdated, "com.impierce.unicore.identity.profile.source-updated");

#[derive(Clone, Debug, PartialEq, Events)]
pub enum ProfileEvent {
    Created(ProfileCreated),
    DisplayNameUpdated(DisplayNameUpdated),
    DescriptionUpdated(DescriptionUpdated),
    LogoUpdated(LogoUpdated),
    CountryUpdated(CountryUpdated),
    SourceUpdated(SourceUpdated),
}

/// The profile as its events say. The decisions read whether it was created and its source; the fields are those
/// the start of the application compares with the configuration.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Profile {
    pub created: bool,
    pub profile_id: String,
    pub display_name: Option<String>,
    pub description: Option<String>,
    pub logo: Option<Logo>,
    pub country: Option<String>,
    pub source: Source,
}

impl Profile {
    /// Changes the profile by `event`, as its state and as the read model do.
    pub fn apply(&mut self, event: &ProfileEvent) {
        match event.clone() {
            ProfileEvent::Created(created) => {
                self.created = true;
                self.profile_id = created.profile_id;
                self.display_name = created.display_name;
                self.description = created.description;
                self.logo = created.logo;
                self.country = created.country;
                self.source = created.source;
            }
            ProfileEvent::DisplayNameUpdated(updated) => {
                self.display_name = Some(updated.display_name);
                self.source = updated.source;
            }
            ProfileEvent::DescriptionUpdated(updated) => {
                self.description = updated.description;
                self.source = updated.source;
            }
            ProfileEvent::LogoUpdated(updated) => {
                self.logo = updated.logo;
                self.source = updated.source;
            }
            ProfileEvent::CountryUpdated(updated) => {
                self.country = updated.country;
                self.source = updated.source;
            }
            ProfileEvent::SourceUpdated(updated) => self.source = updated.source,
        }
    }
}

impl State for Profile {
    type Event = ProfileEvent;

    fn evolve(mut self, event: &ProfileEvent) -> Self {
        self.apply(event);
        self
    }
}

/// The type of the deciders of the profile.
pub type ProfileDecider<C> = Decider<C, Profile, ProfileError>;

/// Implements the traits of a command of the profile: its operation name, as the context before authorized and logged
/// it, its subject, and "state as read".
macro_rules! profile_command {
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
                PROFILE.clone()
            }

            fn preconditions(&self) -> Vec<Precondition> {
                vec![Precondition::on_state_read()]
            }
        }
    };
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateProfile {
    pub profile_id: String,
    pub display_name: Option<String>,
    pub description: Option<String>,
    pub logo: Option<Logo>,
    pub country: Option<String>,
    pub source: Source,
}
profile_command!(CreateProfile, "identity.profile.create");

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateDisplayName {
    pub display_name: String,
    pub source: Source,
}
profile_command!(UpdateDisplayName, "identity.profile.display_name.update");

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateDescription {
    pub description: Option<String>,
    pub source: Source,
}
profile_command!(UpdateDescription, "identity.profile.description.update");

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateLogo {
    pub logo: Option<Logo>,
    pub source: Source,
}
profile_command!(UpdateLogo, "identity.profile.logo.update");

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateCountry {
    pub country: Option<String>,
    pub source: Source,
}
profile_command!(UpdateCountry, "identity.profile.country.update");

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateSource {
    pub source: Source,
}
profile_command!(UpdateSource, "identity.profile.source.update");

/// The events, or [`ProfileError::TooLarge`] if one would not fit into the database.
fn fitting(size: &EventSize, events: Vec<ProfileEvent>) -> Result<Vec<ProfileEvent>, ProfileError> {
    if size.all_fit(&PROFILE, &events) {
        Ok(events)
    } else {
        Err(TooLarge)
    }
}

/// Whether a change from `source` is refused for `profile`: a runtime change of a provisioned profile.
fn runtime_change_of_provisioned(profile: &Profile, source: Source) -> bool {
    source == Source::Runtime && profile.source == Source::Provisioned
}

/// Creates the profile once. A runtime creation over a provisioned profile is refused as a conflict with the
/// configuration first, as the context before refuses it.
#[must_use]
pub fn create_profile(size: EventSize) -> ProfileDecider<CreateProfile> {
    Decider::new(move |command: CreateProfile, profile: Profile| {
        let size = size.clone();
        async move {
            if runtime_change_of_provisioned(&profile, command.source) {
                return Err(ConfigurationConflict);
            }
            if profile.created {
                return Err(AlreadyCreated);
            }
            let CreateProfile {
                profile_id,
                display_name,
                description,
                logo,
                country,
                source,
            } = command;
            fitting(
                &size,
                vec![ProfileEvent::Created(ProfileCreated {
                    profile_id,
                    display_name,
                    description,
                    logo,
                    country,
                    source,
                })],
            )
        }
    })
}

/// A decider of an update of a created profile whose runtime change of a provisioned profile is refused: `source`
/// tells the command's source, `event` its event.
fn update<C>(size: EventSize, source: fn(&C) -> Source, event: fn(C) -> ProfileEvent) -> ProfileDecider<C>
where
    C: Command + Send + Sync + 'static,
{
    Decider::new(move |command: C, profile: Profile| {
        let size = size.clone();
        async move {
            if !profile.created {
                return Err(NotFound);
            }
            if runtime_change_of_provisioned(&profile, source(&command)) {
                return Err(ConfigurationConflict);
            }
            fitting(&size, vec![event(command)])
        }
    })
}

#[must_use]
pub fn update_display_name(size: EventSize) -> ProfileDecider<UpdateDisplayName> {
    update(
        size,
        |command| command.source,
        |UpdateDisplayName { display_name, source }| {
            ProfileEvent::DisplayNameUpdated(DisplayNameUpdated { display_name, source })
        },
    )
}

#[must_use]
pub fn update_description(size: EventSize) -> ProfileDecider<UpdateDescription> {
    update(
        size,
        |command| command.source,
        |UpdateDescription { description, source }| {
            ProfileEvent::DescriptionUpdated(DescriptionUpdated { description, source })
        },
    )
}

#[must_use]
pub fn update_logo(size: EventSize) -> ProfileDecider<UpdateLogo> {
    update(
        size,
        |command| command.source,
        |UpdateLogo { logo, source }| ProfileEvent::LogoUpdated(LogoUpdated { logo, source }),
    )
}

#[must_use]
pub fn update_country(size: EventSize) -> ProfileDecider<UpdateCountry> {
    update(
        size,
        |command| command.source,
        |UpdateCountry { country, source }| ProfileEvent::CountryUpdated(CountryUpdated { country, source }),
    )
}

/// Sets the source of a created profile, whatever its source.
#[must_use]
pub fn update_source(size: EventSize) -> ProfileDecider<UpdateSource> {
    Decider::new(move |UpdateSource { source }: UpdateSource, profile: Profile| {
        let size = size.clone();
        async move {
            if !profile.created {
                return Err(NotFound);
            }
            fitting(&size, vec![ProfileEvent::SourceUpdated(SourceUpdated { source })])
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use architecturekit::testing::given;
    use architecturekit::ExecuteError;

    #[tokio::test]
    async fn refuses_a_logo_too_large_for_an_event() {
        let created = ProfileEvent::Created(ProfileCreated {
            profile_id: crate::PROFILE_ID.to_string(),
            display_name: None,
            description: None,
            logo: None,
            country: None,
            source: Source::Default,
        });
        let logo = Logo {
            uri: Some(
                format!("data:image/png;base64,{}", "A".repeat(64 * 1024))
                    .parse()
                    .unwrap(),
            ),
            alt_text: None,
        };
        given(&update_logo(EventSize::new("https://unicore.test")), vec![created])
            .when(UpdateLogo {
                logo: Some(logo),
                source: Source::Runtime,
            })
            .await
            .then_failed_matching(|error| matches!(error, ExecuteError::Decider(TooLarge)));
    }
}
