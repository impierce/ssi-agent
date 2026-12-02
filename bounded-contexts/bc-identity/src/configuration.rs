//! Process-local state other contexts read, which the identity context maintains: the copy of the profile in the
//! display of the global configuration, which issuance and verification read.
//!
//! `agent_identity` copies the profile after every `PATCH /v0/profile` and at start (`state::query_profile`). The
//! facade calls a [`ProfileObserver`] at the same points, with the profile as its events say; [`ConfigurationDisplay`]
//! copies it as `agent_identity` does. The application chooses the observer when it starts the context.

use crate::profile::Profile;
use agent_shared::config::{config, config_mut, Display};

/// Told the profile after each use case that may have changed it.
pub trait ProfileObserver: Send + Sync {
    fn profile_changed(&self, profile: &Profile);
}

/// Tells nobody, for the context on its own.
pub struct NoProfileObserver;

impl ProfileObserver for NoProfileObserver {
    fn profile_changed(&self, _profile: &Profile) {}
}

/// Copies display name, description and logo of the profile into the first display of the global configuration, as
/// `agent_identity::state::query_profile` does: a profile without display name clears the name of an existing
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::Source;

    /// The only test of this crate that changes the global configuration; it puts the display back.
    #[test]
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
