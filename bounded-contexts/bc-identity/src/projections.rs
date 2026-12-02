//! The read models of the identity context (`model/identity/read-models.esdm.yaml`), in memory, rebuilt from the first
//! event on every start. Each projection reads the subjects of one aggregate.

use crate::profile::{Profile, ProfileEvent};
use crate::subjects::PROFILE;
use crate::PROFILE_ID;
use architecturekit::{Envelope, InMemoryView, Projection, Revision, ViewError};

/// An item of `profiles`: the profile under its ID, with every field of its events.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ProfileItem {
    pub id: String,
    pub profile: Profile,
}

/// `profiles`: the one profile, under `PROFILE-001`. An update before a creation, which this context does not write,
/// makes a profile with the updated field.
#[derive(Debug)]
pub struct Profiles {
    pub(crate) view: InMemoryView<String, ProfileItem>,
}

impl Default for Profiles {
    fn default() -> Self {
        Self {
            view: InMemoryView::new(|item: &ProfileItem| item.id.clone()),
        }
    }
}

impl Projection for Profiles {
    type Event = ProfileEvent;
    type Error = ViewError;

    async fn apply(&self, event: Envelope<ProfileEvent>) -> Result<(), ViewError> {
        if event.subject != *PROFILE {
            return Ok(());
        }
        self.view.upsert(PROFILE_ID, &event, |item| {
            item.id = PROFILE_ID.to_string();
            item.profile.apply(&event.data);
        })?;
        Ok(())
    }

    fn seen(&self, event_id: Revision) {
        self.view.seen(event_id);
    }
}
