//! A Token Status List of 8192 entries of two bits, whose entries the instance gives the credentials it signs.
//! Subject `/issuance/status-list/{id}`, the UUID the index allocation takes from the ID source.
//!
//! A list is created once; an index is added only on a created list, below 8192, if it is not in use and fewer than 70%
//! of the entries are; an index is updated only if it is in use. Entries not in use get random values on every change,
//! from the randomness of the services. Every event carries the whole list, and `index-added` also every index in use,
//! so the state is read from the latest `index-added` on ([`State::from_latest`]). Every command declares "state as
//! read".

use crate::error::StatusListError::{
    self, AggregateNotFound, AlreadyCreated, FailedToSetIndex, IndexAlreadyUsed, IndexNotInUse, IndexOutOfRange,
    NoRoom, TooLarge,
};
use crate::schemas::event;
use crate::services::{Randomness, Services};
use crate::subjects::{self, StatusListId};
use agent_shared::config::{BITS_PER_STATUS, STATUS_LIST_BYTES_AMOUNT};
use architecturekit::{Command, Decider, Events, Precondition, State, Subject};
use eventsourcingdb::EventSize;
use identity_kit::status_list::{StatusList, StatusType};
use serde::{Deserialize, Serialize};
use shared_kernel::authorization::CommandOperation;
use std::collections::HashSet;

/// How many entries a status list holds: 8192.
pub const ENTRIES: usize = STATUS_LIST_BYTES_AMOUNT * 8 / BITS_PER_STATUS as usize;

/// How many entries of a list may be in use, 70% of them: 5734. The rest holds random values, which protect the
/// privacy of issuer and holder.
pub const LIMIT: usize = ENTRIES * 7 / 10;

/// A status list was created with every entry `VALID` and no index in use.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StatusListCreated {
    pub id: String,
    pub status_list: StatusList,
    pub used_indices: Vec<usize>,
}
event!(StatusListCreated, "com.impierce.unicore.issuance.status-list.created");

/// An index was taken into use with a status; every entry not in use got a random value again.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct IndexAdded {
    pub id: String,
    pub status_list: StatusList,
    /// Every index in use, in the order they were added, this one last.
    pub used_indices: Vec<usize>,
    pub index: usize,
    pub status: StatusType,
}
event!(IndexAdded, "com.impierce.unicore.issuance.status-list.index-added");

/// The status of an index in use was changed; every entry not in use got a random value again.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct IndexUpdated {
    pub id: String,
    pub status_list: StatusList,
    pub index: usize,
    pub status: StatusType,
}
event!(IndexUpdated, "com.impierce.unicore.issuance.status-list.index-updated");

#[derive(Clone, Debug, PartialEq, Events)]
pub enum StatusListEvent {
    Created(StatusListCreated),
    IndexAdded(IndexAdded),
    IndexUpdated(IndexUpdated),
}

/// A status list as its events say.
#[derive(Clone, Debug, PartialEq)]
pub struct StatusListState {
    /// The ID, once created.
    pub id: Option<String>,
    pub list: StatusList,
    pub used_indices: Vec<usize>,
}

impl Default for StatusListState {
    fn default() -> Self {
        Self {
            id: None,
            list: empty_list(),
            used_indices: vec![],
        }
    }
}

/// A list of [`ENTRIES`] entries, all `VALID`.
///
/// # Panics
///
/// Never: the bits per status of the configuration are 2.
#[must_use]
pub fn empty_list() -> StatusList {
    StatusList::from_bytes(BITS_PER_STATUS, vec![0; STATUS_LIST_BYTES_AMOUNT])
        .expect("`BITS_PER_STATUS` is 1, 2, 4 or 8")
}

impl State for StatusListState {
    type Event = StatusListEvent;

    fn evolve(mut self, event: &StatusListEvent) -> Self {
        match event {
            StatusListEvent::Created(created) => {
                self.id = Some(created.id.clone());
                self.list = created.status_list.clone();
                self.used_indices.clone_from(&created.used_indices);
            }
            StatusListEvent::IndexAdded(added) => {
                self.id = Some(added.id.clone());
                self.list = added.status_list.clone();
                self.used_indices.clone_from(&added.used_indices);
            }
            StatusListEvent::IndexUpdated(updated) => {
                self.id = Some(updated.id.clone());
                self.list = updated.status_list.clone();
            }
        }
        self
    }

    /// `index-added` carries the whole list and every index in use, so it sets the state completely, and a list
    /// takes up to 5734 of them.
    fn from_latest() -> Option<&'static str> {
        Some(<IndexAdded as architecturekit::Event>::EVENT_TYPE)
    }
}

impl StatusListState {
    /// Whether another index may be added: fewer than [`LIMIT`] are in use.
    #[must_use]
    pub fn has_room(&self) -> bool {
        self.used_indices.len() < LIMIT
    }

    /// An index not in use, drawn at random so that it says nothing about the order of issuance; `None` without room.
    #[must_use]
    pub fn unused_index(&self, randomness: &dyn Randomness) -> Option<usize> {
        if !self.has_room() {
            return None;
        }
        let used: HashSet<usize> = self.used_indices.iter().copied().collect();
        loop {
            let candidate = usize::try_from(randomness.below(ENTRIES as u64)).unwrap_or_default();
            if !used.contains(&candidate) {
                return Some(candidate);
            }
        }
    }
}

/// Creates a status list.
#[derive(Clone, Debug)]
pub struct CreateStatusList {
    pub id: StatusListId,
}

/// Takes an index into use with a status.
#[derive(Clone, Debug)]
pub struct AddIndex {
    pub id: StatusListId,
    pub index: usize,
    pub status: StatusType,
}

/// Sets the status of an index in use.
#[derive(Clone, Debug)]
pub struct UpdateIndex {
    pub id: StatusListId,
    pub index: usize,
    pub status: StatusType,
}

impl CreateStatusList {
    /// The operation name of the command, for authorization and the log, as published before.
    pub const OPERATION: &'static str = "issuance.status_lists.create";
}

impl AddIndex {
    /// The operation name of the command, for authorization and the log, as published before.
    pub const OPERATION: &'static str = "issuance.status_lists.indices.add";
}

impl UpdateIndex {
    /// The operation name of the command, for authorization and the log, as published before.
    pub const OPERATION: &'static str = "issuance.status_lists.indices.update";
}

macro_rules! command {
    ($command:ty) => {
        impl CommandOperation for $command {
            fn operation_name(&self) -> &'static str {
                Self::OPERATION
            }
        }

        impl Command for $command {
            fn subject(&self) -> Subject {
                subjects::status_list(&self.id)
            }

            fn preconditions(&self) -> Vec<Precondition> {
                vec![Precondition::on_state_read()]
            }
        }
    };
}

command!(CreateStatusList);
command!(AddIndex);
command!(UpdateIndex);

/// The type of the deciders of a status list.
pub type StatusListDecider<C> = Decider<C, StatusListState, StatusListError>;

fn fitting(
    size: &EventSize,
    id: &StatusListId,
    events: Vec<StatusListEvent>,
) -> Result<Vec<StatusListEvent>, StatusListError> {
    if size.all_fit(&subjects::status_list(id), &events) {
        Ok(events)
    } else {
        Err(TooLarge)
    }
}

/// Gives every entry of `list` that is not in `used_indices` a random value, `VALID` or `INVALID`.
fn fill_with_random_values(list: &mut StatusList, used_indices: &[usize], randomness: &dyn Randomness) {
    let used: HashSet<usize> = used_indices.iter().copied().collect();
    for index in (0..ENTRIES).filter(|index| !used.contains(index)) {
        // An index below `ENTRIES` and a status below 2 always fit.
        let _ = list.set(index as u64, StatusType(u8::from(randomness.below(2) == 1)));
    }
}

/// Creates a status list that was never created, with every entry `VALID`.
#[must_use]
pub fn create_status_list(size: EventSize, services: Services) -> StatusListDecider<CreateStatusList> {
    Decider::new(move |command: CreateStatusList, state: StatusListState| {
        let size = size.clone();
        let services = services.clone();
        async move {
            services.decision_point().await;
            if state.id.is_some() {
                return Err(AlreadyCreated);
            }
            let events = vec![StatusListEvent::Created(StatusListCreated {
                id: command.id.to_string(),
                status_list: empty_list(),
                used_indices: vec![],
            })];
            fitting(&size, &command.id, events)
        }
    })
}

/// Takes an index into use, checking in this order: the list was created, the index is below [`ENTRIES`], it is not in
/// use, fewer than [`LIMIT`] are, and the status fits two bits.
#[must_use]
pub fn add_index(size: EventSize, services: Services) -> StatusListDecider<AddIndex> {
    Decider::new(move |command: AddIndex, state: StatusListState| {
        let size = size.clone();
        let services = services.clone();
        async move {
            services.decision_point().await;
            let Some(id) = state.id.clone() else {
                return Err(AggregateNotFound);
            };
            let index = command.index;
            if index >= ENTRIES {
                return Err(IndexOutOfRange(index));
            }
            if state.used_indices.contains(&index) {
                return Err(IndexAlreadyUsed(index));
            }
            if !state.has_room() {
                return Err(NoRoom);
            }
            let mut status_list = state.list;
            status_list
                .set(index as u64, command.status)
                .map_err(|error| FailedToSetIndex(index, error.to_string()))?;
            let mut used_indices = state.used_indices;
            used_indices.push(index);
            fill_with_random_values(&mut status_list, &used_indices, services.randomness());
            let events = vec![StatusListEvent::IndexAdded(IndexAdded {
                id,
                status_list,
                used_indices,
                index,
                status: command.status,
            })];
            fitting(&size, &command.id, events)
        }
    })
}

/// Sets the status of an index, checking in this order: the list was created, the index is below [`ENTRIES`] and the
/// status fits two bits, and the index is in use.
#[must_use]
pub fn update_index(size: EventSize, services: Services) -> StatusListDecider<UpdateIndex> {
    Decider::new(move |command: UpdateIndex, state: StatusListState| {
        let size = size.clone();
        let services = services.clone();
        async move {
            services.decision_point().await;
            let Some(id) = state.id.clone() else {
                return Err(AggregateNotFound);
            };
            let index = command.index;
            let mut status_list = state.list;
            status_list
                .set(index as u64, command.status)
                .map_err(|error| FailedToSetIndex(index, error.to_string()))?;
            if !state.used_indices.contains(&index) {
                return Err(IndexNotInUse(index));
            }
            fill_with_random_values(&mut status_list, &state.used_indices, services.randomness());
            let events = vec![StatusListEvent::IndexUpdated(IndexUpdated {
                id,
                status_list,
                index,
                status: command.status,
            })];
            fitting(&size, &command.id, events)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::Mutex;

    /// Draws the given values, in their order.
    struct Drawn(Mutex<VecDeque<u64>>);

    impl Drawn {
        fn of<const N: usize>(values: [u64; N]) -> Self {
            Self(Mutex::new(values.into()))
        }
    }

    impl Randomness for Drawn {
        fn below(&self, bound: u64) -> u64 {
            let value = self.0.lock().unwrap().pop_front().expect("a value to draw");
            assert!(value < bound);
            value
        }

        fn fill(&self, _bytes: &mut [u8]) {
            unreachable!("an index draws numbers only")
        }
    }

    /// Ported from `an_unused_index_skips_the_used_ones` of `agent_issuance`: the index is drawn at random now, so the
    /// draws are given; a list with [`LIMIT`] indices in use has no room.
    #[test]
    fn an_unused_index_skips_the_used_ones() {
        let mut state = StatusListState::default();
        assert_eq!(state.unused_index(&Drawn::of([7])), Some(7));

        state.used_indices = vec![7, 8];
        assert_eq!(state.unused_index(&Drawn::of([7, 8, 9])), Some(9));

        state.used_indices = (0..LIMIT).collect();
        assert_eq!(state.unused_index(&Drawn::of([])), None);
    }
}
