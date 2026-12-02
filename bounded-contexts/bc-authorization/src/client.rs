//! An OAuth 2.0 client registered with the authorization server. Subject `/authorization/client/{segment}`, the segment
//! derived from the client ID. A client is registered once; registering checks nothing else.

use crate::error::ClientError::{self, AlreadyRegistered, TooLarge};
use crate::schemas::event;
use crate::subjects::{self, Aggregate};
use crate::values::ClientRegistration;
use architecturekit::{Command, Decider, Events, Precondition, State, Subject};
use eventsourcingdb::EventSize;
use serde::{Deserialize, Serialize};
use shared_kernel::authorization::CommandOperation;

/// A client was registered with the data of the command.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ClientRegistered(pub ClientRegistration);
event!(ClientRegistered, "com.impierce.unicore.authorization.client.registered");

#[derive(Clone, Debug, PartialEq, Events)]
pub enum ClientEvent {
    Registered(ClientRegistered),
}

/// A client as its events say: its registration, once registered.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Client {
    pub registration: Option<ClientRegistration>,
}

impl State for Client {
    type Event = ClientEvent;

    fn evolve(mut self, event: &ClientEvent) -> Self {
        let ClientEvent::Registered(ClientRegistered(registration)) = event;
        self.registration = Some(registration.clone());
        self
    }
}

/// The subject of the client `client_id`.
#[must_use]
pub fn subject(client_id: &str) -> Subject {
    subjects::of(Aggregate::Client, client_id)
}

/// Registers a client.
#[derive(Clone, Debug)]
pub struct RegisterClient {
    pub registration: ClientRegistration,
}

impl RegisterClient {
    /// The operation name of the command, for authorization and the log, as published before.
    pub const OPERATION: &'static str = "authorization.clients.register";
}

impl CommandOperation for RegisterClient {
    fn operation_name(&self) -> &'static str {
        Self::OPERATION
    }
}

impl Command for RegisterClient {
    fn subject(&self) -> Subject {
        subject(&self.registration.client_id)
    }

    fn preconditions(&self) -> Vec<Precondition> {
        vec![Precondition::on_state_read()]
    }
}

/// The type of the deciders of a client.
pub type ClientDecider<C> = Decider<C, Client, ClientError>;

/// Registers a client that is not registered yet. Nothing of the registration is checked (the TODO below marks the
/// missing validation).
#[must_use]
pub fn register_client(size: EventSize) -> ClientDecider<RegisterClient> {
    Decider::new(move |command: RegisterClient, client: Client| {
        let size = size.clone();
        async move {
            if client.registration.is_some() {
                return Err(AlreadyRegistered);
            }
            // TODO: Validate the command parameters here.
            let events = vec![ClientEvent::Registered(ClientRegistered(command.registration.clone()))];
            if size.all_fit(&subject(&command.registration.client_id), &events) {
                Ok(events)
            } else {
                Err(TooLarge)
            }
        }
    })
}
