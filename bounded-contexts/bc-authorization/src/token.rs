//! The record of an access token the token endpoint issued: whom and what it is for and until when. The token itself,
//! a signed JWT, is not recorded. Subject `/authorization/access-token/{segment}`, the segment derived from the token's
//! ID, its `jti`. A token is issued once.

use crate::error::AccessTokenError::{self, AlreadyIssued, TooLarge};
use crate::schemas::event;
use crate::subjects::{self, Aggregate};
use architecturekit::{Command, Decider, Events, Precondition, State, Subject};
use eventsourcingdb::EventSize;
use serde::{Deserialize, Serialize};
use shared_kernel::authorization::CommandOperation;

/// An access token was issued.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TokenIssued {
    pub access_token_id: String,
    pub user_id: String,
    pub client_id: String,
    pub scopes: Option<String>,
    /// Unix time in seconds.
    pub issued_at: u64,
    pub access_token_expires_at: u64,
    pub refresh_token_expires_at: Option<u64>,
    pub issuer_state: Option<String>,
}
event!(TokenIssued, "com.impierce.unicore.authorization.access-token.issued");

#[derive(Clone, Debug, PartialEq, Events)]
pub enum TokenEvent {
    Issued(TokenIssued),
}

/// A token as its events say: whether it is issued.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Token {
    pub issued: bool,
}

impl State for Token {
    type Event = TokenEvent;

    fn evolve(mut self, _: &TokenEvent) -> Self {
        self.issued = true;
        self
    }
}

/// The subject of the token `access_token_id`.
#[must_use]
pub fn subject(access_token_id: &str) -> Subject {
    subjects::of(Aggregate::AccessToken, access_token_id)
}

/// Records an access token, issued at `issued_at`.
#[derive(Clone, Debug)]
pub struct IssueToken {
    pub access_token_id: String,
    pub user_id: String,
    pub client_id: String,
    pub scopes: Option<String>,
    /// Seconds from `issued_at`.
    pub access_token_expires_in: u64,
    /// Seconds from `issued_at`.
    pub refresh_token_expires_in: Option<u64>,
    pub issuer_state: Option<String>,
    /// The time of the command, Unix seconds.
    pub issued_at: u64,
}

impl IssueToken {
    /// The operation name of the command, for authorization and the log, as published before.
    pub const OPERATION: &'static str = "authorization.access_tokens.issue";

    /// The event the command records.
    #[must_use]
    pub fn issued(&self) -> TokenIssued {
        TokenIssued {
            access_token_id: self.access_token_id.clone(),
            user_id: self.user_id.clone(),
            client_id: self.client_id.clone(),
            scopes: self.scopes.clone(),
            issued_at: self.issued_at,
            access_token_expires_at: self.issued_at + self.access_token_expires_in,
            refresh_token_expires_at: self
                .refresh_token_expires_in
                .map(|expires_in| self.issued_at + expires_in),
            issuer_state: self.issuer_state.clone(),
        }
    }
}

impl CommandOperation for IssueToken {
    fn operation_name(&self) -> &'static str {
        Self::OPERATION
    }
}

impl Command for IssueToken {
    fn subject(&self) -> Subject {
        subject(&self.access_token_id)
    }

    fn preconditions(&self) -> Vec<Precondition> {
        vec![Precondition::on_state_read()]
    }
}

/// The type of the deciders of a token.
pub type TokenDecider<C> = Decider<C, Token, AccessTokenError>;

/// Records a token that is not issued yet. Issuing checks nothing else.
#[must_use]
pub fn issue_token(size: EventSize) -> TokenDecider<IssueToken> {
    Decider::new(move |command: IssueToken, token: Token| {
        let size = size.clone();
        async move {
            if token.issued {
                return Err(AlreadyIssued);
            }
            let events = vec![TokenEvent::Issued(command.issued())];
            if size.all_fit(&subject(&command.access_token_id), &events) {
                Ok(events)
            } else {
                Err(TooLarge)
            }
        }
    })
}
