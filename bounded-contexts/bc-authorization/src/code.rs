//! An authorization code, from its creation after consent or a verified `OpenID4VP` presentation to its redemption at
//! the token endpoint. Subject `/authorization/authorization-code/{segment}`, the segment derived from the code.
//!
//! A code is created once, and only a code that was created is redeemed. Every command declares "state as read", so
//! that of two redemptions at the same time one fails with a conflict.

use crate::error::AuthorizationCodeError::{
    self, AlreadyCreated, ExpiredAuthorizationCodeError, InvalidClientIdError, InvalidCodeVerifierError,
    InvalidRedirectUriError, MissingCodeVerifierError, NotFound, RedeemedAuthorizationCodeError, TooLarge,
};
use crate::schemas::event;
use crate::subjects::{self, Aggregate};
use crate::values::Clock;
use architecturekit::{Command, Decider, Events, Precondition, State, Subject};
use eventsourcingdb::EventSize;
use oid4vci::authorization_request::CodeChallengeMethod;
use oid4vci::pkce;
use serde::{Deserialize, Serialize};
use shared_kernel::authorization::CommandOperation;
use std::sync::Arc;
use url::Url;

/// An authorization code was created.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CodeCreated {
    /// The code.
    pub authorization_code_id: String,
    pub client_id: String,
    pub redirect_uri: Option<Url>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<CodeChallengeMethod>,
    pub issuer_state: Option<String>,
    /// Unix time in seconds.
    pub expires_at: i64,
}
event!(
    CodeCreated,
    "com.impierce.unicore.authorization.authorization-code.created"
);

/// The authorization code was redeemed. `redeemed` is always `true`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CodeRedeemed {
    pub authorization_code_id: String,
    pub redeemed: bool,
}
event!(
    CodeRedeemed,
    "com.impierce.unicore.authorization.authorization-code.redeemed"
);

#[derive(Clone, Debug, PartialEq, Events)]
pub enum CodeEvent {
    Created(CodeCreated),
    Redeemed(CodeRedeemed),
}

/// A code as its events say: its record, once created, and whether it is redeemed.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Code {
    pub record: Option<CodeCreated>,
    pub is_redeemed: bool,
}

impl State for Code {
    type Event = CodeEvent;

    fn evolve(mut self, event: &CodeEvent) -> Self {
        match event {
            CodeEvent::Created(created) => self.record = Some(created.clone()),
            CodeEvent::Redeemed(redeemed) => self.is_redeemed = redeemed.redeemed,
        }
        self
    }
}

/// The subject of the code `code`.
#[must_use]
pub fn subject(code: &str) -> Subject {
    subjects::of(Aggregate::AuthorizationCode, code)
}

/// Creates an authorization code.
#[derive(Clone, Debug)]
pub struct CreateCode {
    pub authorization_code_id: String,
    pub client_id: String,
    pub redirect_uri: Option<Url>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<CodeChallengeMethod>,
    pub issuer_state: Option<String>,
    /// Seconds from `now`.
    pub expires_in: i64,
    /// The time of the command, Unix seconds.
    pub now: i64,
}

/// Redeems the authorization code `code` for the client, redirect URI and code verifier of a token request. The
/// decider reads the time.
#[derive(Clone, Debug)]
pub struct RedeemCode {
    pub code: String,
    pub client_id: String,
    pub redirect_uri: Option<Url>,
    pub code_verifier: Option<String>,
}

impl CreateCode {
    /// The operation name of the command, for authorization and the log, as published before.
    pub const OPERATION: &'static str = "authorization.authorization_codes.create";
}

impl RedeemCode {
    /// The operation name of the command, for authorization and the log, as published before.
    pub const OPERATION: &'static str = "authorization.authorization_codes.redeem";
}

impl CommandOperation for CreateCode {
    fn operation_name(&self) -> &'static str {
        Self::OPERATION
    }
}

impl CommandOperation for RedeemCode {
    fn operation_name(&self) -> &'static str {
        Self::OPERATION
    }
}

impl Command for CreateCode {
    fn subject(&self) -> Subject {
        subject(&self.authorization_code_id)
    }

    fn preconditions(&self) -> Vec<Precondition> {
        vec![Precondition::on_state_read()]
    }
}

impl Command for RedeemCode {
    fn subject(&self) -> Subject {
        subject(&self.code)
    }

    fn preconditions(&self) -> Vec<Precondition> {
        vec![Precondition::on_state_read()]
    }
}

/// The type of the deciders of a code.
pub type CodeDecider<C> = Decider<C, Code, AuthorizationCodeError>;

/// Creates a code that does not exist yet, expiring `expires_in` seconds after the time of the command.
#[must_use]
pub fn create_code(size: EventSize) -> CodeDecider<CreateCode> {
    Decider::new(move |command: CreateCode, code: Code| {
        let size = size.clone();
        async move {
            if code.record.is_some() {
                return Err(AlreadyCreated);
            }
            let events = vec![CodeEvent::Created(CodeCreated {
                authorization_code_id: command.authorization_code_id.clone(),
                client_id: command.client_id,
                redirect_uri: command.redirect_uri,
                code_challenge: command.code_challenge,
                code_challenge_method: command.code_challenge_method,
                issuer_state: command.issuer_state,
                expires_at: command.now + command.expires_in,
            })];
            if size.all_fit(&subject(&command.authorization_code_id), &events) {
                Ok(events)
            } else {
                Err(TooLarge)
            }
        }
    })
}

/// Redeems a created code, checking in this order: not redeemed, not expired by `clock`, the client ID, the redirect
/// URI, a code verifier if the code has a challenge, and the verifier against the challenge. The verifier is compared
/// by its `S256` challenge, whatever the code challenge method; a code without challenge takes any verifier or none.
#[must_use]
pub fn redeem_code(size: EventSize, clock: Clock) -> CodeDecider<RedeemCode> {
    Decider::new(move |command: RedeemCode, code: Code| {
        let size = size.clone();
        let clock = Arc::clone(&clock);
        async move {
            let Some(record) = &code.record else {
                return Err(NotFound);
            };
            if code.is_redeemed {
                return Err(RedeemedAuthorizationCodeError);
            }
            if clock() > record.expires_at {
                return Err(ExpiredAuthorizationCodeError);
            }
            if record.client_id != command.client_id {
                return Err(InvalidClientIdError);
            }
            if record.redirect_uri != command.redirect_uri {
                return Err(InvalidRedirectUriError);
            }
            if let Some(code_challenge) = &record.code_challenge {
                let code_verifier = command.code_verifier.ok_or(MissingCodeVerifierError)?;
                if pkce::code_challenge(code_verifier.as_bytes()) != *code_challenge {
                    return Err(InvalidCodeVerifierError);
                }
            }
            let events = vec![CodeEvent::Redeemed(CodeRedeemed {
                authorization_code_id: record.authorization_code_id.clone(),
                redeemed: true,
            })];
            if size.all_fit(&subject(&command.code), &events) {
                Ok(events)
            } else {
                Err(TooLarge)
            }
        }
    })
}
