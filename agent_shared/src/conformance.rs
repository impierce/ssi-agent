//! Runs scenarios of the ESDM model under `model/` against aggregates on `cqrs-es`, for the conformance tests of the
//! bounded contexts that are built on it.

use cqrs_es::{test::TestFramework, Aggregate, DomainEvent as _};
use model_conformance::model::Names;
use model_conformance::scenario::{error_variant, from_tagged, untag};
use model_conformance::{Message, Model, Outcome, ScenarioAdapter};
use serde::{de::DeserializeOwned, Serialize};
use serde_json::Value;
use std::fmt::Debug;

/// Runs scenarios against an aggregate with the `cqrs-es` test framework. Events are read from and written as their
/// externally tagged serialization, `{"Variant": data}`, or `"Variant"` for a unit variant, whose data are `{}`;
/// commands, which deserialize untagged, are built by `command`, by variant. A refused command writes no event.
pub struct CqrsAdapter<A: Aggregate> {
    names: Names,
    services: A::Services,
    command: fn(&str, Value) -> Result<A::Command, String>,
}

impl<A: Aggregate> CqrsAdapter<A> {
    /// # Panics
    ///
    /// If the model has no names for `aggregate` of `bounded_context`.
    pub fn new(
        model: &Model,
        bounded_context: &str,
        aggregate: &str,
        services: A::Services,
        command: fn(&str, Value) -> Result<A::Command, String>,
    ) -> Self {
        Self {
            names: model.names(bounded_context, aggregate).unwrap(),
            services,
            command,
        }
    }
}

impl<A> ScenarioAdapter for CqrsAdapter<A>
where
    A: Aggregate,
    A::Event: Serialize + DeserializeOwned,
    A::Error: Debug,
    A::Services: Clone,
{
    async fn run(&self, given: Vec<Message>, when: Message) -> Result<Outcome, String> {
        let given = given
            .into_iter()
            .map(|event| {
                let variant = self.names.event_variant(&event.name).map_err(|error| error.0)?;
                from_tagged(variant, event.data)
                    .map_err(|error| format!("event `{}` does not deserialize as `{variant}`: {error}", event.name))
            })
            .collect::<Result<Vec<A::Event>, String>>()?;
        let variant = self.names.command_variant(&when.name).map_err(|error| error.0)?;
        let command = (self.command)(variant, when.data)
            .map_err(|error| format!("command `{}` does not deserialize as `{variant}`: {error}", when.name))?;

        let result = TestFramework::<A>::with(self.services.clone())
            .given(given)
            .when_async(command)
            .await
            .inspect_result();

        match result {
            Ok(events) => events
                .into_iter()
                .map(|event| {
                    let event_type = event.event_type();
                    let (variant, data) = untag(serde_json::to_value(&event).map_err(|error| error.to_string())?)?;
                    if variant != event_type {
                        return Err(format!(
                            "event `{variant}` is persisted with the `event_type` `{event_type}`"
                        ));
                    }
                    let name = self.names.event_name(&variant).map_err(|error| error.0)?;
                    Ok(Message {
                        name: name.to_string(),
                        data,
                    })
                })
                .collect::<Result<_, _>>()
                .map(Outcome::Events),
            Err(error) => Ok(Outcome::Rejected {
                error: error_variant(&error),
            }),
        }
    }
}

/// `data` deserialized as `T`, with the error as text.
///
/// # Errors
///
/// If `data` does not deserialize as `T`.
pub fn from_data<T: DeserializeOwned>(data: Value) -> Result<T, String> {
    serde_json::from_value(data).map_err(|error| error.to_string())
}
