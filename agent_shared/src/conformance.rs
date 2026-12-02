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
/// externally tagged serialization, `{"Variant": data}`, or `"Variant"` for a unit variant, whose data are `{}`, unless
/// [`CqrsAdapter::internally_tagged`] says otherwise; commands are built by `command`, by variant. A refused command
/// writes no event and is matched by the variant of its error, which [`CqrsAdapter::with_error_variant`] can choose.
/// Each scenario runs with services of its own, made by `services`.
pub struct CqrsAdapter<A: Aggregate> {
    names: Names,
    services: Box<dyn Fn() -> A::Services>,
    command: fn(&str, Value) -> Result<A::Command, String>,
    tagging: Tagging,
    error_variant: Option<fn(&A::Error) -> String>,
}

/// How the events of an aggregate are tagged in their serialization.
enum Tagging {
    /// `{"Variant": data}`, or `"Variant"` for a unit variant.
    External,
    /// The data with the member `field` holding the tag, which `tag` gives for a variant and `variant` turns back.
    Internal {
        field: &'static str,
        tag: fn(&str) -> String,
        variant: fn(&str) -> String,
    },
}

impl<A: Aggregate> CqrsAdapter<A> {
    /// Runs every scenario with a clone of `services`.
    ///
    /// # Panics
    ///
    /// If the model has no names for `aggregate` of `bounded_context`.
    pub fn new(
        model: &Model,
        bounded_context: &str,
        aggregate: &str,
        services: A::Services,
        command: fn(&str, Value) -> Result<A::Command, String>,
    ) -> Self
    where
        A::Services: Clone + 'static,
    {
        Self::with_services(model, bounded_context, aggregate, move || services.clone(), command)
    }

    /// Runs every scenario with services `services` makes, for services that cannot be cloned.
    ///
    /// # Panics
    ///
    /// If the model has no names for `aggregate` of `bounded_context`.
    pub fn with_services(
        model: &Model,
        bounded_context: &str,
        aggregate: &str,
        services: impl Fn() -> A::Services + 'static,
        command: fn(&str, Value) -> Result<A::Command, String>,
    ) -> Self {
        Self {
            names: model.names(bounded_context, aggregate).unwrap(),
            services: Box::new(services),
            command,
            tagging: Tagging::External,
            error_variant: None,
        }
    }

    /// Reads and writes events tagged internally, by the member `field` of their data, whose value `tag` gives for a
    /// variant and `variant` turns back into one, as `#[serde(tag = "...")]` serializes them. The tag must be the
    /// `event_type` the event is persisted with.
    #[must_use]
    pub fn internally_tagged(
        mut self,
        field: &'static str,
        tag: fn(&str) -> String,
        variant: fn(&str) -> String,
    ) -> Self {
        self.tagging = Tagging::Internal { field, tag, variant };
        self
    }

    /// Matches a refused command by the error variant `error_variant` names, written `Enum::Variant`, instead of the
    /// variant of the aggregate's error enum, for errors that wrap others.
    #[must_use]
    pub fn with_error_variant(mut self, error_variant: fn(&A::Error) -> String) -> Self {
        self.error_variant = Some(error_variant);
        self
    }

    /// The event `variant` with `data`, in the tagging of the aggregate's events.
    fn event_of(&self, variant: &str, data: Value) -> Result<A::Event, String>
    where
        A::Event: DeserializeOwned,
    {
        match &self.tagging {
            Tagging::External => from_tagged(variant, data),
            Tagging::Internal { field, tag, .. } => {
                let Value::Object(mut members) = data else {
                    return Err(format!("the data of `{variant}` are no object"));
                };
                members.insert((*field).to_string(), Value::String(tag(variant)));
                serde_json::from_value(Value::Object(members)).map_err(|error| error.to_string())
            }
        }
    }

    /// The variant, the data and the tag of a serialized event.
    fn untagged(&self, value: Value) -> Result<(String, Value, String), String> {
        match &self.tagging {
            Tagging::External => untag(value).map(|(variant, data)| (variant.clone(), data, variant)),
            Tagging::Internal { field, variant, .. } => {
                let Value::Object(mut members) = value else {
                    return Err(format!("not an internally tagged enum value: {value}"));
                };
                let Some(Value::String(tag)) = members.remove(*field) else {
                    return Err(format!("an event without the tag `{field}`"));
                };
                Ok((variant(&tag), Value::Object(members), tag))
            }
        }
    }
}

impl<A> ScenarioAdapter for CqrsAdapter<A>
where
    A: Aggregate,
    A::Event: Serialize + DeserializeOwned,
    A::Error: Debug,
{
    async fn run(&self, given: Vec<Message>, when: Message) -> Result<Outcome, String> {
        let given = given
            .into_iter()
            .map(|event| {
                let variant = self.names.event_variant(&event.name).map_err(|error| error.0)?;
                self.event_of(variant, event.data)
                    .map_err(|error| format!("event `{}` does not deserialize as `{variant}`: {error}", event.name))
            })
            .collect::<Result<Vec<A::Event>, String>>()?;
        let variant = self.names.command_variant(&when.name).map_err(|error| error.0)?;
        let command = (self.command)(variant, when.data)
            .map_err(|error| format!("command `{}` does not deserialize as `{variant}`: {error}", when.name))?;

        let result = TestFramework::<A>::with((self.services)())
            .given(given)
            .when_async(command)
            .await
            .inspect_result();

        match result {
            Ok(events) => events
                .into_iter()
                .map(|event| {
                    let event_type = event.event_type();
                    let (variant, data, tag) =
                        self.untagged(serde_json::to_value(&event).map_err(|error| error.to_string())?)?;
                    if tag != event_type {
                        return Err(format!(
                            "event `{variant}` is tagged `{tag}` but persisted with the `event_type` `{event_type}`"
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
                error: self
                    .error_variant
                    .map_or_else(|| error_variant(&error), |error_variant| error_variant(&error)),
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
