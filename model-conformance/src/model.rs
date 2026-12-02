//! Reads the ESDM model under `model/`: the aggregates, commands, events, queries, read models and the features of
//! aggregates and read models, with the `unicore.*` annotations that link them to the code.

use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

/// The suffix of the files ESDM reads.
pub const FILE_SUFFIX: &str = ".esdm.yaml";

/// The annotation that names the Rust type of an aggregate, or the enum variant of a command or event.
pub const RUST_TYPE: &str = "unicore.rust-type";
/// The annotation that names the persisted `event_type` of an event.
pub const EVENT_TYPE: &str = "unicore.event-type";
/// The annotation that names `Aggregate::TYPE` of an aggregate.
pub const AGGREGATE_TYPE: &str = "unicore.aggregate-type";

/// A model that could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(pub String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

/// Where a document was read from: its file and its position in that file, counted from 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    pub file: PathBuf,
    pub document: usize,
}

impl fmt::Display for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}, document {}", self.file.display(), self.document)
    }
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Scope {
    pub domain: Option<String>,
    pub bounded_context: Option<String>,
    pub aggregate: Option<String>,
    pub read_model: Option<String>,
}

impl Scope {
    fn is(&self, bounded_context: &str, aggregate: &str) -> bool {
        self.bounded_context.as_deref() == Some(bounded_context) && self.aggregate.as_deref() == Some(aggregate)
    }
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct Metadata {
    #[serde(default)]
    pub annotations: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct Invariant {
    pub name: String,
    pub rule: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Aggregate {
    pub name: String,
    pub scope: Scope,
    pub invariants: Vec<Invariant>,
    pub metadata: Metadata,
    pub source: Source,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Command {
    pub name: String,
    pub scope: Scope,
    pub publishes: Vec<String>,
    /// The JSON Schema of its data, if the model gives one.
    pub data: Option<Value>,
    pub metadata: Metadata,
    pub source: Source,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Event {
    pub name: String,
    pub scope: Scope,
    /// The JSON Schema of its data, if the model gives one.
    pub data: Option<Value>,
    pub metadata: Metadata,
    pub source: Source,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Query {
    pub name: String,
    pub scope: Scope,
    /// The read model the query reads.
    pub read_model: String,
    /// The JSON Schema of its parameters, if the model gives one.
    pub parameters: Option<Value>,
    /// The JSON Schema of its result, if the model gives one.
    pub result: Option<Value>,
    pub source: Source,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ReadModel {
    pub name: String,
    pub scope: Scope,
    /// The JSON Schema of its content, if the model gives one.
    pub schema: Option<Value>,
    pub source: Source,
}

/// A feature of an aggregate. Features of read models are [`ReadModelFeature`]s; those of other consistency units
/// are not read.
#[derive(Debug, Clone, PartialEq)]
pub struct Feature {
    pub name: String,
    pub scope: Scope,
    pub scenarios: Vec<Scenario>,
    pub source: Source,
}

#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Scenario {
    pub name: String,
    pub description: Option<String>,
    #[serde(default)]
    pub given: Vec<EventData>,
    pub when: When,
    pub then: Then,
}

/// An event of a scenario, by its model name.
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct EventData {
    pub event: String,
    #[serde(default)]
    pub data: Value,
}

#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct When {
    pub command: String,
    #[serde(default)]
    pub data: Value,
    pub actor: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Then {
    Events(Vec<EventData>),
    Rejection { invariant: String },
}

impl<'de> Deserialize<'de> for Then {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Rejection {
            invariant: String,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            events: Option<Vec<EventData>>,
            rejection: Option<Rejection>,
        }
        match Raw::deserialize(deserializer)? {
            Raw {
                events: Some(events),
                rejection: None,
            } => Ok(Self::Events(events)),
            Raw {
                events: None,
                rejection: Some(Rejection { invariant }),
            } => Ok(Self::Rejection { invariant }),
            _ => Err(serde::de::Error::custom(
                "`then` holds exactly one of `events` and `rejection`",
            )),
        }
    }
}

/// A feature of a read model.
#[derive(Debug, Clone, PartialEq)]
pub struct ReadModelFeature {
    pub name: String,
    pub scope: Scope,
    pub scenarios: Vec<ReadModelScenario>,
    pub source: Source,
}

#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ReadModelScenario {
    pub name: String,
    pub description: Option<String>,
    #[serde(default)]
    pub given: Vec<ScopedEventData>,
    pub when: QueryWhen,
    pub then: ReadModelThen,
}

/// An event of a read-model scenario, by its bounded context, its aggregate if it has one, and its model name.
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ScopedEventData {
    pub bounded_context: String,
    pub aggregate: Option<String>,
    pub event: String,
    #[serde(default)]
    pub data: Value,
}

#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct QueryWhen {
    pub query: String,
    #[serde(default)]
    pub parameters: Value,
}

#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub enum ReadModelThen {
    /// The answer of the query.
    Result(Value),
    /// The content of the read model.
    ReadModel(Value),
}

/// The parts of the model the conformance tests read.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Model {
    pub aggregates: Vec<Aggregate>,
    pub commands: Vec<Command>,
    pub events: Vec<Event>,
    pub features: Vec<Feature>,
    pub queries: Vec<Query>,
    pub read_models: Vec<ReadModel>,
    pub read_model_features: Vec<ReadModelFeature>,
}

impl Model {
    /// The directory of the model of this repository, `model/` at its root.
    #[must_use]
    pub fn default_directory() -> PathBuf {
        let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("model");
        directory.canonicalize().unwrap_or(directory)
    }

    /// Reads the model of this repository.
    ///
    /// # Errors
    ///
    /// If a file cannot be read or a document does not have the shape the conformance tests expect.
    pub fn load() -> Result<Self, Error> {
        Self::load_from(&Self::default_directory())
    }

    /// Reads every `*.esdm.yaml` file under `directory`, but those in its `schemas` directory.
    ///
    /// # Errors
    ///
    /// If a file cannot be read or a document does not have the shape the conformance tests expect.
    pub fn load_from(directory: &Path) -> Result<Self, Error> {
        let mut files = Vec::new();
        collect_files(directory, &directory.join("schemas"), &mut files)?;
        files.sort();
        if files.is_empty() {
            return Err(Error(format!("no `*{FILE_SUFFIX}` file under {}", directory.display())));
        }
        let mut model = Self::default();
        for file in files {
            let text = std::fs::read_to_string(&file)
                .map_err(|error| Error(format!("cannot read {}: {error}", file.display())))?;
            model.add_file(&file, &text)?;
        }
        Ok(model)
    }

    /// Reads the documents of one multi-document YAML file into the model.
    ///
    /// # Errors
    ///
    /// If the text is not YAML or a document does not have the shape the conformance tests expect.
    pub fn add_file(&mut self, file: &Path, text: &str) -> Result<(), Error> {
        for (index, document) in serde_norway::Deserializer::from_str(text).enumerate() {
            let source = Source {
                file: file.to_path_buf(),
                document: index + 1,
            };
            let mut yaml = serde_norway::Value::deserialize(document)
                .map_err(|error| Error(format!("{source}: not YAML: {error}")))?;
            yaml.apply_merge()
                .map_err(|error| Error(format!("{source}: cannot merge keys: {error}")))?;
            if yaml.is_null() {
                continue;
            }
            let json = serde_json::to_value(&yaml)
                .map_err(|error| Error(format!("{source}: not representable as JSON: {error}")))?;
            self.add_document(&json, source)?;
        }
        Ok(())
    }

    fn add_document(&mut self, document: &Value, source: Source) -> Result<(), Error> {
        #[derive(Deserialize)]
        struct Header {
            kind: Option<String>,
            name: Option<String>,
            #[serde(default)]
            scope: Scope,
            #[serde(default)]
            metadata: Metadata,
        }
        #[derive(Deserialize)]
        struct AggregateBody {
            #[serde(default)]
            invariants: Vec<Invariant>,
        }
        #[derive(Deserialize)]
        struct CommandBody {
            #[serde(default)]
            publishes: Vec<String>,
            data: Option<Value>,
        }
        #[derive(Deserialize)]
        struct EventBody {
            data: Option<Value>,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct QueryBody {
            read_model: String,
            parameters: Option<Value>,
            result: Option<Value>,
        }

        let at = |error: serde_json::Error| Error(format!("{source}: {error}"));
        let header = Header::deserialize(document).map_err(at)?;
        let Some(kind) = header.kind else {
            return Err(Error(format!("{source}: no `kind`")));
        };
        if !matches!(
            kind.as_str(),
            "aggregate" | "command" | "event" | "feature" | "query" | "read-model"
        ) {
            return Ok(());
        }
        let name = header
            .name
            .ok_or_else(|| Error(format!("{source}: {kind} without `name`")))?;
        match kind.as_str() {
            "aggregate" => {
                let body = AggregateBody::deserialize(document).map_err(at)?;
                self.aggregates.push(Aggregate {
                    name,
                    scope: header.scope,
                    invariants: body.invariants,
                    metadata: header.metadata,
                    source,
                });
            }
            "command" => {
                let body = CommandBody::deserialize(document).map_err(at)?;
                self.commands.push(Command {
                    name,
                    scope: header.scope,
                    publishes: body.publishes,
                    data: body.data,
                    metadata: header.metadata,
                    source,
                });
            }
            "event" => {
                let body = EventBody::deserialize(document).map_err(at)?;
                self.events.push(Event {
                    name,
                    scope: header.scope,
                    data: body.data,
                    metadata: header.metadata,
                    source,
                });
            }
            "query" => {
                let body = QueryBody::deserialize(document).map_err(at)?;
                self.queries.push(Query {
                    name,
                    scope: header.scope,
                    read_model: body.read_model,
                    parameters: body.parameters,
                    result: body.result,
                    source,
                });
            }
            "read-model" => self.read_models.push(ReadModel {
                name,
                scope: header.scope,
                schema: document.get("schema").cloned(),
                source,
            }),
            _ => self.add_feature(document, name, header.scope, source)?,
        }
        Ok(())
    }

    /// Adds a feature of an aggregate or a read model. A feature of another consistency unit, such as a process
    /// manager or a dynamic consistency boundary, has other shapes of `when` and `then`, which no runner of this crate
    /// runs, so it is refused rather than skipped.
    fn add_feature(&mut self, document: &Value, name: String, scope: Scope, source: Source) -> Result<(), Error> {
        #[derive(Deserialize)]
        struct FeatureBody {
            #[serde(default)]
            scenarios: Vec<Scenario>,
        }
        #[derive(Deserialize)]
        struct ReadModelFeatureBody {
            #[serde(default)]
            scenarios: Vec<ReadModelScenario>,
        }

        let at = |error: serde_json::Error| Error(format!("{source}: feature `{name}`: {error}"));
        if scope.read_model.is_some() {
            let body = ReadModelFeatureBody::deserialize(document).map_err(at)?;
            self.read_model_features.push(ReadModelFeature {
                name,
                scope,
                scenarios: body.scenarios,
                source,
            });
        } else if scope.aggregate.is_some() {
            let body = FeatureBody::deserialize(document).map_err(at)?;
            self.features.push(Feature {
                name,
                scope,
                scenarios: body.scenarios,
                source,
            });
        } else {
            return Err(Error(format!(
                "{source}: feature `{name}` is scoped to neither an aggregate nor a read model, and no runner runs it"
            )));
        }
        Ok(())
    }

    /// The aggregate `name` of `bounded_context`.
    ///
    /// # Errors
    ///
    /// If the model has no such aggregate, or more than one.
    pub fn aggregate(&self, bounded_context: &str, name: &str) -> Result<&Aggregate, Error> {
        let mut found = self.aggregates.iter().filter(|aggregate| {
            aggregate.name == name && aggregate.scope.bounded_context.as_deref() == Some(bounded_context)
        });
        match (found.next(), found.next()) {
            (Some(aggregate), None) => Ok(aggregate),
            (None, _) => Err(Error(format!(
                "the model has no aggregate `{name}` in bounded context `{bounded_context}`"
            ))),
            (Some(first), Some(second)) => Err(Error(format!(
                "the model has two aggregates `{name}` in bounded context `{bounded_context}`: {} and {}",
                first.source, second.source
            ))),
        }
    }

    /// The aggregates of `bounded_context`.
    pub fn aggregates_of<'a>(&'a self, bounded_context: &'a str) -> impl Iterator<Item = &'a Aggregate> + 'a {
        self.aggregates
            .iter()
            .filter(move |aggregate| aggregate.scope.bounded_context.as_deref() == Some(bounded_context))
    }

    /// The commands of the aggregate `aggregate` of `bounded_context`.
    pub fn commands_of<'a>(
        &'a self,
        bounded_context: &'a str,
        aggregate: &'a str,
    ) -> impl Iterator<Item = &'a Command> + 'a {
        self.commands
            .iter()
            .filter(move |command| command.scope.is(bounded_context, aggregate))
    }

    /// The events of the aggregate `aggregate` of `bounded_context`.
    pub fn events_of<'a>(
        &'a self,
        bounded_context: &'a str,
        aggregate: &'a str,
    ) -> impl Iterator<Item = &'a Event> + 'a {
        self.events
            .iter()
            .filter(move |event| event.scope.is(bounded_context, aggregate))
    }

    /// The features of the aggregate `aggregate` of `bounded_context`.
    pub fn features_of<'a>(
        &'a self,
        bounded_context: &'a str,
        aggregate: &'a str,
    ) -> impl Iterator<Item = &'a Feature> + 'a {
        self.features
            .iter()
            .filter(move |feature| feature.scope.is(bounded_context, aggregate))
    }

    /// The features of the aggregates of `bounded_context`.
    pub fn features_in<'a>(&'a self, bounded_context: &'a str) -> impl Iterator<Item = &'a Feature> + 'a {
        self.features
            .iter()
            .filter(move |feature| feature.scope.bounded_context.as_deref() == Some(bounded_context))
    }

    /// The features of the read model `read_model` of `bounded_context`.
    pub fn read_model_features_of<'a>(
        &'a self,
        bounded_context: &'a str,
        read_model: &'a str,
    ) -> impl Iterator<Item = &'a ReadModelFeature> + 'a {
        self.read_model_features.iter().filter(move |feature| {
            feature.scope.bounded_context.as_deref() == Some(bounded_context)
                && feature.scope.read_model.as_deref() == Some(read_model)
        })
    }

    /// The read models of `bounded_context`.
    pub fn read_models_of<'a>(&'a self, bounded_context: &'a str) -> impl Iterator<Item = &'a ReadModel> + 'a {
        self.read_models
            .iter()
            .filter(move |read_model| read_model.scope.bounded_context.as_deref() == Some(bounded_context))
    }

    /// The queries of `bounded_context`.
    pub fn queries_of<'a>(&'a self, bounded_context: &'a str) -> impl Iterator<Item = &'a Query> + 'a {
        self.queries
            .iter()
            .filter(move |query| query.scope.bounded_context.as_deref() == Some(bounded_context))
    }

    /// The invariants of the aggregates of `bounded_context` that no scenario expects a rejection by, as
    /// `<aggregate>/<invariant>`.
    #[must_use]
    pub fn uncovered_invariants(&self, bounded_context: &str) -> Vec<String> {
        self.aggregates_of(bounded_context)
            .flat_map(|aggregate| {
                aggregate
                    .invariants
                    .iter()
                    .filter(|invariant| {
                        !self.features_of(bounded_context, &aggregate.name).any(|feature| {
                            feature.scenarios.iter().any(|scenario| {
                                matches!(&scenario.then, Then::Rejection { invariant: name } if *name == invariant.name)
                            })
                        })
                    })
                    .map(|invariant| format!("{}/{}", aggregate.name, invariant.name))
            })
            .collect()
    }

    /// Whether the model has a scenario named `name` in a feature of an aggregate or read model of `bounded_context`.
    #[must_use]
    pub fn has_scenario(&self, bounded_context: &str, name: &str) -> bool {
        let in_context = |scope: &Scope| scope.bounded_context.as_deref() == Some(bounded_context);
        self.features
            .iter()
            .filter(|feature| in_context(&feature.scope))
            .any(|feature| feature.scenarios.iter().any(|scenario| scenario.name == name))
            || self
                .read_model_features
                .iter()
                .filter(|feature| in_context(&feature.scope))
                .any(|feature| feature.scenarios.iter().any(|scenario| scenario.name == name))
    }

    /// The names that link the commands and events of an aggregate to the Rust enum variants they stand for.
    ///
    /// # Errors
    ///
    /// If a command or event has no `unicore.rust-type`, or two of them name the same variant.
    pub fn names(&self, bounded_context: &str, aggregate: &str) -> Result<Names, Error> {
        let mut names = Names::default();
        for command in self.commands_of(bounded_context, aggregate) {
            let variant = variant_of(&command.name, &command.metadata, &command.source)?;
            if let Some(other) = names.variants_by_command.insert(command.name.clone(), variant.clone()) {
                return Err(Error(format!(
                    "command `{}` is in the model twice, as `{other}` and `{variant}`",
                    command.name
                )));
            }
        }
        for event in self.events_of(bounded_context, aggregate) {
            let variant = variant_of(&event.name, &event.metadata, &event.source)?;
            if let Some(other) = names.events_by_variant.insert(variant.clone(), event.name.clone()) {
                return Err(Error(format!(
                    "events `{other}` and `{}` both stand for `{variant}`",
                    event.name
                )));
            }
            names.variants_by_event.insert(event.name.clone(), variant);
        }
        Ok(names)
    }
}

/// The last segment of the `unicore.rust-type` of a command or event: its enum variant.
fn variant_of(name: &str, metadata: &Metadata, source: &Source) -> Result<String, Error> {
    metadata
        .annotations
        .get(RUST_TYPE)
        .and_then(|rust_type| rust_type.rsplit("::").next())
        .map(str::to_string)
        .ok_or_else(|| Error(format!("{source}: `{name}` has no `{RUST_TYPE}` annotation")))
}

/// Maps model names to the Rust enum variants of one aggregate's commands and events, and back.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Names {
    variants_by_command: BTreeMap<String, String>,
    variants_by_event: BTreeMap<String, String>,
    events_by_variant: BTreeMap<String, String>,
}

impl Names {
    /// The enum variant of the command named `name` in the model.
    ///
    /// # Errors
    ///
    /// If the model has no such command.
    pub fn command_variant(&self, name: &str) -> Result<&str, Error> {
        self.variants_by_command
            .get(name)
            .map(String::as_str)
            .ok_or_else(|| Error(format!("the model has no command `{name}` for this aggregate")))
    }

    /// The enum variant of the event named `name` in the model.
    ///
    /// # Errors
    ///
    /// If the model has no such event.
    pub fn event_variant(&self, name: &str) -> Result<&str, Error> {
        self.variants_by_event
            .get(name)
            .map(String::as_str)
            .ok_or_else(|| Error(format!("the model has no event `{name}` for this aggregate")))
    }

    /// The model name of the event the enum variant `variant` stands for.
    ///
    /// # Errors
    ///
    /// If no event of the model stands for it.
    pub fn event_name(&self, variant: &str) -> Result<&str, Error> {
        self.events_by_variant.get(variant).map(String::as_str).ok_or_else(|| {
            Error(format!(
                "no event of the model stands for the event variant `{variant}`"
            ))
        })
    }
}

fn collect_files(directory: &Path, skipped: &Path, files: &mut Vec<PathBuf>) -> Result<(), Error> {
    let entries =
        std::fs::read_dir(directory).map_err(|error| Error(format!("cannot read {}: {error}", directory.display())))?;
    for entry in entries {
        let path = entry
            .map_err(|error| Error(format!("cannot read {}: {error}", directory.display())))?
            .path();
        if path.is_dir() {
            if path != skipped {
                collect_files(&path, skipped, files)?;
            }
        } else if path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.ends_with(FILE_SUFFIX))
        {
            files.push(path);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const AGGREGATE: &str = r"
apiVersion: schema.esdm.io/core/v1
kind: aggregate
name: lamp
scope: { domain: home, boundedContext: lighting }
invariants:
  - name: lamp-exists
    rule: A lamp is switched only once it exists (`LampError::MissingLamp`).
metadata:
  annotations:
    unicore.rust-type: lighting::lamp::Lamp
    unicore.aggregate-type: lamp
---
apiVersion: schema.esdm.io/core/v1
kind: command
name: switch-on
scope: { domain: home, boundedContext: lighting, aggregate: lamp }
publishes: [switched-on]
metadata:
  annotations:
    unicore.rust-type: lighting::lamp::LampCommand::SwitchOn
---
apiVersion: schema.esdm.io/core/v1
kind: event
name: switched-on
scope: { domain: home, boundedContext: lighting, aggregate: lamp }
metadata:
  annotations:
    unicore.rust-type: lighting::lamp::LampEvent::SwitchedOn
    unicore.event-type: SwitchedOn
---
apiVersion: schema.esdm.io/core/v1
kind: actor
name: resident
scope: { domain: home, boundedContext: lighting }
---
apiVersion: schema.esdm.io/core/v1
kind: read-model
name: lamps
scope: { domain: home, boundedContext: lighting }
---
apiVersion: schema.esdm.io/core/v1
kind: query
name: all-lamps
scope: { domain: home, boundedContext: lighting }
readModel: lamps
";

    const FEATURE: &str = r"
apiVersion: schema.esdm.io/given-when-then/v1
kind: feature
name: lamp
scope: { domain: home, boundedContext: lighting, aggregate: lamp }
scenarios:
  - name: switch-on
    given:
      - event: switched-on
        data: &on
          lamp_id: lamp-1
          brightness: null
    when:
      command: switch-on
      data: { lamp_id: lamp-1 }
    then:
      events:
        - event: switched-on
          data: *on
  - name: switch-on-missing
    when:
      command: switch-on
      actor: resident
      data: { lamp_id: lamp-1 }
    then:
      rejection:
        invariant: lamp-exists
---
apiVersion: schema.esdm.io/given-when-then/v1
kind: feature
name: lamp-list
scope: { domain: home, boundedContext: lighting, readModel: lamps }
scenarios:
  - name: lamps-switched-on
    given:
      - { boundedContext: lighting, aggregate: lamp, event: switched-on, data: { lamp_id: lamp-1 } }
    when: { query: all-lamps, parameters: {} }
    then:
      result: [{ id: lamp-1, on: true }]
";

    fn model() -> Model {
        let mut model = Model::default();
        model.add_file(Path::new("lamp.esdm.yaml"), AGGREGATE).unwrap();
        model.add_file(Path::new("feature.esdm.yaml"), FEATURE).unwrap();
        model
    }

    #[test]
    fn reads_the_kinds_it_needs_and_skips_the_others() {
        let model = model();

        assert_eq!(model.aggregates.len(), 1);
        assert_eq!(model.commands.len(), 1);
        assert_eq!(model.events.len(), 1);
        assert_eq!(model.features.len(), 1, "the read-model feature is read apart");
        assert_eq!(model.read_model_features.len(), 1);
        assert_eq!(model.read_models[0].name, "lamps");
        assert_eq!(model.queries[0].read_model, "lamps");

        let aggregate = model.aggregate("lighting", "lamp").unwrap();
        assert_eq!(aggregate.metadata.annotations[AGGREGATE_TYPE], "lamp");
        assert_eq!(aggregate.invariants[0].name, "lamp-exists");
        assert_eq!(
            aggregate.source,
            Source {
                file: "lamp.esdm.yaml".into(),
                document: 1
            }
        );
        assert_eq!(model.commands[0].publishes, ["switched-on"]);
        assert_eq!(model.events[0].source.document, 3);
    }

    #[test]
    fn refuses_a_feature_no_runner_runs() {
        let feature = "
apiVersion: schema.esdm.io/given-when-then/v1
kind: feature
name: fulfilment
scope:
  domain: shop
  boundedContext: orders
  processManager: fulfilment
scenarios: []
";
        let error = Model::default()
            .add_file(Path::new("fulfilment.esdm.yaml"), feature)
            .unwrap_err();
        assert!(error.0.contains("no runner runs it"), "{}", error.0);
    }

    #[test]
    fn finds_invariants_no_scenario_covers() {
        let mut model = model();
        assert!(model.uncovered_invariants("lighting").is_empty());
        model.aggregates[0].invariants.push(Invariant {
            name: "lamp-cool".to_string(),
            rule: "A lamp is cool.".to_string(),
        });
        assert_eq!(model.uncovered_invariants("lighting"), ["lamp/lamp-cool"]);
    }

    #[test]
    fn resolves_aliases_and_reads_scenarios() {
        let model = model();
        let feature = model.features_of("lighting", "lamp").next().unwrap();

        let [switch_on, missing] = feature.scenarios.as_slice() else {
            panic!("two scenarios");
        };
        let on = json!({ "lamp_id": "lamp-1", "brightness": null });
        assert_eq!(switch_on.given[0].data, on);
        assert_eq!(
            switch_on.then,
            Then::Events(vec![EventData {
                event: "switched-on".to_string(),
                data: on
            }])
        );
        assert!(missing.given.is_empty());
        assert_eq!(missing.when.actor.as_deref(), Some("resident"));
        assert_eq!(
            missing.then,
            Then::Rejection {
                invariant: "lamp-exists".to_string()
            }
        );
    }

    #[test]
    fn reads_read_model_scenarios() {
        let model = model();
        let feature = model.read_model_features_of("lighting", "lamps").next().unwrap();

        let [scenario] = feature.scenarios.as_slice() else {
            panic!("one scenario");
        };
        assert_eq!(
            scenario.given,
            [ScopedEventData {
                bounded_context: "lighting".to_string(),
                aggregate: Some("lamp".to_string()),
                event: "switched-on".to_string(),
                data: json!({ "lamp_id": "lamp-1" }),
            }]
        );
        assert_eq!(scenario.when.query, "all-lamps");
        assert_eq!(
            scenario.then,
            ReadModelThen::Result(json!([{ "id": "lamp-1", "on": true }]))
        );
        assert!(model.has_scenario("lighting", "lamps-switched-on"));
        assert!(model.has_scenario("lighting", "switch-on"));
        assert!(!model.has_scenario("lighting", "switch-off"));
        assert!(!model.has_scenario("kitchen", "switch-on"));
    }

    #[test]
    fn maps_names_to_variants_and_back() {
        let names = model().names("lighting", "lamp").unwrap();

        assert_eq!(names.command_variant("switch-on").unwrap(), "SwitchOn");
        assert_eq!(names.event_variant("switched-on").unwrap(), "SwitchedOn");
        assert_eq!(names.event_name("SwitchedOn").unwrap(), "switched-on");
        assert!(names.command_variant("switch-off").is_err());
        assert!(names.event_name("SwitchedOff").is_err());
    }

    #[test]
    fn refuses_a_then_with_both_events_and_rejection() {
        let mut model = Model::default();
        let error = model
            .add_file(
                Path::new("broken.esdm.yaml"),
                r"
kind: feature
name: lamp
scope: { domain: home, boundedContext: lighting, aggregate: lamp }
scenarios:
  - name: both
    when: { command: switch-on, data: {} }
    then:
      events: []
      rejection: { invariant: lamp-exists }
",
            )
            .unwrap_err();

        assert!(error.0.contains("broken.esdm.yaml, document 1"), "{error}");
        assert!(error.0.contains("exactly one of `events` and `rejection`"), "{error}");
    }

    #[test]
    fn names_a_missing_aggregate() {
        let error = model().aggregate("lighting", "switch").unwrap_err();

        assert_eq!(
            error.0,
            "the model has no aggregate `switch` in bounded context `lighting`"
        );
    }

    #[test]
    fn reads_the_model_of_this_repository_without_its_schemas() {
        let model = Model::load().unwrap();

        assert!(model.aggregate("holder", "received-offer").is_ok());
        let schemas = Model::default_directory().join("schemas");
        let sources = (model.aggregates.iter().map(|aggregate| &aggregate.source))
            .chain(model.commands.iter().map(|command| &command.source))
            .chain(model.events.iter().map(|event| &event.source))
            .chain(model.features.iter().map(|feature| &feature.source))
            .chain(model.read_model_features.iter().map(|feature| &feature.source));
        assert!(sources.into_iter().all(|source| !source.file.starts_with(&schemas)));
    }
}
