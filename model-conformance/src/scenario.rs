//! Layer 2: the scenarios of the features of an aggregate run against the code and end as their `then` says.
//!
//! An adapter runs one scenario against the code (see [`ScenarioAdapter`]); [`run_features`] runs every scenario of
//! an aggregate's features through it and compares the outcome with the scenario's `then`, or, for a scenario listed
//! as a [`KnownDifference`] of the code, with the documented outcome.
//!
//! # Placeholders
//!
//! A string value of a scenario written as `<...>` is a placeholder for a value only the test can produce, such as
//! a signed credential. The adapter supplies a [`Fixtures`] map for them. A [`Fixture::Value`] replaces the
//! placeholder wherever it occurs; a [`Fixture::Matcher`] checks the value the code produced, and is allowed only in
//! `then`, for values that differ between runs. A placeholder without a fixture fails the scenario, and so does
//! `<...>` within a longer string, and a fixture no scenario uses.
//!
//! # Comparing event data
//!
//! The data of a published event is its JSON serialization, as it is stored. It is compared with the data the
//! scenario expects exactly, in both directions:
//!
//! - every member of an object the scenario expects must be in the event, and every member of the event must be in
//!   the scenario;
//! - `null` and an absent member are different: a scenario expects `null` where the event serializes `null`, and
//!   leaves a member out where the event leaves it out. Fields of type `Option` of the event enums serialize `None` as
//!   `null`, while the protocol types nested in them (credential offers, token responses, credential configurations)
//!   skip `None` fields. The model says which, so a changed serialization is drift;
//! - arrays are compared element by element, in order, and numbers, strings and booleans by equality.
//!
//! A rejection matches when the invariant the scenario names, looked up on the aggregate in the model, names the
//! error variant the code returned in its rule text, in backticks: `` `OfferError::MissingCredentialOfferError` ``.

use crate::differences::{Deviation, KnownDifference};
use crate::model::{Command, Feature, Model, Scenario, Then};
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Debug};
use std::future::Future;

/// A command or event as the model names it, with its data.
#[derive(Debug, Clone, PartialEq)]
pub struct Message {
    pub name: String,
    pub data: Value,
}

/// How the code handled the command of a scenario.
#[derive(Debug, Clone, PartialEq)]
pub enum Outcome {
    /// The events published, in order.
    Events(Vec<Message>),
    /// The command was refused with this error variant, written `Enum::Variant` (see [`error_variant`]).
    Rejected { error: String },
}

/// Runs one scenario of an aggregate against the code.
pub trait ScenarioAdapter {
    /// Builds the aggregate from the `given` events, handles `when` and returns what the code did. Event and command
    /// names are those of the model. An `Err` is a failure of the scenario, e.g. data that does not deserialize into
    /// the Rust type.
    fn run(&self, given: Vec<Message>, when: Message) -> impl Future<Output = Result<Outcome, String>>;
}

/// Checks a value the code produced, explaining why it is not the one expected.
pub type Matcher = Box<dyn Fn(&Value) -> Result<(), String>>;

/// The value a placeholder stands for.
pub enum Fixture {
    Value(Value),
    Matcher(Matcher),
}

impl Debug for Fixture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Value(value) => f.debug_tuple("Value").field(value).finish(),
            Self::Matcher(_) => f.write_str("Matcher"),
        }
    }
}

/// The fixtures of placeholders, by placeholder, `<` and `>` included.
#[derive(Debug, Default)]
pub struct Fixtures(BTreeMap<String, Fixture>);

impl Fixtures {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// `placeholder` stands for `value`.
    ///
    /// # Panics
    ///
    /// If `placeholder` is not written `<...>` or already has a fixture.
    #[must_use]
    pub fn value(self, placeholder: &str, value: impl Into<Value>) -> Self {
        self.insert(placeholder, Fixture::Value(value.into()))
    }

    /// `placeholder` stands for a value of `then` that `matcher` accepts.
    ///
    /// # Panics
    ///
    /// If `placeholder` is not written `<...>` or already has a fixture.
    #[must_use]
    pub fn matcher(self, placeholder: &str, matcher: impl Fn(&Value) -> Result<(), String> + 'static) -> Self {
        self.insert(placeholder, Fixture::Matcher(Box::new(matcher)))
    }

    fn insert(mut self, placeholder: &str, fixture: Fixture) -> Self {
        assert!(
            as_placeholder(placeholder).is_some(),
            "a placeholder is written `<...>`, not `{placeholder}`"
        );
        assert!(
            self.0.insert(placeholder.to_string(), fixture).is_none(),
            "two fixtures for `{placeholder}`"
        );
        self
    }

    pub(crate) fn get(&self, placeholder: &str) -> Result<&Fixture, String> {
        self.0
            .get(placeholder)
            .ok_or_else(|| format!("no fixture for the placeholder `{placeholder}`"))
    }

    pub(crate) fn placeholders(&self) -> impl Iterator<Item = &str> {
        self.0.keys().map(String::as_str)
    }
}

/// The result of running the features of one aggregate or read model.
#[derive(Debug, Default)]
pub struct Report {
    pub bounded_context: String,
    /// The aggregate or read model, e.g. "aggregate `received-offer`".
    pub unit: String,
    /// The scenarios run, passed or not.
    pub ran: Vec<String>,
    /// The scenarios not run, each with the entry and the reason its known difference gives.
    pub skipped: Vec<(String, String)>,
    /// The scenarios run against a documented outcome instead of their `then`, each with its entry.
    pub deviated: Vec<(String, String)>,
    /// Each failure, prefixed with the scenario it belongs to, if any.
    pub failures: Vec<String>,
}

impl Report {
    pub(crate) fn new(bounded_context: &str, unit: String) -> Self {
        Self {
            bounded_context: bounded_context.to_string(),
            unit,
            ..Self::default()
        }
    }

    /// Panics with every failure.
    ///
    /// # Panics
    ///
    /// If a scenario failed, or the features could not be run as asked.
    pub fn assert_conforms(&self) {
        assert!(
            self.failures.is_empty(),
            "the code does not behave as the model of {} of `{}` says, or as its known differences say ({} of {} scenarios run, {} with a documented difference, {} not run):\n\n{}",
            self.unit,
            self.bounded_context,
            self.ran.len(),
            self.ran.len() + self.skipped.len(),
            self.deviated.len(),
            self.skipped.len(),
            self.failures.join("\n\n")
        );
    }

    /// Decides for `scenario` whether to run it, given its known difference: a known difference that cannot be
    /// expressed is recorded as skipped, and one without a reason fails.
    pub(crate) fn runs(&mut self, scenario: &str, difference: Option<&KnownDifference>) -> bool {
        match difference {
            Some(KnownDifference {
                entry,
                outcome: Deviation::NotExpressible(reason),
                ..
            }) => {
                if reason.trim().is_empty() {
                    self.failures
                        .push(format!("scenario `{scenario}` ({entry}): not run, without a reason"));
                }
                self.skipped.push((scenario.to_string(), format!("{entry}: {reason}")));
                false
            }
            Some(KnownDifference { entry, .. }) => {
                self.ran.push(scenario.to_string());
                self.deviated.push((scenario.to_string(), (*entry).to_string()));
                true
            }
            None => {
                self.ran.push(scenario.to_string());
                true
            }
        }
    }

    /// Fails for every known difference of `unit` whose scenario is not in `seen`, and for every fixture no
    /// scenario or known difference uses.
    pub(crate) fn finish(
        &mut self,
        unit: &str,
        differences: &[KnownDifference],
        seen: &BTreeSet<&str>,
        fixtures: &Fixtures,
        used: &BTreeSet<&str>,
    ) {
        for difference in differences.iter().filter(|difference| difference.unit == unit) {
            if !seen.contains(difference.scenario) {
                self.failures.push(format!(
                    "scenario `{}` is listed as a known difference ({}), but no feature of `{unit}` has it",
                    difference.scenario, difference.entry
                ));
            }
        }
        for placeholder in fixtures.placeholders() {
            if !used.contains(placeholder) {
                self.failures
                    .push(format!("the fixture `{placeholder}` is used by no scenario"));
            }
        }
    }
}

/// The known difference of `scenario` of `unit`, if there is one.
pub(crate) fn difference_of<'a>(
    differences: &'a [KnownDifference],
    unit: &str,
    scenario: &str,
) -> Option<&'a KnownDifference> {
    differences
        .iter()
        .find(|difference| difference.unit == unit && difference.scenario == scenario)
}

/// Collects the placeholders of the outcome of a known difference.
pub(crate) fn collect_deviation_placeholders<'a>(deviation: &'a Deviation, placeholders: &mut BTreeSet<&'a str>) {
    match deviation {
        Deviation::Events(events) => {
            for event in events {
                collect_value_placeholders(&event.data, placeholders);
            }
        }
        Deviation::Result(result) => collect_value_placeholders(result, placeholders),
        Deviation::Rejected(_) | Deviation::NotExpressible(_) => {}
    }
}

/// Runs every scenario of the features of `aggregate` of `bounded_context` through `adapter`. A scenario listed in
/// `differences` for `aggregate` is checked against its documented outcome instead of its `then`, and fails if the
/// code behaves as the model says; one whose difference cannot be expressed is not run.
///
/// Fails, besides failing scenarios, if the aggregate has no feature, a known difference names a scenario it does not
/// have, or a fixture is used by no scenario.
pub async fn run_features(
    model: &Model,
    bounded_context: &str,
    aggregate: &str,
    fixtures: &Fixtures,
    differences: &[KnownDifference],
    adapter: &impl ScenarioAdapter,
) -> Report {
    let mut report = Report::new(bounded_context, format!("aggregate `{aggregate}`"));
    let features: Vec<&Feature> = model.features_of(bounded_context, aggregate).collect();
    if features.is_empty() {
        report.failures.push(format!(
            "the model has no feature of aggregate `{aggregate}` of `{bounded_context}`"
        ));
    }

    let mut seen = BTreeSet::new();
    let mut used = BTreeSet::new();
    for feature in &features {
        for scenario in &feature.scenarios {
            if !seen.insert(scenario.name.as_str()) {
                report
                    .failures
                    .push(format!("scenario `{}`: the name is used twice", scenario.name));
            }
            collect_placeholders(scenario, &mut used);
            let difference = difference_of(differences, aggregate, &scenario.name);
            if let Some(difference) = difference {
                collect_deviation_placeholders(&difference.outcome, &mut used);
            }
            if !report.runs(&scenario.name, difference) {
                continue;
            }
            let problems = run_scenario(
                model,
                bounded_context,
                aggregate,
                scenario,
                difference,
                fixtures,
                adapter,
            )
            .await;
            if !problems.is_empty() {
                report.failures.push(format!(
                    "scenario `{}` ({}):\n  - {}",
                    scenario.name,
                    feature.source,
                    problems.join("\n  - ")
                ));
            }
        }
    }

    report.finish(aggregate, differences, &seen, fixtures, &used);
    report
}

async fn run_scenario(
    model: &Model,
    bounded_context: &str,
    aggregate: &str,
    scenario: &Scenario,
    difference: Option<&KnownDifference>,
    fixtures: &Fixtures,
    adapter: &impl ScenarioAdapter,
) -> Vec<String> {
    let mut problems = Vec::new();
    let known_events: BTreeSet<&str> = model
        .events_of(bounded_context, aggregate)
        .map(|event| event.name.as_str())
        .collect();
    let Some(command) = model
        .commands_of(bounded_context, aggregate)
        .find(|command| command.name == scenario.when.command)
    else {
        return vec![format!(
            "the model has no command `{}` for this aggregate",
            scenario.when.command
        )];
    };

    let mut given = Vec::new();
    for (index, event) in scenario.given.iter().enumerate() {
        if !known_events.contains(event.event.as_str()) {
            problems.push(format!("given[{index}]: the model has no event `{}`", event.event));
        }
        match substitute(&event.data, fixtures, &format!("given[{index}]")) {
            Ok(data) => given.push(Message {
                name: event.event.clone(),
                data,
            }),
            Err(problem) => problems.push(problem),
        }
    }
    let when = match substitute(&scenario.when.data, fixtures, "when") {
        Ok(data) => Message {
            name: scenario.when.command.clone(),
            data,
        },
        Err(problem) => {
            problems.push(problem);
            return problems;
        }
    };
    let documented = match difference.map(|difference| &difference.outcome) {
        Some(Deviation::Events(events)) => Some(Then::Events(events.clone())),
        Some(Deviation::Rejected(_)) | None => None,
        Some(Deviation::Result(_) | Deviation::NotExpressible(_)) => {
            return vec!["the known difference is no outcome of a command".to_string()]
        }
    };
    for (label, then) in [
        ("then", Some(&scenario.then)),
        ("known difference", documented.as_ref()),
    ] {
        if let Some(Then::Events(events)) = then {
            let mut placeholders = BTreeSet::new();
            for (index, event) in events.iter().enumerate() {
                if !known_events.contains(event.event.as_str()) {
                    problems.push(format!("{label}[{index}]: the model has no event `{}`", event.event));
                }
                collect_value_placeholders(&event.data, &mut placeholders);
            }
            for placeholder in placeholders {
                if let Err(problem) = fixtures.get(placeholder) {
                    problems.push(format!("{label}: {problem}"));
                }
            }
        }
    }
    if !problems.is_empty() {
        return problems;
    }

    let outcome = match adapter.run(given, when).await {
        Ok(outcome) => outcome,
        Err(problem) => return vec![format!("the adapter failed: {problem}")],
    };

    let check = |then: &Then, outcome: Outcome| {
        check_outcome(model, bounded_context, aggregate, then, command, outcome, fixtures)
    };
    let as_modelled = check(&scenario.then, outcome.clone());
    match difference {
        None => as_modelled,
        Some(difference) => check_difference(difference, documented.as_ref(), outcome, &as_modelled, check),
    }
}

/// Every way `outcome` differs from what `difference` documents, whose events are `documented`, given the problems
/// `as_modelled` of comparing it with the scenario's `then`, which must not be none.
fn check_difference(
    difference: &KnownDifference,
    documented: Option<&Then>,
    outcome: Outcome,
    as_modelled: &[String],
    check: impl Fn(&Then, Outcome) -> Vec<String>,
) -> Vec<String> {
    if as_modelled.is_empty() {
        return vec![format!(
            "listed as a known difference ({}), but the code behaves as the model says",
            difference.entry
        )];
    }
    let as_documented = match (&difference.outcome, documented) {
        (Deviation::Rejected(expected), _) => match outcome {
            Outcome::Rejected { error } if error == *expected => vec![],
            Outcome::Rejected { error } => vec![format!("refused with `{error}`, not with `{expected}`")],
            Outcome::Events(published) => {
                let names: Vec<&str> = published.iter().map(|event| event.name.as_str()).collect();
                vec![format!("published {names:?} instead of refusing with `{expected}`")]
            }
        },
        (_, Some(then)) => check(then, outcome),
        (_, None) => vec![],
    };
    as_documented
        .into_iter()
        .map(|problem| {
            format!(
                "the code does not show the outcome of its known difference ({}): {problem}",
                difference.entry
            )
        })
        .collect()
}

/// Every way `outcome` differs from `then`.
fn check_outcome(
    model: &Model,
    bounded_context: &str,
    aggregate: &str,
    then: &Then,
    command: &Command,
    outcome: Outcome,
    fixtures: &Fixtures,
) -> Vec<String> {
    let mut problems = Vec::new();
    if let Outcome::Events(published) = &outcome {
        for event in published {
            if !command.publishes.contains(&event.name) {
                problems.push(format!(
                    "the code published `{}`, which command `{}` does not publish in the model",
                    event.name, command.name
                ));
            }
        }
    }

    match (then, outcome) {
        (Then::Events(expected), Outcome::Events(published)) => {
            let expected_names: Vec<&str> = expected.iter().map(|event| event.event.as_str()).collect();
            let published_names: Vec<&str> = published.iter().map(|event| event.name.as_str()).collect();
            if expected_names == published_names {
                for (index, (expected, published)) in expected.iter().zip(&published).enumerate() {
                    compare(
                        &expected.data,
                        &published.data,
                        fixtures,
                        &format!("then[{index}] `{}`", expected.event),
                        &mut problems,
                    );
                }
            } else {
                problems.push(format!(
                    "expected the events {expected_names:?}, the code published {published_names:?}"
                ));
            }
        }
        (Then::Events(expected), Outcome::Rejected { error }) => {
            let expected_names: Vec<&str> = expected.iter().map(|event| event.event.as_str()).collect();
            problems.push(format!(
                "expected the events {expected_names:?}, the code refused the command with `{error}`"
            ));
        }
        (Then::Rejection { invariant }, outcome) => {
            let rule = model.aggregate(bounded_context, aggregate).ok().and_then(|aggregate| {
                aggregate
                    .invariants
                    .iter()
                    .find(|candidate| candidate.name == *invariant)
                    .map(|invariant| invariant.rule.as_str())
            });
            match (rule, outcome) {
                (None, _) => problems.push(format!("the aggregate has no invariant `{invariant}` in the model")),
                (Some(rule), Outcome::Rejected { error }) => {
                    if !rule.contains(&format!("`{error}`")) {
                        problems.push(format!(
                            "the code refused the command with `{error}`, which the rule of invariant `{invariant}` does not name: {rule}"
                        ));
                    }
                }
                (Some(_), Outcome::Events(published)) => {
                    let published_names: Vec<&str> = published.iter().map(|event| event.name.as_str()).collect();
                    problems.push(format!(
                        "expected a rejection by invariant `{invariant}`, the code published {published_names:?}"
                    ));
                }
            }
        }
    }
    problems
}

/// The placeholder `text` is, if it is one.
fn as_placeholder(text: &str) -> Option<&str> {
    (text.len() >= 2 && text.starts_with('<') && text.ends_with('>')).then_some(text)
}

/// Whether `text` holds `<...>` without being a placeholder.
fn has_embedded_placeholder(text: &str) -> bool {
    as_placeholder(text).is_none() && text.find('<').is_some_and(|start| text[start..].contains('>'))
}

fn collect_placeholders<'a>(scenario: &'a Scenario, placeholders: &mut BTreeSet<&'a str>) {
    for event in &scenario.given {
        collect_value_placeholders(&event.data, placeholders);
    }
    collect_value_placeholders(&scenario.when.data, placeholders);
    if let Then::Events(events) = &scenario.then {
        for event in events {
            collect_value_placeholders(&event.data, placeholders);
        }
    }
}

pub(crate) fn collect_value_placeholders<'a>(value: &'a Value, placeholders: &mut BTreeSet<&'a str>) {
    match value {
        Value::String(text) => {
            if let Some(placeholder) = as_placeholder(text) {
                placeholders.insert(placeholder);
            }
        }
        Value::Array(items) => items
            .iter()
            .for_each(|item| collect_value_placeholders(item, placeholders)),
        Value::Object(members) => members
            .values()
            .for_each(|member| collect_value_placeholders(member, placeholders)),
        _ => {}
    }
}

/// `value` with each placeholder replaced by its fixture value.
pub(crate) fn substitute(value: &Value, fixtures: &Fixtures, path: &str) -> Result<Value, String> {
    Ok(match value {
        Value::String(text) => {
            if let Some(placeholder) = as_placeholder(text) {
                match fixtures
                    .get(placeholder)
                    .map_err(|problem| format!("{path}: {problem}"))?
                {
                    Fixture::Value(value) => value.clone(),
                    Fixture::Matcher(_) => {
                        return Err(format!(
                            "{path}: the fixture of `{placeholder}` checks a result and cannot be used as input"
                        ))
                    }
                }
            } else if has_embedded_placeholder(text) {
                return Err(format!(
                    "{path}: `{text}` holds a placeholder within a longer string, which is not supported"
                ));
            } else {
                value.clone()
            }
        }
        Value::Array(items) => Value::Array(
            items
                .iter()
                .enumerate()
                .map(|(index, item)| substitute(item, fixtures, &format!("{path}/{index}")))
                .collect::<Result<_, _>>()?,
        ),
        Value::Object(members) => Value::Object(
            members
                .iter()
                .map(|(key, member)| {
                    if as_placeholder(key).is_some() || has_embedded_placeholder(key) {
                        return Err(format!("{path}: a placeholder as a key, `{key}`, is not supported"));
                    }
                    Ok((key.clone(), substitute(member, fixtures, &format!("{path}/{key}"))?))
                })
                .collect::<Result<Map<_, _>, String>>()?,
        ),
        _ => value.clone(),
    })
}

/// Adds to `problems` every difference between the data `expected` by the model and the data `actual` of the code.
pub(crate) fn compare(expected: &Value, actual: &Value, fixtures: &Fixtures, path: &str, problems: &mut Vec<String>) {
    match (expected, actual) {
        (Value::String(text), _) if as_placeholder(text).is_some() => match fixtures.get(text) {
            Ok(Fixture::Value(value)) => compare_literally(value, actual, path, problems),
            Ok(Fixture::Matcher(matcher)) => {
                if let Err(problem) = matcher(actual) {
                    problems.push(format!("{path}: not {text}: {problem}"));
                }
            }
            Err(problem) => problems.push(format!("{path}: {problem}")),
        },
        (Value::String(text), _) if has_embedded_placeholder(text) => problems.push(format!(
            "{path}: `{text}` holds a placeholder within a longer string, which is not supported"
        )),
        (Value::Object(expected), Value::Object(actual)) => {
            for (key, expected_member) in expected {
                match actual.get(key) {
                    Some(actual_member) => {
                        compare(
                            expected_member,
                            actual_member,
                            fixtures,
                            &format!("{path}/{key}"),
                            problems,
                        );
                    }
                    None => problems.push(format!(
                        "{path}/{key}: the model expects {expected_member}, the code leaves it out"
                    )),
                }
            }
            for (key, actual_member) in actual {
                if !expected.contains_key(key) {
                    problems.push(format!(
                        "{path}/{key}: the code has {actual_member}, the model leaves it out"
                    ));
                }
            }
        }
        (Value::Array(expected_items), Value::Array(actual_items)) if expected_items.len() == actual_items.len() => {
            for (index, (expected, actual)) in expected_items.iter().zip(actual_items).enumerate() {
                compare(expected, actual, fixtures, &format!("{path}/{index}"), problems);
            }
        }
        _ => {
            if expected != actual {
                problems.push(format!("{path}: the model expects {expected}, the code has {actual}"));
            }
        }
    }
}

/// [`compare`] for a fixture value, which holds no placeholders.
fn compare_literally(expected: &Value, actual: &Value, path: &str, problems: &mut Vec<String>) {
    compare(expected, actual, &Fixtures::new(), path, problems);
}

/// The variant of an error enum, written `Enum::Variant` as the rules of invariants name it: the last segment of
/// the type name and the variant read from the `Debug` output.
#[must_use]
pub fn error_variant<E: Debug>(error: &E) -> String {
    let type_name = std::any::type_name::<E>();
    let type_name = type_name.split('<').next().unwrap_or(type_name);
    let enum_name = type_name.rsplit("::").next().unwrap_or(type_name);
    let debug = format!("{error:?}");
    let variant: String = debug
        .chars()
        .take_while(|character| character.is_alphanumeric() || *character == '_')
        .collect();
    format!("{enum_name}::{variant}")
}

/// The variant and data of an externally tagged enum value, `{"Variant": data}`, or of a unit variant, which
/// serializes as its bare name, `"Variant"`, and whose data are `{}`.
///
/// # Errors
///
/// If `value` is neither an object with exactly one member nor a string.
pub fn untag(value: Value) -> Result<(String, Value), String> {
    match value {
        Value::Object(members) if members.len() == 1 => {
            members.into_iter().next().ok_or_else(|| "an empty object".to_string())
        }
        Value::String(variant) => Ok((variant, Value::Object(Map::new()))),
        other => Err(format!("not an externally tagged enum value: {other}")),
    }
}

/// The externally tagged enum value of `variant` with `data`, `{"Variant": data}`.
#[must_use]
pub fn tag(variant: &str, data: Value) -> Value {
    Value::Object(Map::from_iter([(variant.to_string(), data)]))
}

/// The value of an externally tagged enum of `variant` with `data`: `{"Variant": data}`, or, for empty `data` that
/// do not deserialize so, the unit variant `"Variant"`.
///
/// # Errors
///
/// If neither deserializes as `T`; the error is that of `{"Variant": data}`.
pub fn from_tagged<T: DeserializeOwned>(variant: &str, data: Value) -> Result<T, String> {
    let unit = data.as_object().is_some_and(Map::is_empty);
    serde_json::from_value(tag(variant, data)).or_else(|error| {
        if unit {
            serde_json::from_value(Value::String(variant.to_string())).map_err(|_| error.to_string())
        } else {
            Err(error.to_string())
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::path::Path;
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    const MODEL: &str = r"
kind: aggregate
name: lamp
scope: { domain: home, boundedContext: lighting }
invariants:
  - name: lamp-exists
    rule: A lamp is switched only once it exists (`LampError::MissingLamp`).
---
kind: command
name: switch-on
scope: { domain: home, boundedContext: lighting, aggregate: lamp }
publishes: [switched-on]
metadata: { annotations: { unicore.rust-type: lighting::LampCommand::SwitchOn } }
---
kind: event
name: installed
scope: { domain: home, boundedContext: lighting, aggregate: lamp }
metadata: { annotations: { unicore.rust-type: lighting::LampEvent::Installed } }
---
kind: event
name: switched-on
scope: { domain: home, boundedContext: lighting, aggregate: lamp }
metadata: { annotations: { unicore.rust-type: lighting::LampEvent::SwitchedOn } }
---
kind: feature
name: lamp
scope: { domain: home, boundedContext: lighting, aggregate: lamp }
scenarios:
  - name: switch-on
    given:
      - event: installed
        data: { lamp_id: lamp-1, serial: <serial number> }
    when:
      command: switch-on
      data: { lamp_id: lamp-1 }
    then:
      events:
        - event: switched-on
          data: { lamp_id: lamp-1, dimmed_to: null, switched_at: <time of switching> }
  - name: switch-on-missing
    when:
      command: switch-on
      data: { lamp_id: lamp-1 }
    then:
      rejection: { invariant: lamp-exists }
";

    /// A lamp: switching it on publishes `switched-on` with `data` if it was installed, else it is refused with
    /// `error`.
    struct Lamp {
        data: Value,
        error: &'static str,
    }

    impl Default for Lamp {
        fn default() -> Self {
            Self {
                data: json!({ "lamp_id": "lamp-1", "dimmed_to": null, "switched_at": 1700 }),
                error: "LampError::MissingLamp",
            }
        }
    }

    impl ScenarioAdapter for Lamp {
        async fn run(&self, given: Vec<Message>, when: Message) -> Result<Outcome, String> {
            assert_eq!(when.name, "switch-on");
            if given.is_empty() {
                return Ok(Outcome::Rejected {
                    error: self.error.to_string(),
                });
            }
            assert_eq!(given[0].data["serial"], "S-1");
            Ok(Outcome::Events(vec![Message {
                name: "switched-on".to_string(),
                data: self.data.clone(),
            }]))
        }
    }

    fn model(text: &str) -> Model {
        let mut model = Model::default();
        model.add_file(Path::new("lamp.esdm.yaml"), text).unwrap();
        model
    }

    fn fixtures() -> Fixtures {
        Fixtures::new()
            .value("<serial number>", "S-1")
            .matcher("<time of switching>", |value| {
                value.as_u64().map(|_| ()).ok_or_else(|| format!("{value} is no time"))
            })
    }

    fn block_on<F: Future>(future: F) -> F::Output {
        let mut future = pin!(future);
        match future.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(output) => output,
            Poll::Pending => panic!("the test adapters never wait"),
        }
    }

    fn run(model: &Model, fixtures: &Fixtures, differences: &[KnownDifference], lamp: &Lamp) -> Report {
        block_on(run_features(model, "lighting", "lamp", fixtures, differences, lamp))
    }

    #[test]
    fn passes_when_code_and_model_agree() {
        let report = run(&model(MODEL), &fixtures(), &[], &Lamp::default());

        assert_eq!(report.failures, Vec::<String>::new());
        assert_eq!(report.ran, ["switch-on", "switch-on-missing"]);
        report.assert_conforms();
    }

    #[test]
    fn null_and_absent_members_differ() {
        let lamp = Lamp {
            data: json!({ "lamp_id": "lamp-1", "switched_at": 1700, "colour": null }),
            ..Lamp::default()
        };
        let report = run(&model(MODEL), &fixtures(), &[], &lamp);

        assert_eq!(report.failures.len(), 1, "{:#?}", report.failures);
        let failure = &report.failures[0];
        assert!(
            failure.starts_with("scenario `switch-on` (lamp.esdm.yaml, document 5):"),
            "{failure}"
        );
        assert!(
            failure.contains("then[0] `switched-on`/dimmed_to: the model expects null, the code leaves it out"),
            "{failure}"
        );
        assert!(
            failure.contains("then[0] `switched-on`/colour: the code has null, the model leaves it out"),
            "{failure}"
        );
    }

    #[test]
    fn compares_values_and_applies_matchers() {
        let lamp = Lamp {
            data: json!({ "lamp_id": "lamp-2", "dimmed_to": null, "switched_at": "noon" }),
            ..Lamp::default()
        };
        let report = run(&model(MODEL), &fixtures(), &[], &lamp);

        let failure = &report.failures[0];
        assert!(
            failure.contains(r#"then[0] `switched-on`/lamp_id: the model expects "lamp-1", the code has "lamp-2""#),
            "{failure}"
        );
        assert!(
            failure.contains(r#"then[0] `switched-on`/switched_at: not <time of switching>: "noon" is no time"#),
            "{failure}"
        );
    }

    #[test]
    fn a_rejection_matches_by_the_error_its_invariant_names() {
        let lamp = Lamp {
            error: "LampError::Broken",
            ..Lamp::default()
        };
        let report = run(&model(MODEL), &fixtures(), &[], &lamp);

        assert_eq!(report.failures.len(), 1);
        assert!(
            report.failures[0].contains(
                "the code refused the command with `LampError::Broken`, which the rule of invariant `lamp-exists` does not name"
            ),
            "{}",
            report.failures[0]
        );
    }

    #[test]
    fn an_unknown_placeholder_fails_loudly() {
        let fixtures = Fixtures::new().matcher("<time of switching>", |_| Ok(()));
        let report = run(&model(MODEL), &fixtures, &[], &Lamp::default());

        assert!(
            report.failures[0].contains("given[0]/serial: no fixture for the placeholder `<serial number>`"),
            "{:#?}",
            report.failures
        );
    }

    #[test]
    fn an_embedded_placeholder_and_a_matcher_as_input_fail() {
        let text = MODEL.replace("serial: <serial number>", "serial: S-<serial number>");
        let report = run(&model(&text), &fixtures(), &[], &Lamp::default());
        assert!(
            report
                .failures
                .iter()
                .any(|failure| failure.contains("`S-<serial number>` holds a placeholder within a longer string")),
            "{:#?}",
            report.failures
        );

        let text = MODEL.replace("serial: <serial number>", "serial: <time of switching>");
        let report = run(&model(&text), &fixtures(), &[], &Lamp::default());
        assert!(
            report.failures.iter().any(|failure| failure
                .contains("the fixture of `<time of switching>` checks a result and cannot be used as input")),
            "{:#?}",
            report.failures
        );
    }

    #[test]
    fn does_not_run_a_difference_that_cannot_be_expressed() {
        let report = run(
            &model(MODEL),
            &fixtures(),
            &[
                KnownDifference::not_expressible("lamp", "switch-on-missing", "B-1", "cannot be run"),
                KnownDifference::not_expressible("lamp", "switch-off", "B-2", "gone"),
                KnownDifference::not_expressible("switch", "switch-on", "B-3", "another unit"),
            ],
            &Lamp::default(),
        );

        assert_eq!(report.ran, ["switch-on"]);
        assert_eq!(
            report.skipped,
            [("switch-on-missing".to_string(), "B-1: cannot be run".to_string())]
        );
        assert_eq!(
            report.failures,
            ["scenario `switch-off` is listed as a known difference (B-2), but no feature of `lamp` has it"]
        );

        let report = run(
            &model(MODEL),
            &fixtures(),
            &[KnownDifference::not_expressible(
                "lamp",
                "switch-on-missing",
                "B-1",
                " ",
            )],
            &Lamp::default(),
        );
        assert_eq!(
            report.failures,
            ["scenario `switch-on-missing` (B-1): not run, without a reason"]
        );
    }

    #[test]
    fn checks_a_known_difference_against_its_documented_outcome() {
        let switched_on = json!({ "lamp_id": "lamp-1", "dimmed_to": null, "switched_at": "<time of switching>" });
        let lamp = Lamp {
            error: "LampError::Broken",
            ..Lamp::default()
        };
        let differences = [KnownDifference::rejected(
            "lamp",
            "switch-on-missing",
            "B-1",
            "LampError::Broken",
        )];
        let report = run(&model(MODEL), &fixtures(), &differences, &lamp);
        assert_eq!(report.failures, Vec::<String>::new());
        assert_eq!(report.deviated, [("switch-on-missing".to_string(), "B-1".to_string())]);

        let differences = [KnownDifference::rejected(
            "lamp",
            "switch-on-missing",
            "B-1",
            "LampError::Melted",
        )];
        let report = run(&model(MODEL), &fixtures(), &differences, &lamp);
        assert_eq!(
            report.failures[0].lines().nth(1).unwrap(),
            "  - the code does not show the outcome of its known difference (B-1): refused with `LampError::Broken`, not with `LampError::Melted`"
        );

        let differences = [KnownDifference::events(
            "lamp",
            "switch-on",
            "B-2",
            [("switched-on", switched_on)],
        )];
        let report = run(&model(MODEL), &fixtures(), &differences, &Lamp::default());
        assert_eq!(
            report.failures[0].lines().nth(1).unwrap(),
            "  - listed as a known difference (B-2), but the code behaves as the model says"
        );
    }

    #[test]
    fn a_known_difference_of_events_compares_their_data() {
        let lamp = Lamp {
            data: json!({ "lamp_id": "lamp-1", "dimmed_to": 50, "switched_at": 1700 }),
            ..Lamp::default()
        };
        let dimmed = |dimmed_to: u32| {
            [KnownDifference::events(
                "lamp",
                "switch-on",
                "B-2",
                [(
                    "switched-on",
                    json!({ "lamp_id": "lamp-1", "dimmed_to": dimmed_to, "switched_at": "<time of switching>" }),
                )],
            )]
        };

        let report = run(&model(MODEL), &fixtures(), &dimmed(50), &lamp);
        assert_eq!(report.failures, Vec::<String>::new());

        let report = run(&model(MODEL), &fixtures(), &dimmed(40), &lamp);
        assert!(
            report.failures[0]
                .contains("(B-2): then[0] `switched-on`/dimmed_to: the model expects 40, the code has 50"),
            "{:#?}",
            report.failures
        );
    }

    #[test]
    fn an_unused_fixture_and_an_undeclared_published_event_fail() {
        let fixtures = fixtures().value("<colour>", "red");
        let text = MODEL.replace("publishes: [switched-on]", "publishes: [installed]");
        let report = run(&model(&text), &fixtures, &[], &Lamp::default());

        assert!(
            report.failures[0]
                .contains("the code published `switched-on`, which command `switch-on` does not publish in the model"),
            "{:#?}",
            report.failures
        );
        assert_eq!(
            report.failures.last().unwrap(),
            "the fixture `<colour>` is used by no scenario"
        );
    }

    #[test]
    fn a_missing_feature_fails() {
        let report = block_on(run_features(
            &model(MODEL),
            "lighting",
            "switch",
            &Fixtures::new(),
            &[],
            &Lamp::default(),
        ));

        assert_eq!(
            report.failures,
            ["the model has no feature of aggregate `switch` of `lighting`"]
        );
    }

    #[test]
    #[should_panic(expected = "the code does not behave as the model of aggregate `lamp` of `lighting`")]
    fn assert_conforms_panics_on_failures() {
        run(&model(MODEL), &Fixtures::new(), &[], &Lamp::default()).assert_conforms();
    }

    #[derive(Debug)]
    #[expect(dead_code, reason = "the fields are read through `Debug` only")]
    enum LampError {
        MissingLamp,
        Broken(String),
        Melted { at: u32 },
    }

    #[test]
    fn names_error_variants() {
        assert_eq!(error_variant(&LampError::MissingLamp), "LampError::MissingLamp");
        assert_eq!(
            error_variant(&LampError::Broken("fuse".to_string())),
            "LampError::Broken"
        );
        assert_eq!(error_variant(&LampError::Melted { at: 300 }), "LampError::Melted");
    }

    #[test]
    fn tags_and_untags_enum_values() {
        let tagged = tag("SwitchedOn", json!({ "lamp_id": "lamp-1" }));

        assert_eq!(tagged, json!({ "SwitchedOn": { "lamp_id": "lamp-1" } }));
        assert_eq!(
            untag(tagged).unwrap(),
            ("SwitchedOn".to_string(), json!({ "lamp_id": "lamp-1" }))
        );
        assert_eq!(
            untag(json!("SwitchedOff")).unwrap(),
            ("SwitchedOff".to_string(), json!({}))
        );
        assert!(untag(json!(["SwitchedOn"])).is_err());
    }

    #[test]
    fn reads_struct_and_unit_variants_from_their_data() {
        #[derive(Debug, PartialEq, serde::Deserialize)]
        enum LampEvent {
            SwitchedOn { lamp_id: String },
            SwitchedOff,
        }

        assert_eq!(
            from_tagged::<LampEvent>("SwitchedOn", json!({ "lamp_id": "lamp-1" })),
            Ok(LampEvent::SwitchedOn {
                lamp_id: "lamp-1".to_string()
            })
        );
        assert_eq!(
            from_tagged::<LampEvent>("SwitchedOff", json!({})),
            Ok(LampEvent::SwitchedOff)
        );
        assert!(from_tagged::<LampEvent>("SwitchedOn", json!({})).is_err());
        assert!(from_tagged::<LampEvent>("SwitchedOff", json!({ "lamp_id": "lamp-1" })).is_err());
    }
}
