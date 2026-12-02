//! What the model of a bounded context holds that no conformance test runs: aggregates and read models without a
//! test, features of either that no runner reaches, and invariants, commands, events and queries that no scenario
//! exercises.

use crate::model::{Model, Then};
use std::collections::BTreeSet;

/// The aggregates and read models of a bounded context that its conformance tests run, by their names in the model.
#[derive(Debug, Clone, Copy)]
pub struct Tested<'a> {
    pub bounded_context: &'a str,
    pub aggregates: &'a [&'a str],
    pub read_models: &'a [&'a str],
}

/// Every part of the model of `tested.bounded_context` that no test runs, one line each; empty if there is none.
#[must_use]
pub fn check_coverage(model: &Model, tested: &Tested<'_>) -> Vec<String> {
    let bounded_context = tested.bounded_context;
    let mut problems = Vec::new();

    let aggregates: BTreeSet<&str> = model
        .aggregates_of(bounded_context)
        .map(|aggregate| aggregate.name.as_str())
        .collect();
    compare_names(&mut problems, "aggregate", &aggregates, tested.aggregates);
    let read_models: BTreeSet<&str> = model
        .read_models_of(bounded_context)
        .map(|read_model| read_model.name.as_str())
        .collect();
    compare_names(&mut problems, "read model", &read_models, tested.read_models);

    for feature in model.features_in(bounded_context) {
        let aggregate = feature.scope.aggregate.as_deref().unwrap_or_default();
        if !tested.aggregates.contains(&aggregate) {
            problems.push(format!(
                "feature `{}` ({}) is about `{aggregate}`, whose scenarios no test runs",
                feature.name, feature.source
            ));
        }
    }
    for feature in model
        .read_model_features
        .iter()
        .filter(|feature| feature.scope.bounded_context.as_deref() == Some(bounded_context))
    {
        let read_model = feature.scope.read_model.as_deref().unwrap_or_default();
        if !tested.read_models.contains(&read_model) {
            problems.push(format!(
                "feature `{}` ({}) is about read model `{read_model}`, whose scenarios no test runs",
                feature.name, feature.source
            ));
        }
    }

    problems.extend(
        model
            .uncovered_invariants(bounded_context)
            .into_iter()
            .map(|invariant| format!("invariant `{invariant}` is expected by no scenario")),
    );

    for aggregate in &aggregates {
        let scenarios: Vec<_> = model
            .features_of(bounded_context, aggregate)
            .flat_map(|feature| &feature.scenarios)
            .collect();
        for command in model.commands_of(bounded_context, aggregate) {
            if !scenarios.iter().any(|scenario| scenario.when.command == command.name) {
                problems.push(format!(
                    "command `{}` of `{aggregate}` is sent by no scenario",
                    command.name
                ));
            }
        }
        for event in model.events_of(bounded_context, aggregate) {
            let published = scenarios.iter().any(|scenario| {
                matches!(&scenario.then, Then::Events(events) if events.iter().any(|expected| expected.event == event.name))
            });
            if !published {
                problems.push(format!(
                    "event `{}` of `{aggregate}` is published in no scenario",
                    event.name
                ));
            }
        }
    }

    for query in model.queries_of(bounded_context) {
        let asked = model
            .read_model_features_of(bounded_context, &query.read_model)
            .flat_map(|feature| &feature.scenarios)
            .any(|scenario| scenario.when.query == query.name);
        if !asked {
            problems.push(format!("query `{}` is asked by no scenario", query.name));
        }
    }

    problems
}

/// Panics with every part of the model of `tested.bounded_context` that no test runs.
///
/// # Panics
///
/// If there is such a part.
pub fn assert_coverage(model: &Model, tested: &Tested<'_>) {
    let problems = check_coverage(model, tested);
    assert!(
        problems.is_empty(),
        "the model of `{}` holds what no test runs:\n  - {}",
        tested.bounded_context,
        problems.join("\n  - ")
    );
}

fn compare_names(problems: &mut Vec<String>, kind: &str, in_model: &BTreeSet<&str>, tested: &[&str]) {
    for name in in_model {
        if !tested.contains(name) {
            problems.push(format!("{kind} `{name}` is in the model, but no test runs it"));
        }
    }
    for name in tested {
        if !in_model.contains(name) {
            problems.push(format!("{kind} `{name}` is tested, but the model has no such {kind}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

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
---
kind: event
name: switched-on
scope: { domain: home, boundedContext: lighting, aggregate: lamp }
---
kind: read-model
name: lamps
scope: { domain: home, boundedContext: lighting }
---
kind: query
name: all-lamps
scope: { domain: home, boundedContext: lighting }
readModel: lamps
---
kind: feature
name: lamp
scope: { domain: home, boundedContext: lighting, aggregate: lamp }
scenarios:
  - name: switch-on
    when: { command: switch-on, data: {} }
    then: { events: [{ event: switched-on, data: {} }] }
  - name: switch-on-missing
    when: { command: switch-on, data: {} }
    then: { rejection: { invariant: lamp-exists } }
---
kind: feature
name: lamps
scope: { domain: home, boundedContext: lighting, readModel: lamps }
scenarios:
  - name: no-lamps
    when: { query: all-lamps, parameters: {} }
    then: { result: [] }
";

    fn model(text: &str) -> Model {
        let mut model = Model::default();
        model.add_file(Path::new("lamp.esdm.yaml"), text).unwrap();
        model
    }

    const TESTED: Tested<'static> = Tested {
        bounded_context: "lighting",
        aggregates: &["lamp"],
        read_models: &["lamps"],
    };

    #[test]
    fn accepts_a_model_whose_every_part_is_run() {
        assert_eq!(check_coverage(&model(MODEL), &TESTED), Vec::<String>::new());
    }

    #[test]
    fn names_what_no_test_runs() {
        let text = MODEL.replace(
            "    then: { events: [{ event: switched-on, data: {} }] }",
            "    then: { events: [] }",
        ) + r"
---
kind: command
name: dim
scope: { domain: home, boundedContext: lighting, aggregate: lamp }
publishes: [switched-on]
---
kind: query
name: lamp-by-id
scope: { domain: home, boundedContext: lighting }
readModel: lamps
---
kind: aggregate
name: switch
scope: { domain: home, boundedContext: lighting }
invariants:
  - name: switch-wired
    rule: A switch is wired.
";
        let problems = check_coverage(
            &model(&text),
            &Tested {
                read_models: &["lamps", "bulbs"],
                ..TESTED
            },
        );

        assert_eq!(
            problems,
            [
                "aggregate `switch` is in the model, but no test runs it",
                "read model `bulbs` is tested, but the model has no such read model",
                "invariant `switch/switch-wired` is expected by no scenario",
                "command `dim` of `lamp` is sent by no scenario",
                "event `switched-on` of `lamp` is published in no scenario",
                "query `lamp-by-id` is asked by no scenario",
            ]
        );
    }

    #[test]
    #[should_panic(expected = "the model of `lighting` holds what no test runs")]
    fn assert_coverage_panics_with_the_problems() {
        assert_coverage(
            &model(MODEL),
            &Tested {
                aggregates: &[],
                ..TESTED
            },
        );
    }
}
