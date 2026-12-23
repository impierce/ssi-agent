//! Layer 3: the scenarios of the features of a read model, run against the code, answer as their `then` says.
//!
//! An adapter builds the read model from the `given` events and answers the query of `when` (see
//! [`ReadModelAdapter`]); [`run_read_model_features`] runs every scenario of a read model's features through it and
//! compares the answer with the `result` of the scenario, exactly, as [`crate::scenario`] compares event data, or,
//! for a scenario listed as a [`KnownDifference`] of the code, with the documented result. A query that finds
//! nothing answers `null`.

use crate::differences::{Deviation, KnownDifference};
use crate::model::{Model, ReadModelFeature, ReadModelScenario, ReadModelThen};
use crate::scenario::{collect_deviation_placeholders, collect_value_placeholders, compare, difference_of, substitute};
use crate::{Fixtures, Message, Report};
use serde_json::Value;
use std::collections::BTreeSet;
use std::future::Future;

/// An event of a read-model scenario: its bounded context, its aggregate if it has one, and its model name with its
/// data.
#[derive(Debug, Clone, PartialEq)]
pub struct ScopedMessage {
    pub bounded_context: String,
    pub aggregate: Option<String>,
    pub event: Message,
}

/// Answers one query of a read model against the code.
pub trait ReadModelAdapter {
    /// Builds the read model from the `given` events, in order, and answers `query`, whose data are its parameters,
    /// as JSON. An `Err` is a failure of the scenario, e.g. an event that does not deserialize into the Rust type.
    fn query(&self, given: Vec<ScopedMessage>, query: Message) -> impl Future<Output = Result<Value, String>>;
}

/// Runs every scenario of the features of `read_model` of `bounded_context` through `adapter`. A scenario listed in
/// `differences` for `read_model` is checked against its documented result instead of its `then`, and fails if the
/// code answers as the model says; one whose difference cannot be expressed is not run.
///
/// Fails, besides failing scenarios, if the read model has no feature, a scenario names a query of another read
/// model or an event the model does not have, expects the content of the read model rather than a result, a known
/// difference names a scenario the read model does not have, or a fixture is used by no scenario.
pub async fn run_read_model_features(
    model: &Model,
    bounded_context: &str,
    read_model: &str,
    fixtures: &Fixtures,
    differences: &[KnownDifference],
    adapter: &impl ReadModelAdapter,
) -> Report {
    let mut report = Report::new(bounded_context, format!("read model `{read_model}`"));
    let features: Vec<&ReadModelFeature> = model.read_model_features_of(bounded_context, read_model).collect();
    if features.is_empty() {
        report.failures.push(format!(
            "the model has no feature of read model `{read_model}` of `{bounded_context}`"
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
            let difference = difference_of(differences, read_model, &scenario.name);
            if let Some(difference) = difference {
                collect_deviation_placeholders(&difference.outcome, &mut used);
            }
            if !report.runs(&scenario.name, difference) {
                continue;
            }
            let problems = run_scenario(
                model,
                bounded_context,
                read_model,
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

    report.finish(read_model, differences, &seen, fixtures, &used);
    report
}

fn collect_placeholders<'a>(scenario: &'a ReadModelScenario, placeholders: &mut BTreeSet<&'a str>) {
    for event in &scenario.given {
        collect_value_placeholders(&event.data, placeholders);
    }
    collect_value_placeholders(&scenario.when.parameters, placeholders);
    match &scenario.then {
        ReadModelThen::Result(result) | ReadModelThen::ReadModel(result) => {
            collect_value_placeholders(result, placeholders);
        }
    }
}

async fn run_scenario(
    model: &Model,
    bounded_context: &str,
    read_model: &str,
    scenario: &ReadModelScenario,
    difference: Option<&KnownDifference>,
    fixtures: &Fixtures,
    adapter: &impl ReadModelAdapter,
) -> Vec<String> {
    let mut problems = Vec::new();
    match model
        .queries_of(bounded_context)
        .find(|query| query.name == scenario.when.query)
    {
        None => problems.push(format!("the model has no query `{}`", scenario.when.query)),
        Some(query) if query.read_model != read_model => problems.push(format!(
            "query `{}` reads `{}`, not `{read_model}`",
            query.name, query.read_model
        )),
        Some(_) => {}
    }
    let ReadModelThen::Result(expected) = &scenario.then else {
        return vec!["`then` expects the content of the read model; only a `result` is supported".to_string()];
    };
    let documented = match difference.map(|difference| &difference.outcome) {
        Some(Deviation::Result(result)) => Some(result),
        None => None,
        Some(_) => return vec!["the known difference is no result of a query".to_string()],
    };

    let given = scoped_given(model, scenario, fixtures, &mut problems);
    let parameters = match substitute(&scenario.when.parameters, fixtures, "when") {
        Ok(parameters) => parameters,
        Err(problem) => {
            problems.push(problem);
            return problems;
        }
    };
    let mut placeholders = BTreeSet::new();
    collect_value_placeholders(expected, &mut placeholders);
    if let Some(documented) = documented {
        collect_value_placeholders(documented, &mut placeholders);
    }
    for placeholder in placeholders {
        if let Err(problem) = fixtures.get(placeholder) {
            problems.push(format!("then: {problem}"));
        }
    }
    if !problems.is_empty() {
        return problems;
    }

    let answer = match adapter
        .query(
            given,
            Message {
                name: scenario.when.query.clone(),
                data: parameters,
            },
        )
        .await
    {
        Ok(answer) => answer,
        Err(problem) => return vec![format!("the adapter failed: {problem}")],
    };

    let mut as_modelled = Vec::new();
    compare(expected, &answer, fixtures, "result", &mut as_modelled);
    let (Some(difference), Some(documented)) = (difference, documented) else {
        return as_modelled;
    };
    if as_modelled.is_empty() {
        return vec![format!(
            "listed as a known difference ({}), but the code answers as the model says",
            difference.entry
        )];
    }
    let mut as_documented = Vec::new();
    compare(documented, &answer, fixtures, "result", &mut as_documented);
    as_documented
        .into_iter()
        .map(|problem| {
            format!(
                "the code does not show the result of its known difference ({}): {problem}",
                difference.entry
            )
        })
        .collect()
}

/// The `given` events of `scenario` with their placeholders replaced, adding to `problems` every event the model
/// does not have and every placeholder without a fixture.
fn scoped_given(
    model: &Model,
    scenario: &ReadModelScenario,
    fixtures: &Fixtures,
    problems: &mut Vec<String>,
) -> Vec<ScopedMessage> {
    let mut given = Vec::new();
    for (index, event) in scenario.given.iter().enumerate() {
        let known = match &event.aggregate {
            Some(aggregate) => model
                .events_of(&event.bounded_context, aggregate)
                .any(|candidate| candidate.name == event.event),
            None => false,
        };
        if !known {
            problems.push(format!(
                "given[{index}]: the model has no event `{}` of an aggregate {:?} of `{}`",
                event.event, event.aggregate, event.bounded_context
            ));
        }
        match substitute(&event.data, fixtures, &format!("given[{index}]")) {
            Ok(data) => given.push(ScopedMessage {
                bounded_context: event.bounded_context.clone(),
                aggregate: event.aggregate.clone(),
                event: Message {
                    name: event.event.clone(),
                    data,
                },
            }),
            Err(problem) => problems.push(problem),
        }
    }
    given
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::path::Path;
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    const MODEL: &str = r"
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
kind: query
name: lamp-by-id
scope: { domain: home, boundedContext: lighting }
readModel: lamps
---
kind: feature
name: lamps
scope: { domain: home, boundedContext: lighting, readModel: lamps }
scenarios:
  - name: lists-lamps
    given:
      - { boundedContext: lighting, aggregate: lamp, event: switched-on, data: { lamp_id: <lamp ID> } }
    when: { query: all-lamps, parameters: {} }
    then:
      result: [{ id: <lamp ID>, on: true }]
  - name: unknown-lamp
    given: []
    when: { query: lamp-by-id, parameters: { lamp_id: lamp-2 } }
    then:
      result: null
";

    /// Lists every lamp switched on; finds none by ID.
    struct Lamps;

    impl ReadModelAdapter for Lamps {
        async fn query(&self, given: Vec<ScopedMessage>, query: Message) -> Result<Value, String> {
            Ok(match query.name.as_str() {
                "all-lamps" => Value::Array(
                    given
                        .iter()
                        .map(|event| json!({ "id": event.event.data["lamp_id"], "on": true }))
                        .collect(),
                ),
                _ => Value::Null,
            })
        }
    }

    fn model(text: &str) -> Model {
        let mut model = Model::default();
        model.add_file(Path::new("lamps.esdm.yaml"), text).unwrap();
        model
    }

    fn run(model: &Model, differences: &[KnownDifference]) -> Report {
        let fixtures = Fixtures::new().value("<lamp ID>", "lamp-1");
        let future = pin!(run_read_model_features(
            model,
            "lighting",
            "lamps",
            &fixtures,
            differences,
            &Lamps
        ));
        let Poll::Ready(report) = future.poll(&mut Context::from_waker(Waker::noop())) else {
            panic!("the test adapter never waits");
        };
        report
    }

    #[test]
    fn passes_when_the_answers_are_the_results() {
        let report = run(&model(MODEL), &[]);

        assert_eq!(report.failures, Vec::<String>::new());
        assert_eq!(report.ran, ["lists-lamps", "unknown-lamp"]);
        report.assert_conforms();
    }

    #[test]
    fn compares_the_answer_exactly() {
        let text = MODEL.replace("result: null", "result: { id: lamp-2 }");
        let report = run(&model(&text), &[]);

        assert_eq!(report.failures.len(), 1);
        assert!(
            report.failures[0].contains(r#"result: the model expects {"id":"lamp-2"}, the code has null"#),
            "{}",
            report.failures[0]
        );
    }

    #[test]
    fn checks_a_known_difference_against_its_documented_result() {
        let documented = |result: Value| [KnownDifference::result("lamps", "unknown-lamp", "B-1", result)];

        let text = MODEL.replace("result: null", "result: { id: lamp-2 }");
        let report = run(&model(&text), &documented(Value::Null));
        assert_eq!(report.failures, Vec::<String>::new());
        assert_eq!(report.deviated, [("unknown-lamp".to_string(), "B-1".to_string())]);

        let report = run(&model(MODEL), &documented(Value::Null));
        assert_eq!(
            report.failures[0].lines().nth(1).unwrap(),
            "  - listed as a known difference (B-1), but the code answers as the model says"
        );

        let report = run(&model(&text), &documented(json!([])));
        assert!(
            report.failures[0].contains(
                "the code does not show the result of its known difference (B-1): result: the model expects [], the code has null"
            ),
            "{}",
            report.failures[0]
        );
    }

    #[test]
    fn fails_on_a_query_of_another_read_model_and_an_unknown_event() {
        let text = MODEL
            .replace(
                "readModel: lamps\n---\nkind: feature",
                "readModel: switches\n---\nkind: feature",
            )
            .replace("event: switched-on, data", "event: switched-off, data");
        let report = run(&model(&text), &[]);

        let failures = report.failures.join("\n");
        assert!(
            failures.contains("query `lamp-by-id` reads `switches`, not `lamps`"),
            "{failures}"
        );
        assert!(
            failures.contains("given[0]: the model has no event `switched-off`"),
            "{failures}"
        );
    }
}
