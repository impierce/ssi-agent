//! The data of the scenarios of a bounded context against the schemas the model gives the events and commands they
//! name. `esdm lint` does not check scenario data, so a scenario could otherwise state data the code would refuse to
//! store.

use crate::model::{Model, Then};
use serde_json::Value;

/// What a datum of a scenario is the data of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataOf<'a> {
    Event {
        bounded_context: &'a str,
        aggregate: &'a str,
        event: &'a str,
    },
    Command {
        aggregate: &'a str,
        command: &'a str,
    },
}

/// The data of one event or command in a scenario.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ScenarioData<'a> {
    pub scenario: &'a str,
    pub of: DataOf<'a>,
    pub data: &'a Value,
}

impl ScenarioData<'_> {
    /// Names the datum in a message, e.g. "scenario `accept`, event `accepted`".
    #[must_use]
    pub fn describe(&self) -> String {
        match self.of {
            DataOf::Event { event, .. } => format!("scenario `{}`, event `{event}`", self.scenario),
            DataOf::Command { command, .. } => format!("scenario `{}`, command `{command}`", self.scenario),
        }
    }
}

/// The data of every event and command in the scenarios of the aggregates of `bounded_context`, and of every `given`
/// event in the scenarios of its read models, each with the bounded context of the event as the scenario names it.
#[must_use]
pub fn scenario_data<'a>(model: &'a Model, bounded_context: &'a str) -> Vec<ScenarioData<'a>> {
    let mut data = Vec::new();
    for feature in model.features_in(bounded_context) {
        let aggregate = feature.scope.aggregate.as_deref().unwrap_or_default();
        for scenario in &feature.scenarios {
            let then = match &scenario.then {
                Then::Events(events) => events.as_slice(),
                Then::Rejection { .. } => &[],
            };
            for event in scenario.given.iter().chain(then) {
                data.push(ScenarioData {
                    scenario: &scenario.name,
                    of: DataOf::Event {
                        bounded_context,
                        aggregate,
                        event: &event.event,
                    },
                    data: &event.data,
                });
            }
            data.push(ScenarioData {
                scenario: &scenario.name,
                of: DataOf::Command {
                    aggregate,
                    command: &scenario.when.command,
                },
                data: &scenario.when.data,
            });
        }
    }
    for feature in model
        .read_model_features
        .iter()
        .filter(|feature| feature.scope.bounded_context.as_deref() == Some(bounded_context))
    {
        for scenario in &feature.scenarios {
            for event in &scenario.given {
                data.push(ScenarioData {
                    scenario: &scenario.name,
                    of: DataOf::Event {
                        bounded_context: &event.bounded_context,
                        aggregate: event.aggregate.as_deref().unwrap_or_default(),
                        event: &event.event,
                    },
                    data: &event.data,
                });
            }
        }
    }
    data
}

/// `Err` with every way `data` does not match `schema`, named by `what`.
///
/// # Errors
///
/// If `schema` is no JSON Schema, or `data` does not match it.
pub fn validate(schema: &Value, data: &Value, what: &str) -> Result<(), String> {
    let validator = jsonschema::validator_for(schema).map_err(|error| format!("{what}: no schema: {error}"))?;
    let errors: Vec<String> = validator.iter_errors(data).map(|error| error.to_string()).collect();
    if errors.is_empty() {
        Ok(())
    } else {
        Err(format!("{what}: {}", errors.join("; ")))
    }
}

/// Every way the data of the scenarios of `bounded_context` do not match the schemas of the model, one line each;
/// empty if they all match. A datum of an event or command the model does not have fails too.
#[must_use]
pub fn check_scenario_data(model: &Model, bounded_context: &str) -> Vec<String> {
    let mut problems = Vec::new();
    for datum in scenario_data(model, bounded_context) {
        let what = datum.describe();
        let schema = match datum.of {
            DataOf::Event {
                bounded_context,
                aggregate,
                event,
            } => model
                .events_of(bounded_context, aggregate)
                .find(|modelled| modelled.name == event)
                .map(|modelled| &modelled.data),
            DataOf::Command { aggregate, command } => model
                .commands_of(bounded_context, aggregate)
                .find(|modelled| modelled.name == command)
                .map(|modelled| &modelled.data),
        };
        match schema {
            None => problems.push(format!("{what}: not in the model")),
            Some(Some(schema)) => problems.extend(validate(schema, datum.data, &format!("{what}, model")).err()),
            Some(None) => {}
        }
    }
    problems
}

/// Panics with every way the data of the scenarios of `bounded_context` do not match the schemas of the model.
///
/// # Panics
///
/// If one does not match.
pub fn assert_scenario_data(model: &Model, bounded_context: &str) {
    let problems = check_scenario_data(model, bounded_context);
    assert!(
        problems.is_empty(),
        "scenario data of `{bounded_context}` do not match the schemas of the model:\n  - {}",
        problems.join("\n  - ")
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    const MODEL: &str = r"
kind: aggregate
name: lamp
scope: { domain: home, boundedContext: lighting }
---
kind: command
name: switch-on
scope: { domain: home, boundedContext: lighting, aggregate: lamp }
data:
  type: object
  properties: { lamp_id: { type: string } }
  required: [lamp_id]
---
kind: event
name: switched-on
scope: { domain: home, boundedContext: lighting, aggregate: lamp }
data:
  type: object
  properties: { lamp_id: { type: string }, brightness: { type: integer } }
  required: [lamp_id, brightness]
---
kind: feature
name: lamp
scope: { domain: home, boundedContext: lighting, aggregate: lamp }
scenarios:
  - name: switch-on
    when: { command: switch-on, data: { lamp_id: lamp-1 } }
    then: { events: [{ event: switched-on, data: { lamp_id: lamp-1, brightness: 100 } }] }
---
kind: feature
name: lamps
scope: { domain: home, boundedContext: lighting, readModel: lamps }
scenarios:
  - name: one-lamp
    given:
      - { boundedContext: lighting, aggregate: lamp, event: switched-on, data: { lamp_id: lamp-1, brightness: 100 } }
    when: { query: all-lamps, parameters: {} }
    then: { result: [] }
";

    fn model(text: &str) -> Model {
        let mut model = Model::default();
        model.add_file(Path::new("lamp.esdm.yaml"), text).unwrap();
        model
    }

    #[test]
    fn collects_the_data_of_aggregate_and_read_model_scenarios() {
        let model = model(MODEL);
        let data: Vec<String> = scenario_data(&model, "lighting")
            .iter()
            .map(ScenarioData::describe)
            .collect();

        assert_eq!(
            data,
            [
                "scenario `switch-on`, event `switched-on`",
                "scenario `switch-on`, command `switch-on`",
                "scenario `one-lamp`, event `switched-on`",
            ]
        );
        assert_eq!(check_scenario_data(&model, "lighting"), Vec::<String>::new());
    }

    /// A `given` event of a read-model scenario is looked up in the bounded context the scenario names for it, not in
    /// that of the feature.
    #[test]
    fn looks_up_given_events_in_their_own_bounded_context() {
        let text = format!(
            "{MODEL}---
kind: aggregate
name: switch
scope: {{ domain: home, boundedContext: wiring }}
---
kind: event
name: flipped
scope: {{ domain: home, boundedContext: wiring, aggregate: switch }}
data:
  type: object
  properties: {{ switch_id: {{ type: string }} }}
  required: [switch_id]
---
kind: feature
name: switched-lamps
scope: {{ domain: home, boundedContext: lighting, readModel: lamps }}
scenarios:
  - name: flipped-switch
    given:
      - {{ boundedContext: wiring, aggregate: switch, event: flipped, data: {{ switch_id: switch-1 }} }}
      - {{ boundedContext: wiring, aggregate: switch, event: flipped, data: {{ switch_id: 7 }} }}
    when: {{ query: all-lamps, parameters: {{}} }}
    then: {{ result: [] }}
"
        );
        let model = model(&text);
        let given: Vec<DataOf> = scenario_data(&model, "lighting")
            .iter()
            .filter(|datum| datum.scenario == "flipped-switch")
            .map(|datum| datum.of)
            .collect();

        assert_eq!(
            given,
            [DataOf::Event {
                bounded_context: "wiring",
                aggregate: "switch",
                event: "flipped",
            }; 2]
        );
        let problems = check_scenario_data(&model, "lighting");
        assert_eq!(problems.len(), 1, "{problems:#?}");
        assert!(
            problems[0].starts_with("scenario `flipped-switch`, event `flipped`, model: "),
            "{}",
            problems[0]
        );
    }

    #[test]
    fn names_data_that_do_not_match_and_elements_the_model_lacks() {
        let text = MODEL
            .replace(
                "data: { lamp_id: lamp-1, brightness: 100 } }] }",
                "data: { lamp_id: lamp-1 } }] }",
            )
            .replace(
                "when: { command: switch-on, data: { lamp_id: lamp-1 } }",
                "when: { command: dim, data: {} }",
            );
        let problems = check_scenario_data(&model(&text), "lighting");

        assert_eq!(problems.len(), 2, "{problems:#?}");
        assert!(
            problems[0].starts_with("scenario `switch-on`, event `switched-on`, model: ")
                && problems[0].contains("brightness"),
            "{}",
            problems[0]
        );
        assert_eq!(problems[1], "scenario `switch-on`, command `dim`: not in the model");
    }
}
