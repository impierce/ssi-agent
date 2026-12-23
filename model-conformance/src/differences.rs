//! Known differences: scenarios on which an implementation does not behave as the model says, each documented by an
//! entry of a Markdown file (`model/BEHAVIOUR-CHANGES.md`).
//!
//! The model describes one implementation. Another one that behaves differently on a scenario lists it as a
//! [`KnownDifference`], with the ID of the entry that documents the difference and the outcome it shows instead
//! ([`Deviation`]). The runners ([`crate::run_features`], [`crate::run_read_model_features`]) then check that outcome
//! instead of the `then` of the scenario, and fail if the implementation behaves as the model says after all.
//!
//! [`check_documented`] keeps the list and the Markdown file in step: an entry is a heading that starts with its ID
//! (`### B-20: ...`), and names its scenarios, each in backticks, on a line of its section that starts with
//! `- **Scenarios:**`.

use crate::model::{EventData, Model};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// What an implementation does on a scenario instead of what its `then` says.
#[derive(Debug, Clone, PartialEq)]
pub enum Deviation {
    /// It publishes these events, named as in the model, with this data. Placeholders are allowed as in `then`.
    Events(Vec<EventData>),
    /// It refuses the command with this error variant, written `Enum::Variant`.
    Rejected(String),
    /// The query answers this result. Placeholders are allowed as in `then`.
    Result(Value),
    /// The scenario cannot be run against it, for this reason.
    NotExpressible(String),
}

/// A scenario of the model on which an implementation shows a documented difference.
#[derive(Debug, Clone, PartialEq)]
pub struct KnownDifference {
    /// The aggregate or read model whose feature holds the scenario.
    pub unit: &'static str,
    pub scenario: &'static str,
    /// The ID of the entry of the Markdown file that documents the difference, e.g. `B-20`.
    pub entry: &'static str,
    pub outcome: Deviation,
}

impl KnownDifference {
    /// The implementation publishes `events`, each a model name with its data.
    #[must_use]
    pub fn events(
        unit: &'static str,
        scenario: &'static str,
        entry: &'static str,
        events: impl IntoIterator<Item = (&'static str, Value)>,
    ) -> Self {
        Self {
            unit,
            scenario,
            entry,
            outcome: Deviation::Events(
                events
                    .into_iter()
                    .map(|(event, data)| EventData {
                        event: event.to_string(),
                        data,
                    })
                    .collect(),
            ),
        }
    }

    /// The implementation refuses the command with `error`, written `Enum::Variant`.
    #[must_use]
    pub fn rejected(unit: &'static str, scenario: &'static str, entry: &'static str, error: &str) -> Self {
        Self {
            unit,
            scenario,
            entry,
            outcome: Deviation::Rejected(error.to_string()),
        }
    }

    /// The query answers `result`.
    #[must_use]
    pub fn result(unit: &'static str, scenario: &'static str, entry: &'static str, result: Value) -> Self {
        Self {
            unit,
            scenario,
            entry,
            outcome: Deviation::Result(result),
        }
    }

    /// The scenario cannot be run against the implementation, because of `reason`.
    #[must_use]
    pub fn not_expressible(unit: &'static str, scenario: &'static str, entry: &'static str, reason: &str) -> Self {
        Self {
            unit,
            scenario,
            entry,
            outcome: Deviation::NotExpressible(reason.to_string()),
        }
    }
}

/// The scenarios each entry of `markdown` names, by entry ID. An entry is a heading whose text starts with its ID
/// (`### B-20: ...`) or a table row whose first cell is its ID (`| B-3 | ...`); it names scenarios on a line of its
/// section that starts with `- **Scenarios:**`, in backticks. Entries without such a line are listed without
/// scenarios.
///
/// # Errors
///
/// If an ID is used twice, a `**Scenarios:**` line is outside an entry with a heading or names no scenario, or an
/// entry has two such lines.
pub fn documented_scenarios(markdown: &str) -> Result<BTreeMap<String, BTreeSet<String>>, String> {
    let mut entries: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut with_scenarios = BTreeSet::new();
    let mut current: Option<String> = None;
    for (index, line) in markdown.lines().enumerate() {
        let number = index + 1;
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') {
            let text = trimmed.trim_start_matches('#').trim();
            current = entry_id(text.split([':', ' ']).next().unwrap_or_default());
            if let Some(id) = &current {
                if entries.insert(id.clone(), BTreeSet::new()).is_some() {
                    return Err(format!("line {number}: entry `{id}` is there twice"));
                }
            }
        } else if let Some(row) = trimmed.strip_prefix('|') {
            if let Some(id) = entry_id(row.split('|').next().unwrap_or_default().trim()) {
                if entries.insert(id.clone(), BTreeSet::new()).is_some() {
                    return Err(format!("line {number}: entry `{id}` is there twice"));
                }
            }
        } else if let Some(names) = trimmed.strip_prefix("- **Scenarios:**") {
            let Some(id) = &current else {
                return Err(format!("line {number}: a `**Scenarios:**` line outside an entry"));
            };
            if !with_scenarios.insert(id.clone()) {
                return Err(format!("line {number}: entry `{id}` names its scenarios twice"));
            }
            let scenarios: BTreeSet<String> = names.split('`').skip(1).step_by(2).map(ToString::to_string).collect();
            if scenarios.is_empty() {
                return Err(format!("line {number}: entry `{id}` names no scenario in backticks"));
            }
            entries.insert(id.clone(), scenarios);
        }
    }
    Ok(entries)
}

/// `B-<number>`, if `text` is one.
/// An entry ID: `B-` and a number, optionally after a prefix of capital letters and a hyphen, as in `L-B-3`.
fn entry_id(text: &str) -> Option<String> {
    let number = text.strip_prefix("B-").or_else(|| {
        let (prefix, number) = text.split_once("-B-")?;
        (!prefix.is_empty() && prefix.chars().all(|character| character.is_ascii_uppercase())).then_some(number)
    })?;
    (!number.is_empty() && number.chars().all(|character| character.is_ascii_digit())).then(|| text.to_string())
}

/// Every way `differences` and the entries of `markdown` (named `document` in the messages) that name scenarios
/// disagree: an entry or scenario on one side only, in either direction, a scenario listed twice, and a scenario the
/// features of `bounded_context` in `model` do not have.
#[must_use]
pub fn check_documented(
    markdown: &str,
    document: &str,
    model: &Model,
    bounded_context: &str,
    differences: &[KnownDifference],
) -> Vec<String> {
    let documented = match documented_scenarios(markdown) {
        Ok(documented) => documented,
        Err(problem) => return vec![format!("{document}: {problem}")],
    };
    let mut problems = Vec::new();
    let mut listed: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut seen = BTreeSet::new();
    for difference in differences {
        if !seen.insert((difference.unit, difference.scenario)) {
            problems.push(format!(
                "scenario `{}` of `{}` is listed as a known difference twice",
                difference.scenario, difference.unit
            ));
        }
        if !model.has_scenario(bounded_context, difference.scenario) {
            problems.push(format!(
                "the known difference `{}` ({}) names a scenario no feature of `{bounded_context}` has",
                difference.scenario, difference.entry
            ));
        }
        listed.entry(difference.entry).or_default().insert(difference.scenario);
    }

    for (entry, scenarios) in &listed {
        match documented.get(*entry) {
            None => problems.push(format!(
                "the known differences refer to entry `{entry}`, which {document} does not have"
            )),
            Some(named) => {
                for scenario in scenarios {
                    if !named.contains(*scenario) {
                        problems.push(format!(
                            "scenario `{scenario}` is a known difference under `{entry}`, but entry `{entry}` of {document} does not name it"
                        ));
                    }
                }
            }
        }
    }
    for (entry, named) in &documented {
        for scenario in named {
            if !model.has_scenario(bounded_context, scenario) {
                problems.push(format!(
                    "entry `{entry}` of {document} names scenario `{scenario}`, which no feature of `{bounded_context}` has"
                ));
            }
            if !listed
                .get(entry.as_str())
                .is_some_and(|scenarios| scenarios.contains(scenario.as_str()))
            {
                problems.push(format!(
                    "entry `{entry}` of {document} names scenario `{scenario}`, which is not listed as a known difference under `{entry}`"
                ));
            }
        }
    }
    problems
}

/// Panics with every problem [`check_documented`] finds.
///
/// # Panics
///
/// If `differences` and `markdown` disagree.
pub fn assert_documented(
    markdown: &str,
    document: &str,
    model: &Model,
    bounded_context: &str,
    differences: &[KnownDifference],
) {
    let problems = check_documented(markdown, document, model, bounded_context, differences);
    assert!(
        problems.is_empty(),
        "the known differences and {document} disagree:\n  - {}",
        problems.join("\n  - ")
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::path::Path;

    #[test]
    fn takes_entry_ids_with_a_prefix() {
        assert_eq!(entry_id("B-3"), Some("B-3".to_string()));
        assert_eq!(entry_id("L-B-12"), Some("L-B-12".to_string()));
        assert_eq!(entry_id("l-B-1"), None);
        assert_eq!(entry_id("-B-1"), None);
        assert_eq!(entry_id("L-B-"), None);
    }

    const MARKDOWN: &str = "
# Changes

| ID | Before | After |
| --- | --- | --- |
| B-1 | slow | fast |

## Bug fixes

### B-2: A lamp is switched on once

- **Type:** bug fix
- **Scenarios:** `switch-on-again`, `switch-on-twice`

### B-3: Lamps are listed by name

- **Scenarios:** `lamps-by-name`
";

    fn model() -> Model {
        let mut model = Model::default();
        model
            .add_file(
                Path::new("lamp.esdm.yaml"),
                r"
kind: feature
name: lamp
scope: { domain: home, boundedContext: lighting, aggregate: lamp }
scenarios:
  - { name: switch-on-again, when: { command: switch-on, data: {} }, then: { events: [] } }
  - { name: switch-on-twice, when: { command: switch-on, data: {} }, then: { events: [] } }
---
kind: feature
name: lamps
scope: { domain: home, boundedContext: lighting, readModel: lamps }
scenarios:
  - { name: lamps-by-name, when: { query: all-lamps, parameters: {} }, then: { result: [] } }
",
            )
            .unwrap();
        model
    }

    fn differences() -> Vec<KnownDifference> {
        vec![
            KnownDifference::events("lamp", "switch-on-again", "B-2", [("switched-on", json!({}))]),
            KnownDifference::rejected("lamp", "switch-on-twice", "B-2", "LampError::On"),
            KnownDifference::result("lamps", "lamps-by-name", "B-3", json!([])),
        ]
    }

    fn check(markdown: &str, differences: &[KnownDifference]) -> Vec<String> {
        check_documented(markdown, "CHANGES.md", &model(), "lighting", differences)
    }

    #[test]
    fn reads_the_entries_and_their_scenarios() {
        let documented = documented_scenarios(MARKDOWN).unwrap();

        assert_eq!(documented.keys().collect::<Vec<_>>(), ["B-1", "B-2", "B-3"]);
        assert!(documented["B-1"].is_empty());
        assert_eq!(
            documented["B-2"].iter().collect::<Vec<_>>(),
            ["switch-on-again", "switch-on-twice"]
        );
    }

    #[test]
    fn passes_when_the_list_and_the_document_agree() {
        assert_eq!(check(MARKDOWN, &differences()), Vec::<String>::new());
    }

    #[test]
    fn fails_on_a_difference_the_document_does_not_name() {
        let markdown = MARKDOWN.replace(", `switch-on-twice`", "");

        assert_eq!(
            check(&markdown, &differences()),
            ["scenario `switch-on-twice` is a known difference under `B-2`, but entry `B-2` of CHANGES.md does not name it"]
        );
    }

    #[test]
    fn fails_on_an_entry_the_list_does_not_have() {
        let mut differences = differences();
        differences.pop();

        assert_eq!(
            check(MARKDOWN, &differences),
            ["entry `B-3` of CHANGES.md names scenario `lamps-by-name`, which is not listed as a known difference under `B-3`"]
        );
    }

    #[test]
    fn fails_on_an_entry_missing_from_the_document_and_an_unknown_scenario() {
        let mut differences = differences();
        differences.push(KnownDifference::not_expressible(
            "lamp",
            "switch-off",
            "B-4",
            "no switch",
        ));

        assert_eq!(
            check(MARKDOWN, &differences),
            [
                "the known difference `switch-off` (B-4) names a scenario no feature of `lighting` has",
                "the known differences refer to entry `B-4`, which CHANGES.md does not have",
            ]
        );
    }

    #[test]
    fn fails_on_a_scenario_listed_twice_and_a_document_that_cannot_be_read() {
        let mut differences = differences();
        differences.push(differences[0].clone());
        assert_eq!(
            check(MARKDOWN, &differences),
            ["scenario `switch-on-again` of `lamp` is listed as a known difference twice"]
        );

        let markdown = format!("{MARKDOWN}\n| B-2 | again | twice |\n");
        assert_eq!(
            check(&markdown, &[]),
            ["CHANGES.md: line 19: entry `B-2` is there twice"]
        );
        assert!(documented_scenarios("- **Scenarios:** `a`").is_err());
        assert!(documented_scenarios("### B-9\n\n- **Scenarios:** none").is_err());
    }
}
