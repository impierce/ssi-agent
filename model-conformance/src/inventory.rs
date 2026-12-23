//! Layer 1: the commands and events of an aggregate in the model are the variants of its command and event enums in
//! the code, no more and no fewer.

use crate::model::{Metadata, Model, Source, AGGREGATE_TYPE, EVENT_TYPE, RUST_TYPE};
use std::collections::BTreeMap;

/// What the code says about one aggregate.
#[derive(Debug, Clone, Copy)]
pub struct Inventory<'a> {
    pub bounded_context: &'a str,
    /// The name of the aggregate in the model.
    pub aggregate: &'a str,
    /// `Aggregate::TYPE`.
    pub aggregate_type: &'a str,
    /// The full path of the aggregate type, e.g. `std::any::type_name::<Offer>()`.
    pub aggregate_rust_type: &'a str,
    /// The full path of the command enum.
    pub command_enum: &'a str,
    /// The variant names of the command enum.
    pub command_variants: &'a [&'a str],
    /// The full path of the event enum.
    pub event_enum: &'a str,
    /// The variant names of the event enum.
    pub event_variants: &'a [&'a str],
    /// Commands of the model the code does not have, by their name in the model, each a documented difference.
    pub commands_not_in_code: &'a [&'a str],
}

/// Every way the model and `inventory` disagree, one line each; empty if they agree. Each event is expected to be
/// persisted under the name of its variant.
#[must_use]
pub fn check_inventory(model: &Model, inventory: &Inventory<'_>) -> Vec<String> {
    check_inventory_with_event_types(model, inventory, str::to_string)
}

/// [`check_inventory`] for an aggregate whose events are persisted under another name than their variant's, which
/// `event_type` gives for a variant, as `DomainEvent::event_type` does.
#[must_use]
pub fn check_inventory_with_event_types(
    model: &Model,
    inventory: &Inventory<'_>,
    event_type: fn(&str) -> String,
) -> Vec<String> {
    let Inventory {
        bounded_context,
        aggregate,
        ..
    } = *inventory;
    let mut problems = Vec::new();

    match model.aggregate(bounded_context, aggregate) {
        Ok(found) => {
            expect_annotation(
                &mut problems,
                &format!("aggregate `{aggregate}`"),
                &found.source,
                &found.metadata,
                AGGREGATE_TYPE,
                inventory.aggregate_type,
            );
            expect_annotation(
                &mut problems,
                &format!("aggregate `{aggregate}`"),
                &found.source,
                &found.metadata,
                RUST_TYPE,
                inventory.aggregate_rust_type,
            );
        }
        Err(error) => problems.push(error.0),
    }

    for name in inventory.commands_not_in_code {
        if !model
            .commands_of(bounded_context, aggregate)
            .any(|command| command.name == *name)
        {
            problems.push(format!(
                "command `{name}` is listed as not in the code, but the model has no such command"
            ));
        }
    }
    let commands = model
        .commands_of(bounded_context, aggregate)
        .filter(|command| !inventory.commands_not_in_code.contains(&command.name.as_str()))
        .map(|command| (command.name.as_str(), &command.metadata, &command.source));
    compare(
        &mut problems,
        "command",
        inventory.command_enum,
        inventory.command_variants,
        commands,
        |_, _, _, _| {},
    );

    let events = model
        .events_of(bounded_context, aggregate)
        .map(|event| (event.name.as_str(), &event.metadata, &event.source));
    compare(
        &mut problems,
        "event",
        inventory.event_enum,
        inventory.event_variants,
        events,
        |problems, name, metadata, variant| {
            let persisted = event_type(variant);
            match metadata.annotations.get(EVENT_TYPE) {
                Some(annotated) if *annotated == persisted => {}
                Some(annotated) => problems.push(format!(
                    "event `{name}`: `{EVENT_TYPE}` is `{annotated}`, but its variant `{variant}` is persisted as `{persisted}`"
                )),
                None => problems.push(format!("event `{name}` has no `{EVENT_TYPE}` annotation")),
            }
        },
    );

    problems
}

/// Panics with every way the model and `inventory` disagree.
///
/// # Panics
///
/// If they disagree.
pub fn assert_inventory(model: &Model, inventory: &Inventory<'_>) {
    let problems = check_inventory(model, inventory);
    assert!(
        problems.is_empty(),
        "model and code disagree on aggregate `{}` of `{}`:\n  - {}",
        inventory.aggregate,
        inventory.bounded_context,
        problems.join("\n  - ")
    );
}

/// Panics with every way the model and `inventory` disagree, for events persisted under the name `event_type` gives
/// (see [`check_inventory_with_event_types`]).
///
/// # Panics
///
/// If they disagree.
pub fn assert_inventory_with_event_types(model: &Model, inventory: &Inventory<'_>, event_type: fn(&str) -> String) {
    let problems = check_inventory_with_event_types(model, inventory, event_type);
    assert!(
        problems.is_empty(),
        "model and code disagree on aggregate `{}` of `{}`:\n  - {}",
        inventory.aggregate,
        inventory.bounded_context,
        problems.join("\n  - ")
    );
}

/// [`check_inventory`] for an aggregate whose event enum has variants the model deliberately leaves out, such as one
/// no command publishes, which `esdm lint` warns about. Each of `unmodelled_events` must be a variant of the event enum
/// and must not be in the model; the other variants are compared as [`check_inventory`] compares them.
#[must_use]
pub fn check_inventory_except(model: &Model, inventory: &Inventory<'_>, unmodelled_events: &[&str]) -> Vec<String> {
    let event_variants: Vec<&str> = inventory
        .event_variants
        .iter()
        .copied()
        .filter(|variant| !unmodelled_events.contains(variant))
        .collect();
    let mut problems = check_inventory(
        model,
        &Inventory {
            event_variants: &event_variants,
            ..*inventory
        },
    );
    for variant in unmodelled_events {
        if !inventory.event_variants.contains(variant) {
            problems.push(format!(
                "event variant `{}::{variant}` is listed as left out of the model, but the code has no such variant",
                inventory.event_enum
            ));
        }
    }
    problems
}

/// Panics with every way the model and `inventory` disagree, apart from `unmodelled_events` (see
/// [`check_inventory_except`]).
///
/// # Panics
///
/// If they disagree.
pub fn assert_inventory_except(model: &Model, inventory: &Inventory<'_>, unmodelled_events: &[&str]) {
    let problems = check_inventory_except(model, inventory, unmodelled_events);
    assert!(
        problems.is_empty(),
        "model and code disagree on aggregate `{}` of `{}`:\n  - {}",
        inventory.aggregate,
        inventory.bounded_context,
        problems.join("\n  - ")
    );
}

fn expect_annotation(
    problems: &mut Vec<String>,
    what: &str,
    source: &Source,
    metadata: &Metadata,
    key: &str,
    expected: &str,
) {
    match metadata.annotations.get(key) {
        Some(value) if value == expected => {}
        Some(value) => problems.push(format!(
            "{what} ({source}): `{key}` is `{value}`, the code has `{expected}`"
        )),
        None => problems.push(format!(
            "{what} ({source}) has no `{key}` annotation, the code has `{expected}`"
        )),
    }
}

fn compare<'a>(
    problems: &mut Vec<String>,
    kind: &str,
    enum_path: &str,
    code_variants: &[&str],
    model_items: impl Iterator<Item = (&'a str, &'a Metadata, &'a Source)>,
    mut check_item: impl FnMut(&mut Vec<String>, &str, &Metadata, &str),
) {
    let mut in_model: BTreeMap<String, String> = BTreeMap::new();
    for (name, metadata, source) in model_items {
        let Some(rust_type) = metadata.annotations.get(RUST_TYPE) else {
            problems.push(format!("{kind} `{name}` ({source}) has no `{RUST_TYPE}` annotation"));
            continue;
        };
        let (path, variant) = rust_type.rsplit_once("::").unwrap_or(("", rust_type.as_str()));
        if path != enum_path {
            problems.push(format!(
                "{kind} `{name}`: `{RUST_TYPE}` `{rust_type}` is not a variant of `{enum_path}`"
            ));
        }
        if let Some(other) = in_model.insert(variant.to_string(), name.to_string()) {
            problems.push(format!(
                "{kind}s `{other}` and `{name}` of the model both stand for `{variant}`"
            ));
        }
        check_item(problems, name, metadata, variant);
    }

    for variant in code_variants {
        if !in_model.contains_key(*variant) {
            problems.push(format!(
                "{kind} variant `{enum_path}::{variant}` is in the code but not in the model"
            ));
        }
    }
    for (variant, name) in &in_model {
        if !code_variants.contains(&variant.as_str()) {
            problems.push(format!(
                "{kind} `{name}` is in the model as `{variant}`, but `{enum_path}` has no such variant"
            ));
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
metadata:
  annotations:
    unicore.rust-type: lighting::Lamp
    unicore.aggregate-type: lamp
---
kind: command
name: switch-on
scope: { domain: home, boundedContext: lighting, aggregate: lamp }
metadata:
  annotations:
    unicore.rust-type: lighting::LampCommand::SwitchOn
---
kind: command
name: dim
scope: { domain: home, boundedContext: lighting, aggregate: lamp }
metadata:
  annotations:
    unicore.rust-type: lighting::LampCommand::Dim
---
kind: event
name: switched-on
scope: { domain: home, boundedContext: lighting, aggregate: lamp }
metadata:
  annotations:
    unicore.rust-type: lighting::LampEvent::SwitchedOn
    unicore.event-type: SwitchedOn
";

    fn model(text: &str) -> Model {
        let mut model = Model::default();
        model.add_file(Path::new("lamp.esdm.yaml"), text).unwrap();
        model
    }

    fn inventory<'a>(commands: &'a [&'a str], events: &'a [&'a str]) -> Inventory<'a> {
        Inventory {
            bounded_context: "lighting",
            aggregate: "lamp",
            aggregate_type: "lamp",
            aggregate_rust_type: "lighting::Lamp",
            command_enum: "lighting::LampCommand",
            command_variants: commands,
            event_enum: "lighting::LampEvent",
            event_variants: events,
            commands_not_in_code: &[],
        }
    }

    #[test]
    fn skips_the_commands_listed_as_not_in_the_code() {
        let mut lacking = inventory(&["SwitchOn"], &["SwitchedOn"]);
        lacking.commands_not_in_code = &["dim"];
        assert_eq!(check_inventory(&model(MODEL), &lacking), Vec::<String>::new());
        lacking.commands_not_in_code = &["dim", "blink"];
        assert_eq!(
            check_inventory(&model(MODEL), &lacking),
            ["command `blink` is listed as not in the code, but the model has no such command"]
        );
    }

    #[test]
    fn accepts_a_matching_inventory() {
        assert_eq!(
            check_inventory(&model(MODEL), &inventory(&["Dim", "SwitchOn"], &["SwitchedOn"])),
            Vec::<String>::new()
        );
    }

    #[test]
    fn names_what_is_missing_on_which_side() {
        let problems = check_inventory(&model(MODEL), &inventory(&["SwitchOn", "SwitchOff"], &["SwitchedOn"]));

        assert_eq!(
            problems,
            [
                "command variant `lighting::LampCommand::SwitchOff` is in the code but not in the model",
                "command `dim` is in the model as `Dim`, but `lighting::LampCommand` has no such variant",
            ]
        );
    }

    #[test]
    fn checks_event_type_and_aggregate_type() {
        let text = MODEL
            .replace("unicore.event-type: SwitchedOn", "unicore.event-type: TurnedOn")
            .replace("unicore.aggregate-type: lamp", "unicore.aggregate-type: light");
        let problems = check_inventory(&model(&text), &inventory(&["Dim", "SwitchOn"], &["SwitchedOn"]));

        assert_eq!(
            problems,
            [
                "aggregate `lamp` (lamp.esdm.yaml, document 1): `unicore.aggregate-type` is `light`, the code has `lamp`",
                "event `switched-on`: `unicore.event-type` is `TurnedOn`, but its variant `SwitchedOn` is persisted as `SwitchedOn`",
            ]
        );
    }

    #[test]
    fn refuses_a_variant_of_another_enum_and_a_missing_annotation() {
        let text = MODEL
            .replace("lighting::LampCommand::Dim", "lighting::OtherCommand::Dim")
            .replace("    unicore.rust-type: lighting::LampEvent::SwitchedOn\n", "");
        let problems = check_inventory(&model(&text), &inventory(&["Dim", "SwitchOn"], &["SwitchedOn"]));

        assert_eq!(
            problems,
            [
                "command `dim`: `unicore.rust-type` `lighting::OtherCommand::Dim` is not a variant of `lighting::LampCommand`",
                "event `switched-on` (lamp.esdm.yaml, document 4) has no `unicore.rust-type` annotation",
                "event variant `lighting::LampEvent::SwitchedOn` is in the code but not in the model",
            ]
        );
    }

    #[test]
    fn leaves_out_the_listed_events_only() {
        let text = MODEL.to_string()
            + r"
---
kind: event
name: switched-off
scope: { domain: home, boundedContext: lighting, aggregate: lamp }
metadata:
  annotations:
    unicore.rust-type: lighting::LampEvent::SwitchedOff
    unicore.event-type: SwitchedOff
";
        let commands = ["Dim", "SwitchOn"];

        assert_eq!(
            check_inventory_except(
                &model(MODEL),
                &inventory(&commands, &["SwitchedOn", "Broken"]),
                &["Broken"]
            ),
            Vec::<String>::new()
        );
        assert_eq!(
            check_inventory_except(
                &model(&text),
                &inventory(&commands, &["SwitchedOn", "SwitchedOff"]),
                &["SwitchedOff", "Unplugged"]
            ),
            [
                "event `switched-off` is in the model as `SwitchedOff`, but `lighting::LampEvent` has no such variant",
                "event variant `lighting::LampEvent::Unplugged` is listed as left out of the model, but the code has no such variant",
            ]
        );
    }

    #[test]
    #[should_panic(expected = "command variant `lighting::LampCommand::SwitchOff` is in the code but not in the model")]
    fn assert_inventory_panics_with_the_problems() {
        assert_inventory(
            &model(MODEL),
            &inventory(&["Dim", "SwitchOn", "SwitchOff"], &["SwitchedOn"]),
        );
    }
}
