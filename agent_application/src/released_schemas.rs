//! The event schemas as released, `model/released-schemas.json`, against those the contexts register at their start.
//!
//! `EventSourcingDB` keeps a registered schema for good, and the start of a context fails when the schema it registers
//! for an event type differs from the one the database holds. The snapshot is one file for all contexts, checked here,
//! in the one crate that depends on every context: the holder context derives its schemas and has no `schemas.json`
//! to compare with.

use architecturekit::EventSchema;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::PathBuf;

fn snapshot_path() -> PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../model/released-schemas.json")
}

/// The schema every context registers, by event type.
fn registered_schemas() -> BTreeMap<String, Value> {
    let contexts: [Vec<EventSchema>; 8] = [
        bc_authorization::facade::schemas(),
        bc_event_publishing::facade::schemas(),
        bc_holder::facade::schemas(),
        bc_identity::facade::schemas(),
        bc_issuance::facade::schemas(),
        bc_key_management::facade::schemas(),
        bc_library::facade::schemas(),
        bc_verification::facade::schemas(),
    ];
    let mut registered = BTreeMap::new();
    for schema in contexts.into_iter().flatten() {
        let earlier = registered.insert(schema.event_type().to_string(), schema.schema().clone());
        assert!(earlier.is_none(), "two contexts register `{}`", schema.event_type());
    }
    registered
}

/// The event types of `released` whose schema is not the one of `registered`, and those `registered` has no longer.
fn changed_or_removed(released: &BTreeMap<String, Value>, registered: &BTreeMap<String, Value>) -> Vec<String> {
    released
        .iter()
        .filter(|(event_type, schema)| registered.get(*event_type) != Some(schema))
        .map(|(event_type, _)| event_type.clone())
        .collect()
}

/// An event type that is in the snapshot keeps its schema. Event types the snapshot does not have yet pass.
#[test]
fn released_event_schemas_are_unchanged() {
    let released: BTreeMap<String, Value> =
        serde_json::from_str(&std::fs::read_to_string(snapshot_path()).unwrap()).unwrap();
    assert!(!released.is_empty());

    let changed = changed_or_removed(&released, &registered_schemas());
    assert!(
        changed.is_empty(),
        "The schema of these event types differs from `model/released-schemas.json`, or the type is gone: \
         {changed:?}. A database that holds the released schema refuses the start of this version. Either introduce \
         a new event type and keep the released one, or run `cargo test -p agent_application \
         write_released_schemas -- --ignored` and state in the migration guide of the release that databases have \
         to be set up anew."
    );
}

#[test]
#[ignore = "writes the tracked snapshot of the released schemas; run explicitly for a release, or when a released \
            schema changes by decision"]
fn write_released_schemas() {
    let mut snapshot = serde_json::to_string_pretty(&registered_schemas()).unwrap();
    snapshot.push('\n');
    std::fs::write(snapshot_path(), snapshot).unwrap();
}

#[test]
fn a_changed_and_a_removed_schema_are_found_and_a_new_event_type_is_not() {
    let schema = |member: &str| serde_json::json!({ "type": "object", "required": [member] });
    let released = BTreeMap::from([
        ("kept".to_string(), schema("id")),
        ("changed".to_string(), schema("id")),
        ("removed".to_string(), schema("id")),
    ]);
    let registered = BTreeMap::from([
        ("kept".to_string(), schema("id")),
        ("changed".to_string(), schema("name")),
        ("new".to_string(), schema("id")),
    ]);

    assert_eq!(changed_or_removed(&released, &registered), ["changed", "removed"]);
}
