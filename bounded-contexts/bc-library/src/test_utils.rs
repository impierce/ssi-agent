//! Helpers for the tests of this crate and of the crates that run the library context (feature `test_utils`): a
//! template with nested objects, lists and tables as a form builder writes it, and claims that satisfy it.

use crate::values::PropertyAttribute;
use std::collections::HashMap;

/// The fixture: `schema`, `schemaPropertiesAttributes` and `claims`.
fn structured_template_fixture() -> serde_json::Value {
    serde_json::from_str(include_str!("structured_template_fixture.json"))
        .expect("structured_template_fixture.json must be valid JSON")
}

#[must_use]
pub fn structured_schema() -> serde_json::Value {
    structured_template_fixture()["schema"].clone()
}

/// # Panics
///
/// If the fixture's attributes are no property attributes.
#[must_use]
pub fn structured_schema_properties_attributes() -> HashMap<String, PropertyAttribute> {
    serde_json::from_value(structured_template_fixture()["schemaPropertiesAttributes"].clone())
        .expect("the fixture's attributes must be property attributes")
}

#[must_use]
pub fn structured_claims() -> serde_json::Value {
    structured_template_fixture()["claims"].clone()
}
