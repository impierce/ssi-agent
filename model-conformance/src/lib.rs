//! Checks that the code of a bounded context behaves as the ESDM model under `model/` describes it.
//!
//! - [`model`] reads the model.
//! - [`inventory`], layer 1: the commands and events of an aggregate in the model are the variants of its enums.
//! - [`scenario`], layer 2: the scenarios of an aggregate's features, run against the code through an adapter, end
//!   as the model says.
//! - [`read_model`], layer 3: the scenarios of a read model's features, run against the code through an adapter,
//!   answer as the model says.
//! - [`differences`]: scenarios on which an implementation shows a documented difference from the model instead.
//! - [`coverage`]: what the model holds that no test runs.
//! - [`scenario_data`]: the data of the scenarios against the schemas of the model.
//! - [`schema_keys`]: the schemas of the model hold JSON Schema keywords only.
//!
//! The crate knows nothing of the CQRS framework of the code: an adapter in the tests of a bounded context links
//! the two.

pub mod coverage;
pub mod differences;
pub mod inventory;
pub mod model;
pub mod read_model;
pub mod scenario;
pub mod scenario_data;
pub mod schema_keys;

pub use coverage::{assert_coverage, check_coverage, Tested};
pub use differences::{assert_documented, check_documented, Deviation, KnownDifference};
pub use inventory::{
    assert_inventory, assert_inventory_except, assert_inventory_with_event_types, check_inventory,
    check_inventory_except, check_inventory_with_event_types, Inventory,
};
pub use model::Model;
pub use read_model::{run_read_model_features, ReadModelAdapter, ScopedMessage};
pub use scenario::{run_features, Fixture, Fixtures, Message, Outcome, Report, ScenarioAdapter};
pub use scenario_data::{assert_scenario_data, check_scenario_data};
pub use schema_keys::{assert_schema_keys, check_schema_keys};
