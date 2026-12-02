//! Checks that the code of a bounded context behaves as the ESDM model under `model/` describes it.
//!
//! - [`model`] reads the model.
//! - [`inventory`], layer 1: the commands and events of an aggregate in the model are the variants of its enums.
//! - [`scenario`], layer 2: the scenarios of an aggregate's features, run against the code through an adapter, end
//!   as the model says.
//!
//! The crate knows nothing of the CQRS framework of the code: an adapter in the tests of a bounded context links
//! the two.

pub mod inventory;
pub mod model;
pub mod scenario;

pub use inventory::{assert_inventory, check_inventory, Inventory};
pub use model::Model;
pub use scenario::{run_features, Fixture, Fixtures, Message, Outcome, Report, ScenarioAdapter, Skip};
