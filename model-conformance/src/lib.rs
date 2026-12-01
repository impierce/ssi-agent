//! Checks that the code of a bounded context behaves as the ESDM model under `model/` describes it.
//!
//! - [`model`] reads the model.
//! - [`inventory`], layer 1: the commands and events of an aggregate in the model are the variants of its enums.

pub mod inventory;
pub mod model;

pub use inventory::{assert_inventory, check_inventory, Inventory};
pub use model::Model;
