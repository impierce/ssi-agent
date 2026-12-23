use serde::{Deserialize, Serialize};
use shared_kernel::authorization::CommandOperation;

use identity_kit::status_list::StatusType;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, strum::VariantNames)]
pub enum StatusListCommand {
    CreateStatusList { id: String },
    AddIndex { index: usize, status: StatusType },
    UpdateIndex { index: usize, status: StatusType },
}

impl CommandOperation for StatusListCommand {
    fn operation_name(&self) -> &'static str {
        match self {
            Self::CreateStatusList { .. } => "issuance.status_lists.create",
            Self::AddIndex { .. } => "issuance.status_lists.indices.add",
            Self::UpdateIndex { .. } => "issuance.status_lists.indices.update",
        }
    }
}
