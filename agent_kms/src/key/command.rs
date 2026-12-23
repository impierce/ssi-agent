use crate::key::aggregate::KeyReference;
use shared_kernel::authorization::CommandOperation;
use strum::EnumDiscriminants;

/// What the `Key` aggregate is asked to record. A key is recorded once, by `CreateKey` or `ImportKey`, and deleted
/// once; any other order is refused.
#[derive(Debug, EnumDiscriminants)]
#[strum_discriminants(name(KeyOperation))]
pub enum KeyCommand {
    /// Records a key this instance has just created in its provider.
    CreateKey { reference: KeyReference },
    /// Records a key that already existed in its provider.
    ImportKey { reference: KeyReference },
    /// Records that the key is being deleted: it is taken out of what it is published in, and isn't published again.
    StartKeyDeletion,
    /// Records that the key was deleted from its provider.
    DeleteKey,
}

/// A key command's operation is known before its reference is: a key is authorized on its own id before its
/// provider creates or looks it up.
impl CommandOperation for KeyOperation {
    fn operation_name(&self) -> &'static str {
        match self {
            Self::CreateKey => "kms.keys.create",
            Self::ImportKey => "kms.keys.import",
            Self::StartKeyDeletion | Self::DeleteKey => "kms.keys.delete",
        }
    }
}

impl CommandOperation for KeyCommand {
    fn operation_name(&self) -> &'static str {
        KeyOperation::from(self).operation_name()
    }
}
