use identity_kit::status_list::StatusListError as TokenStatusListError;
use thiserror::Error;

#[derive(Error, Debug, strum::VariantNames)]
pub enum StatusListError {
    #[error("Status list aggregate not found")]
    AggregateNotFound,
    #[error("Index `{0}` is already used")]
    IndexAlreadyUsed(usize),
    #[error("Index `{0}` is outside the status list")]
    IndexOutOfRange(usize),
    #[error("Failed to set index `{0}` due to error: {1}")]
    FailedToSetIndex(usize, String),
    #[error("Failed to encode the status list token as JWT.")]
    JwtEncodeError,
    #[error("Failed to encode and compress the status list claim: {0:?}")]
    StatusListEncodingError(TokenStatusListError),
    #[error("Status list not found for the provided id: {0}")]
    StatusListNotFound(String),
    #[error("Error querying the status list")]
    StatusListQueryError,
    #[error("Failed to parse the `sub` url for the status list")]
    StatusListUrlParsingError,
}
