use thiserror::Error;

#[derive(Error, Debug, strum::VariantNames)]
pub enum AccessTokenError {}
