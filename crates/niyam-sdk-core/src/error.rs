//! One error type for the whole SDK core, so every language binding maps a single
//! surface into its own idiomatic exception.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum SdkError {
    #[error("enrollment failed: {0}")]
    Enroll(String),
    #[error("control-plane request failed: {0}")]
    Http(String),
    #[error("policy error: {0}")]
    Policy(String),
    #[error("capability token error: {0}")]
    Token(String),
    #[error("gate error: {0}")]
    Gate(String),
    #[error("crypto error: {0}")]
    Crypto(String),
    #[error("serialization error: {0}")]
    Serde(String),
    #[error("audit error: {0}")]
    Audit(String),
}

pub type Result<T> = std::result::Result<T, SdkError>;
