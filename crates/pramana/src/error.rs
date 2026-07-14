//! Pramana error type.

use thiserror::Error;

/// Errors from building, signing, and verifying compliance bundles.
#[derive(Debug, Error)]
pub enum PramanaError {
    /// An unknown framework id was requested.
    #[error("unknown framework: {0}")]
    UnknownFramework(String),

    /// A custom framework failed to parse or validate.
    #[error("invalid framework: {0}")]
    Framework(String),

    /// Signing the bundle failed.
    #[error("signing error: {0}")]
    Signing(String),

    /// Bundle verification failed (top-level signature or an embedded chain proof).
    #[error("verification failed: {0}")]
    Verification(String),

    /// Serialization / canonicalization problem.
    #[error("serialization error: {0}")]
    Serialization(String),
}

/// Pramana result alias.
pub type Result<T> = std::result::Result<T, PramanaError>;
