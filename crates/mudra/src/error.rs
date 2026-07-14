//! Mudra error type.

use thiserror::Error;

/// Errors from agent identity, capability tokens, and the dispatch guard.
#[derive(Debug, Error)]
pub enum MudraError {
    /// A capability token failed cryptographic verification.
    #[error("token verification failed: {0}")]
    Verification(String),

    /// A capability token is expired or not yet valid.
    #[error("token is not valid at this time: {0}")]
    Expiry(String),

    /// An attenuation layer tried to widen (rather than narrow) the capability.
    #[error("attenuation must narrow, not widen: {0}")]
    Attenuation(String),

    /// The requested action is outside the token's granted scope.
    #[error("action out of scope: {0}")]
    OutOfScope(String),

    /// The token has been revoked.
    #[error("token revoked: {0}")]
    Revoked(String),

    /// A signing operation failed.
    #[error("signing failed: {0}")]
    Signing(String),

    /// Key material or DID encoding problem.
    #[error("identity error: {0}")]
    Identity(String),

    /// Serialization / canonicalization problem.
    #[error("serialization error: {0}")]
    Serialization(String),

    /// A policy or gate problem when building the enforcement context.
    #[error("gate error: {0}")]
    Gate(String),
}

/// Mudra result alias.
pub type Result<T> = std::result::Result<T, MudraError>;
