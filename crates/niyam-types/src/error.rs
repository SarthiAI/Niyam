//! The crate's unified error type.

/// Errors raised while parsing, re-serializing, or verifying Niyam contracts.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A value could not be (de)serialized.
    #[error("serialization error: {0}")]
    Serialization(String),

    /// A textual value (UUID, timestamp, TOML) could not be parsed.
    #[error("parse error: {0}")]
    Parse(String),

    /// A cryptographic signature did not verify.
    #[error("signature verification failed: {0}")]
    Verification(String),

    /// The audit hash chain is broken (bad link, index, mode mix, or hash).
    #[error("audit chain broken at index {index}: {reason}")]
    ChainBroken {
        /// 0-based index of the offending entry.
        index: u64,
        /// Why the chain is considered broken.
        reason: String,
    },

    /// A policy artifact could not be modeled.
    #[error("policy error: {0}")]
    Policy(String),
}

/// Convenience alias for results in this crate.
pub type Result<T> = std::result::Result<T, Error>;
