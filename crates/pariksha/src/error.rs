//! Pariksha error type.

use thiserror::Error;

/// Errors from loading suites, calling targets, grading, and signing/verifying
/// evaluation evidence.
#[derive(Debug, Error)]
pub enum ParikshaError {
    /// A suite (or bundle) could not be parsed.
    #[error("parse error: {0}")]
    Parse(String),

    /// A target endpoint call failed (transport, non-2xx, or malformed response).
    #[error("target error: {0}")]
    Target(String),

    /// A grader could not be run (e.g. a judge grader with no judge configured).
    #[error("grading error: {0}")]
    Grade(String),

    /// Signing the evidence chain failed.
    #[error("signing error: {0}")]
    Signing(String),

    /// Evidence verification failed (chain integrity or a judge attestation).
    #[error("verification failed: {0}")]
    Verification(String),

    /// Serialization / canonicalization problem.
    #[error("serialization error: {0}")]
    Serialization(String),

    /// A configuration problem (missing target, missing API key env, ...).
    #[error("configuration error: {0}")]
    Config(String),
}

/// Pariksha result alias.
pub type Result<T> = std::result::Result<T, ParikshaError>;
