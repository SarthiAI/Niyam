//! Lipi error type.

use thiserror::Error;

/// Errors from parsing or compiling a Lipi policy source.
#[derive(Debug, Error)]
pub enum LipiError {
    /// The source could not be parsed (bad TOML or an unknown key).
    #[error("policy source parse error: {0}")]
    Parse(String),

    /// The source parsed but failed typechecking. Carries the errors.
    #[error("policy source has {} error(s)", .0.len())]
    Check(Vec<crate::diagnostics::Diagnostic>),

    /// A backend failed to emit its artifact.
    #[error("compile error: {0}")]
    Compile(String),
}

/// Lipi result alias.
pub type Result<T> = std::result::Result<T, LipiError>;
