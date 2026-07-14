//! Compile diagnostics: typed, machine-readable errors and warnings.

use serde::{Deserialize, Serialize};

/// How serious a diagnostic is. Any `Error` fails the compile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Blocks compilation.
    Error,
    /// Advisory; compilation still succeeds.
    Warning,
}

/// One diagnostic about the policy source.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Diagnostic {
    /// Error or warning.
    pub severity: Severity,
    /// A short machine code (e.g. `duplicate-rule`, `unreachable`).
    pub code: String,
    /// The rule this concerns, if any.
    pub rule: Option<String>,
    /// Human-readable explanation.
    pub message: String,
}

impl Diagnostic {
    /// A blocking error.
    pub fn error(code: &str, rule: Option<&str>, message: impl Into<String>) -> Self {
        Self {
            severity: Severity::Error,
            code: code.to_string(),
            rule: rule.map(|s| s.to_string()),
            message: message.into(),
        }
    }

    /// An advisory warning.
    pub fn warning(code: &str, rule: Option<&str>, message: impl Into<String>) -> Self {
        Self {
            severity: Severity::Warning,
            code: code.to_string(),
            rule: rule.map(|s| s.to_string()),
            message: message.into(),
        }
    }

    /// Whether this is an error.
    pub fn is_error(&self) -> bool {
        self.severity == Severity::Error
    }
}

/// Whether a slice of diagnostics contains any error.
pub fn any_error(diags: &[Diagnostic]) -> bool {
    diags.iter().any(Diagnostic::is_error)
}
