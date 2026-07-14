//! # Lipi
//!
//! One typed policy source, typechecked and compiled to what each plane enforces.
//!
//! Security authors a single [`source::LipiSource`] (a higher-level, ergonomic
//! policy document). Lipi [`check`]s it - catching duplicate names, unknown group
//! and role references, malformed durations, and shadowed / unreachable rules -
//! and [`compile`]s it to the Kavach policy artifact (the shared
//! `niyam_types::policy::PolicySet`, what nodes enforce) plus Marg budget/route
//! blocks and a per-rule regulation sidecar for Pramana (P07). The control plane
//! compiles centrally and distributes the compiled artifact; nodes never load a
//! hand-edited output.

pub mod backends;
pub mod check;
pub mod compile;
pub mod diagnostics;
pub mod diff;
pub mod error;
pub mod source;

pub use backends::{to_rego, to_review_doc, validate_rego};
pub use check::check;
pub use compile::{compile, Compiled, MargBlocks, RegulationEntry};
pub use diagnostics::{Diagnostic, Severity};
pub use diff::{diff, PolicyDiff};
pub use error::{LipiError, Result};
pub use source::LipiSource;
