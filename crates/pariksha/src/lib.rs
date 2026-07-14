//! # Pariksha
//!
//! The eval harness: run suites against models and agents and sign the results
//! into the shared post-quantum audit chain, so there is tamper-proof evidence a
//! model behaves, refuses what it should, and has not drifted. This is pillar 6.
//!
//! ## Shape
//!
//! - [`suite`]: a typed, content-addressable eval [`Suite`] of [`Case`]s. Each
//!   case sends a prompt to a target and is decided by a [`Grader`]: deterministic
//!   `contains` / `excludes` / `answer` (capability) / `refusal` (behavioral) /
//!   `comply`, plus an `llm_judge` whose verdict is signed **separately** under a
//!   distinct judge key. A suite may set a metric threshold (a minimum pass rate).
//! - [`target`]: a transport-agnostic [`Target`] with adapters for an
//!   OpenAI-compatible endpoint (covers local models, vLLM, Ollama, and the Niyam
//!   gateway itself), Anthropic, a generic agent endpoint, and a deterministic
//!   in-process `mock` for CI / air-gapped runs.
//! - [`refusal`]: generate "should refuse" cases from a Lipi policy source's
//!   refuse rules, carrying each rule's regulation references into the evidence.
//! - [`report`]: the [`EvalReport`] a run produces.
//! - [`evidence`]: sign a report into a real `kavach_pq::SignedAuditChain` (one
//!   signed, hash-linked entry per case) and [`verify_bundle`] it back. The
//!   control plane re-verifies the exact same way it re-verifies node audit.
//!
//! ## Determinism boundary
//!
//! The harness is deterministic; the only model in the loop is at the edge - the
//! target under test, and (optionally) the LLM judge, whose non-deterministic
//! verdict is quarantined behind its own signature. Nothing here runs in the
//! runtime governance hot path.

#![forbid(unsafe_code)]

pub mod error;
pub mod evidence;
pub mod grade;
pub mod refusal;
pub mod report;
pub mod run;
pub mod suite;
pub mod target;

pub use error::{ParikshaError, Result};
pub use evidence::{sign_report, verify_bundle, EvidenceBundle};
pub use grade::{grade_case, Grade, JudgeAttestation};
pub use refusal::refusal_suite_from_lipi;
pub use report::{grader_kind, CaseResult, EvalReport, RunSummary};
pub use run::run_suite;
pub use suite::{Case, Grader, Metric, Suite, SuiteMeta};
pub use target::{build_target, Completion, Target, TargetSpec};

/// Lowercase hex encoding (two chars per byte).
pub(crate) fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}
