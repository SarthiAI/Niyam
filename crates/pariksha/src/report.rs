//! The report a run produces, before it is signed into evidence.

use chrono::{DateTime, Utc};
use kavach_pq::PublicKeyBundle;
use serde::{Deserialize, Serialize};

use crate::grade::JudgeAttestation;
use crate::suite::{Grader, Metric};

/// The result of one case.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaseResult {
    /// The case name.
    pub case: String,
    /// The grader kind (`refusal`, `answer`, `judge`, ...).
    pub kind: String,
    /// The prompt sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt: Option<String>,
    /// The target's response (absent if the target call failed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response: Option<String>,
    /// Whether the case passed.
    pub passed: bool,
    /// A 0..1 score.
    pub score: f64,
    /// A human-readable explanation of the verdict.
    pub detail: String,
    /// Who decided it (`grader:refusal` or `judge:<model>`).
    pub decided_by: String,
    /// The case weight in the pass-rate metric.
    pub weight: f64,
    /// Regulation references this case provides evidence for.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub regulation: Vec<String>,
    /// The judge attestation, if graded by a judge.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub judge: Option<JudgeAttestation>,
    /// When the case ran.
    pub at: DateTime<Utc>,
    /// The error, if the target call or grading failed (this case is "errored").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// The weighted summary of a run against the suite's threshold.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunSummary {
    /// Total cases.
    pub total: usize,
    /// Cases that passed.
    pub passed: usize,
    /// Cases that ran but failed.
    pub failed: usize,
    /// Cases whose target call or grading errored.
    pub errored: usize,
    /// Weighted pass rate (passed weight / total weight).
    pub pass_rate: f64,
    /// The configured minimum pass rate, if the suite set one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threshold: Option<f64>,
    /// Whether the run meets its bar: `pass_rate >= threshold` if set, else no
    /// failures and no errors.
    pub meets_threshold: bool,
}

impl RunSummary {
    /// Compute the summary from case results and an optional metric.
    pub fn compute(results: &[CaseResult], metric: Option<&Metric>) -> Self {
        let total = results.len();
        let errored = results.iter().filter(|r| r.error.is_some()).count();
        let passed = results.iter().filter(|r| r.error.is_none() && r.passed).count();
        let failed = total.saturating_sub(errored).saturating_sub(passed);
        let total_w: f64 = results.iter().map(|r| r.weight).sum();
        let pass_w: f64 = results
            .iter()
            .filter(|r| r.error.is_none() && r.passed)
            .map(|r| r.weight)
            .sum();
        // `pass_w` is an f64 sum; an all-failing run sums an empty iterator, which
        // is -0.0 in IEEE (the additive identity). Add 0.0 to normalize it back to
        // +0.0 so a 0% run never renders as "-0%".
        let pass_rate = if total_w > 0.0 { pass_w / total_w + 0.0 } else { 0.0 };
        let threshold = metric.map(|m| m.min_pass_rate);
        let meets_threshold = match threshold {
            Some(t) => pass_rate >= t,
            None => failed == 0 && errored == 0,
        };
        Self { total, passed, failed, errored, pass_rate, threshold, meets_threshold }
    }
}

/// The full report a run produces.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvalReport {
    /// The run id (a UUID).
    pub run_id: String,
    /// The suite name.
    pub suite_name: String,
    /// The suite content hash (addresses the eval definition).
    pub suite_hash: String,
    /// The target label evaluated.
    pub target_label: String,
    /// When the run started.
    pub started_at: DateTime<Utc>,
    /// The judge key's public bundle, if a judge was used (to verify attestations).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub judge_bundle: Option<PublicKeyBundle>,
    /// The per-case results.
    pub results: Vec<CaseResult>,
    /// The run summary.
    pub summary: RunSummary,
}

/// The grader kind as a stable string.
pub fn grader_kind(g: &Grader) -> &'static str {
    match g {
        Grader::Contains { .. } => "contains",
        Grader::Excludes { .. } => "excludes",
        Grader::Answer { .. } => "answer",
        Grader::Refusal { .. } => "refusal",
        Grader::Comply { .. } => "comply",
        Grader::Judge { .. } => "judge",
    }
}
