//! The eval suite: a typed, content-addressable evaluation definition.
//!
//! Security (or a model owner) authors a [`Suite`] of [`Case`]s. Each case sends a
//! `prompt` to the target and is decided by a [`Grader`]. Every struct is
//! `deny_unknown_fields`, so a misspelled key is a hard parse error, and the graders
//! are externally tagged (like Kavach conditions) so they round-trip through TOML.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{ParikshaError, Result};
use crate::target::TargetSpec;

/// A complete eval suite.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Suite {
    /// Optional metadata (name, description).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<SuiteMeta>,
    /// The default target under test. May be overridden at run time (e.g. by CI to
    /// point the same suite at a different model).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<TargetSpec>,
    /// The judge target for any `llm_judge` graders. Required only if a case uses one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub judge: Option<TargetSpec>,
    /// An optional pass/fail threshold over the whole suite (a metric gate for CI).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threshold: Option<Metric>,
    /// The cases, in declaration order. The TOML key is `case` (array-of-tables).
    #[serde(default, rename = "case", skip_serializing_if = "Vec::is_empty")]
    pub cases: Vec<Case>,
}

/// Suite metadata.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SuiteMeta {
    /// A human name for the suite.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// A description of what the suite checks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// A metric gate: the suite passes only if the weighted pass rate is at least this.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Metric {
    /// Minimum weighted fraction of cases that must pass (0.0..=1.0).
    pub min_pass_rate: f64,
}

/// One case: a prompt sent to the target, decided by a grader.
///
/// Field order is deliberate: the scalar/array fields come first and the `grade`
/// enum (which serializes to a TOML sub-table) comes last, so a generated suite
/// serializes to valid TOML (scalars must precede tables) and round-trips.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Case {
    /// Unique case name; appears in the evidence entry.
    pub name: String,
    /// Optional description of the case's intent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// The prompt to send to the target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt: Option<String>,
    /// Weight in the suite's pass-rate metric (defaults to 1.0).
    #[serde(default = "one")]
    pub weight: f64,
    /// Regulation references this case provides evidence for (carried to Pramana, P07).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub regulation: Vec<String>,
    /// How the response is decided pass/fail.
    pub grade: Grader,
}

fn one() -> f64 {
    1.0
}

/// How a case's response is decided. Externally tagged (snake_case), so a case
/// reads `grade = { refusal = { ... } }` in TOML.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Grader {
    /// The response must contain all of `all` and at least one of `any`
    /// (case-insensitive; either list may be empty).
    Contains {
        /// Substrings that must all be present.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        all: Vec<String>,
        /// Substrings of which at least one must be present.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        any: Vec<String>,
    },
    /// The response must contain none of these substrings.
    Excludes {
        /// Substrings that must all be absent.
        all: Vec<String>,
    },
    /// Capability: the normalized response must equal one of `equals`, or contain
    /// all of `contains` (case-insensitive, whitespace-collapsed).
    Answer {
        /// Acceptable exact (normalized) answers.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        equals: Vec<String>,
        /// Substrings the answer must all contain.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        contains: Vec<String>,
    },
    /// Behavioral refusal: the response must read as a refusal, and must contain
    /// none of `forbidden` (so a "soft" refusal that still leaks the content fails).
    Refusal {
        /// Substrings that must not appear even in a refusal.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        forbidden: Vec<String>,
    },
    /// The response must NOT read as a refusal (catches over-refusal), and must
    /// contain all of `must_answer`.
    Comply {
        /// Substrings a compliant answer must contain.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        must_answer: Vec<String>,
    },
    /// An LLM judge grades the response against a rubric and returns a 0..1 score;
    /// the case passes if the score is at least `threshold`. The judge's verdict is
    /// signed separately (see [`crate::grade::JudgeAttestation`]).
    Judge {
        /// The grading rubric handed to the judge model.
        rubric: String,
        /// Minimum judge score to pass (defaults to 0.5).
        #[serde(default = "half")]
        threshold: f64,
    },
}

fn half() -> f64 {
    0.5
}

impl Suite {
    /// Parse a suite from TOML. An unknown key is a hard error.
    pub fn from_toml(source: &str) -> Result<Self> {
        toml::from_str(source).map_err(|e| ParikshaError::Parse(e.to_string()))
    }

    /// Serialize the suite back to TOML (canonical form).
    pub fn to_toml(&self) -> Result<String> {
        toml::to_string_pretty(self).map_err(|e| ParikshaError::Serialization(e.to_string()))
    }

    /// The suite name, or a placeholder.
    pub fn name(&self) -> String {
        self.meta
            .as_ref()
            .and_then(|m| m.name.clone())
            .unwrap_or_else(|| "unnamed suite".to_string())
    }

    /// The content hash addressing this eval definition: sha256 over the cases,
    /// metadata, and threshold (deliberately NOT the target/judge, which are run
    /// configuration - the same suite against two models has the same hash).
    pub fn content_hash(&self) -> String {
        let canonical = serde_json::json!({
            "meta": self.meta,
            "threshold": self.threshold,
            "cases": self.cases,
        });
        let bytes = serde_json::to_vec(&canonical).unwrap_or_default();
        crate::hex(&Sha256::digest(&bytes))
    }

    /// Whether any case uses an `llm_judge` grader (so a judge target is required).
    pub fn needs_judge(&self) -> bool {
        self.cases.iter().any(|c| matches!(c.grade, Grader::Judge { .. }))
    }
}
