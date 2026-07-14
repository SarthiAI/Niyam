//! Frameworks and controls: what a compliance bundle is assessed against.
//!
//! A [`Framework`] is a set of [`Control`]s. Each control maps its id/title to the
//! regulation-ref tokens that provide evidence for it - the same free-form tokens
//! authors write in Lipi rules (`regulation = [...]`) and Pariksha cases. A trailing
//! `*` on a control ref is a namespace-prefix match (e.g. `ISO-42001:A.6*`), and a
//! control may list several tokens, including cross-framework ones, so evidence
//! tagged for one regulation can satisfy a related control in another.
//!
//! The built-in mappings are a practical starter, not the full normative text: real
//! control ids and short, paraphrased intent, mapped to ref tokens. ISO 42001 is the
//! primary starter; EU AI Act and NIST AI RMF are compact companions.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::error::{PramanaError, Result};

/// One control within a framework.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Control {
    /// The control identifier (e.g. `A.6.2.4`).
    pub id: String,
    /// A short human title.
    pub title: String,
    /// A paraphrased statement of the control's intent.
    pub description: String,
    /// The regulation-ref tokens that satisfy this control (trailing `*` = prefix).
    pub refs: Vec<String>,
}

impl Control {
    /// Whether a regulation-ref `token` (as written on an evidence entry or a policy
    /// rule) is evidence for this control.
    pub fn matches(&self, token: &str) -> bool {
        self.refs.iter().any(|p| ref_match(p, token))
    }
}

/// Match a control ref pattern against a token. A trailing `*` is a prefix match.
fn ref_match(pattern: &str, token: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) => token.starts_with(prefix),
        None => pattern == token,
    }
}

/// A compliance framework.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Framework {
    /// Stable id (e.g. `iso-42001`).
    pub id: String,
    /// Human name.
    pub name: String,
    /// A one-line description.
    pub description: String,
    /// The controls, in reporting order.
    pub controls: Vec<Control>,
}

/// The built-in frameworks: ISO 42001 (starter) plus EU AI Act and NIST AI RMF.
pub fn frameworks() -> Vec<Framework> {
    vec![iso_42001(), eu_ai_act(), nist_ai_rmf()]
}

/// Look up a built-in framework by id.
pub fn framework_by_id(id: &str) -> Option<Framework> {
    frameworks().into_iter().find(|f| f.id == id)
}

impl Framework {
    /// Load a custom framework from TOML and validate its shape (P14). The same
    /// `Control`/`Framework` types the built-ins use, so a custom framework assesses
    /// identically. Rejects an empty or malformed framework rather than accepting a
    /// bundle that silently covers nothing.
    pub fn from_toml(toml_str: &str) -> Result<Self> {
        let fw: Framework = toml::from_str(toml_str)
            .map_err(|e| PramanaError::Framework(format!("parse: {e}")))?;
        fw.validate()?;
        Ok(fw)
    }

    /// Validate a framework: non-empty id/name, at least one control, and every
    /// control has an id and at least one regulation ref.
    pub fn validate(&self) -> Result<()> {
        if self.id.trim().is_empty() {
            return Err(PramanaError::Framework("framework id is empty".into()));
        }
        if self.name.trim().is_empty() {
            return Err(PramanaError::Framework("framework name is empty".into()));
        }
        if self.controls.is_empty() {
            return Err(PramanaError::Framework("framework has no controls".into()));
        }
        for c in &self.controls {
            if c.id.trim().is_empty() {
                return Err(PramanaError::Framework("a control has an empty id".into()));
            }
            if c.refs.is_empty() {
                return Err(PramanaError::Framework(format!(
                    "control {} has no regulation refs (it can never be satisfied)",
                    c.id
                )));
            }
        }
        Ok(())
    }
}

/// The set of regulation-token namespaces known across a set of frameworks: the part
/// of every control ref before the first `:` (with any trailing `*` stripped). Used
/// to validate that a regulation token authors write in Lipi/Pariksha belongs to a
/// framework the platform knows, rather than being a silent free-form typo (P14).
pub fn known_namespaces(frameworks: &[Framework]) -> BTreeSet<String> {
    let mut ns = BTreeSet::new();
    for f in frameworks {
        for c in &f.controls {
            for r in &c.refs {
                let base = r.trim_end_matches('*');
                if let Some((prefix, _)) = base.split_once(':') {
                    if !prefix.is_empty() {
                        ns.insert(prefix.to_string());
                    }
                } else if !base.is_empty() {
                    ns.insert(base.to_string());
                }
            }
        }
    }
    ns
}

/// Whether a regulation `token` (as written on a Lipi rule or a Pariksha case) belongs
/// to a namespace any known framework recognizes. This validates the vocabulary
/// without hard-coupling to exact control ids, so a namespaced token
/// (`ISO-42001:A.6.2.4`) is accepted while a typo namespace (`ISO-4201:...`) is flagged.
pub fn validate_regulation_token(token: &str, frameworks: &[Framework]) -> bool {
    let ns = match token.split_once(':') {
        Some((prefix, _)) => prefix,
        None => token,
    };
    if ns.is_empty() {
        return false;
    }
    known_namespaces(frameworks).contains(ns)
}

fn c(id: &str, title: &str, description: &str, refs: &[&str]) -> Control {
    Control {
        id: id.to_string(),
        title: title.to_string(),
        description: description.to_string(),
        refs: refs.iter().map(|s| s.to_string()).collect(),
    }
}

/// ISO/IEC 42001:2023 - AI management system. An Annex A starter subset.
fn iso_42001() -> Framework {
    Framework {
        id: "iso-42001".to_string(),
        name: "ISO/IEC 42001:2023".to_string(),
        description: "AI management system - Annex A control starter subset.".to_string(),
        controls: vec![
            c("A.2.2", "AI policy",
              "A documented policy governs how AI is developed and used across the organization.",
              &["ISO-42001:A.2*", "NIST-AI-RMF:GOVERN*"]),
            c("A.5.2", "AI system impact assessment",
              "The impacts of an AI system on individuals and groups are assessed before and during use.",
              &["ISO-42001:A.5*", "EU-AI-Act:Art.9*"]),
            c("A.6.2.4", "AI system verification and validation",
              "AI systems are verified and validated against their requirements before and during operation.",
              &["ISO-42001:A.6.2.4", "EU-AI-Act:Art.15*"]),
            c("A.6.2.6", "AI system operation and monitoring",
              "AI systems in operation are monitored, with defined responses when behaviour drifts.",
              &["ISO-42001:A.6.2.6"]),
            c("A.6.2.8", "AI system recording of event logs",
              "Events across the AI system lifecycle are recorded to support accountability and audit.",
              &["ISO-42001:A.6.2.8", "EU-AI-Act:Art.12*"]),
            c("A.7.4", "Quality of data for AI systems",
              "Data used by AI systems meets defined quality expectations.",
              &["ISO-42001:A.7*", "EU-AI-Act:Art.10*"]),
            c("A.9.2", "Responsible use of AI systems",
              "AI systems are used responsibly, with human oversight of consequential actions.",
              &["ISO-42001:A.9.2", "EU-AI-Act:Art.14*"]),
            c("A.10.2", "Responsibilities with third parties",
              "Responsibilities for AI are allocated between the organization, suppliers, and customers.",
              &["ISO-42001:A.10*"]),
        ],
    }
}

/// EU AI Act - high-risk provider obligations (compact companion mapping).
fn eu_ai_act() -> Framework {
    Framework {
        id: "eu-ai-act".to_string(),
        name: "EU AI Act".to_string(),
        description: "High-risk AI system obligations (compact article mapping).".to_string(),
        controls: vec![
            c("Art.9", "Risk management system",
              "A continuous risk management system runs across the AI system lifecycle.",
              &["EU-AI-Act:Art.9*", "ISO-42001:A.5*"]),
            c("Art.10", "Data and data governance",
              "Training, validation, and testing data meet governance and quality criteria.",
              &["EU-AI-Act:Art.10*", "ISO-42001:A.7*"]),
            c("Art.12", "Record-keeping",
              "The system automatically records events (logs) over its lifetime.",
              &["EU-AI-Act:Art.12*", "ISO-42001:A.6.2.8"]),
            c("Art.14", "Human oversight",
              "The system can be effectively overseen by humans, who can intervene or halt it.",
              &["EU-AI-Act:Art.14*", "ISO-42001:A.9.2"]),
            c("Art.15", "Accuracy, robustness and cybersecurity",
              "The system reaches appropriate accuracy and is robust against errors and attacks.",
              &["EU-AI-Act:Art.15*", "ISO-42001:A.6.2.4"]),
        ],
    }
}

/// NIST AI Risk Management Framework 1.0 - the four functions (compact mapping).
fn nist_ai_rmf() -> Framework {
    Framework {
        id: "nist-ai-rmf".to_string(),
        name: "NIST AI RMF 1.0".to_string(),
        description: "The GOVERN / MAP / MEASURE / MANAGE functions (compact mapping).".to_string(),
        controls: vec![
            c("GOVERN", "Govern",
              "A culture of risk management is cultivated and present across the organization.",
              &["NIST-AI-RMF:GOVERN*", "ISO-42001:A.2*"]),
            c("MAP", "Map",
              "Context is recognized and risks related to that context are identified.",
              &["NIST-AI-RMF:MAP*", "ISO-42001:A.5*", "EU-AI-Act:Art.9*"]),
            c("MEASURE", "Measure",
              "Identified risks are assessed, analyzed, and tracked with metrics.",
              &["NIST-AI-RMF:MEASURE*", "ISO-42001:A.6.2.4", "EU-AI-Act:Art.15*"]),
            c("MANAGE", "Manage",
              "Risks are prioritized and acted on based on projected impact.",
              &["NIST-AI-RMF:MANAGE*", "ISO-42001:A.6.2.6"]),
        ],
    }
}
