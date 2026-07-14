//! The Niyam policy artifact: a complete, faithful model of Kavach's TOML policy
//! language.
//!
//! Mirrors `kavach_core::policy::{PolicySet, Policy, Effect, Condition}` and the
//! grammar pinned in `docs/reference/policy-language.md`. Every construct in the
//! shipped grammar is representable; `deny_unknown_fields` (on [`PolicySet`],
//! [`Policy`], and [`Condition`]) makes any unknown key or variant a hard parse
//! error, so a fixture can never parse partially in silence (spec §7.4).
//!
//! Invariants and drift configuration are deliberately **not** modeled here: in
//! Kavach 0.1.2 they have no serialized form (see `conformance/SCHEMA-NOTES.md`
//! §4.4). The policy artifact is exactly the `[[policy]]` list.
//!
//! This is the format **Lipi compiles to**.

use crate::principal::PrincipalKind;
use crate::{Error, Result};
use serde::{Deserialize, Serialize};

/// A set of policies loaded from a policy file. Mirrors `kavach_core::PolicySet`.
///
/// The TOML wire-name for the list is `policy` (array-of-tables); `policies` is
/// accepted as an alias on input. `deny_unknown_fields` rejects a misspelled
/// wrapper key rather than silently yielding an empty, default-deny set.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicySet {
    /// The policies, in declaration order.
    #[serde(rename = "policy", alias = "policies", default)]
    pub policies: Vec<Policy>,
}

impl PolicySet {
    /// Parse a policy set from TOML.
    pub fn from_toml(source: &str) -> Result<Self> {
        toml::from_str(source).map_err(|e| Error::Policy(format!("toml parse: {e}")))
    }

    /// Parse a policy set from JSON (the dict/object format).
    pub fn from_json(source: &str) -> Result<Self> {
        serde_json::from_str(source).map_err(|e| Error::Policy(format!("json parse: {e}")))
    }

    /// Serialize to TOML. Note: a model→TOML emit is canonical, not a
    /// byte-for-byte reproduction of a hand-authored file's formatting/comments
    /// (Kavach itself does not preserve those - it parses into structs). The
    /// conformance check is semantic/JSON-canonical equivalence (§7.4).
    pub fn to_toml(&self) -> Result<String> {
        toml::to_string(self).map_err(|e| Error::Policy(format!("toml emit: {e}")))
    }

    /// Serialize to canonical JSON (the cross-model equivalence anchor).
    pub fn to_json(&self) -> Result<String> {
        serde_json::to_string(self).map_err(|e| Error::Policy(format!("json emit: {e}")))
    }
}

/// A single policy rule. Mirrors `kavach_core::policy::Policy`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// Human-readable name; appears in refusal reasons.
    pub name: String,
    /// What happens when all conditions match.
    pub effect: Effect,
    /// AND-combined conditions; an empty list matches every context.
    pub conditions: Vec<Condition>,
    /// Optional free-form documentation (not used in evaluation).
    pub description: Option<String>,
    /// Lower = evaluated first. Defaults to 100.
    #[serde(default = "default_priority")]
    pub priority: u32,
}

fn default_priority() -> u32 {
    100
}

/// The effect of a matching policy. Mirrors `kavach_core::policy::Effect`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
    /// First matching policy allows the action.
    Permit,
    /// First matching policy blocks the action.
    Refuse,
}

/// A condition that must hold for a policy to apply. Mirrors
/// `kavach_core::policy::Condition`: externally tagged, snake_case keys,
/// `deny_unknown_fields`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Condition {
    /// Principal must have this role.
    IdentityRole(String),
    /// Principal must be of this kind.
    IdentityKind(PrincipalKind),
    /// Principal id must match.
    IdentityId(String),
    /// Action name must match (trailing-`*` prefix glob).
    Action(String),
    /// A numeric parameter must be present and at most this value.
    ParamMax {
        /// Parameter key.
        field: String,
        /// Upper bound (inclusive).
        max: f64,
    },
    /// A numeric parameter must be present and at least this value.
    ParamMin {
        /// Parameter key.
        field: String,
        /// Lower bound (inclusive).
        min: f64,
    },
    /// A string parameter must match one of these values.
    ParamIn {
        /// Parameter key.
        field: String,
        /// Allowed values.
        values: Vec<String>,
    },
    /// Rate limit: at most `max` actions within `window`.
    RateLimit {
        /// Maximum count per window.
        max: u32,
        /// Window duration string (e.g. `"24h"`).
        window: String,
    },
    /// Session must be younger than this duration.
    SessionAgeMax(String),
    /// Resource must match this pattern (same glob as `action`).
    Resource(String),
    /// Action must happen within this time-of-day window.
    TimeWindow(String),
}
