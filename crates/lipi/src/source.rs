//! The Lipi policy source: one typed, higher-level policy document.
//!
//! This is what security authors. It is deliberately richer and more ergonomic
//! than the flat Kavach rule list it compiles to: reusable action groups,
//! declared roles (so typos are caught), a rule shape that reads as intent, and
//! per-rule regulation references and Marg budget/route blocks. Every struct is
//! `deny_unknown_fields`, so a misspelled key is a hard parse error rather than a
//! silently-ignored rule.

use std::collections::BTreeMap;

use niyam_types::policy::Effect;
use niyam_types::principal::PrincipalKind;
use serde::{Deserialize, Serialize};

use crate::error::{LipiError, Result};

/// A complete Lipi policy source.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LipiSource {
    /// Optional metadata.
    #[serde(default)]
    pub meta: Option<Meta>,
    /// Named action-pattern groups, referenced from a rule's `actions` as `@name`.
    #[serde(default)]
    pub groups: BTreeMap<String, Vec<String>>,
    /// Declared role names. When non-empty, a rule referencing an undeclared role
    /// is a compile error (typo protection).
    #[serde(default)]
    pub roles: Vec<String>,
    /// The rules, in declaration order.
    #[serde(default)]
    pub rule: Vec<Rule>,
    /// Optional Marg gateway blocks (budgets, routes).
    #[serde(default)]
    pub marg: Option<MargSource>,
}

/// Policy-source metadata.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Meta {
    /// A human name for this policy.
    #[serde(default)]
    pub name: Option<String>,
    /// A description.
    #[serde(default)]
    pub description: Option<String>,
}

/// One authored rule. Compiles to one Kavach policy per targeted action.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// Unique rule name; appears in refusal reasons.
    pub name: String,
    /// Permit or refuse when the rule matches.
    pub effect: Effect,
    /// Optional description.
    #[serde(default)]
    pub description: Option<String>,
    /// Lower runs first. Defaults to 100.
    #[serde(default)]
    pub priority: Option<u32>,
    /// The actions this rule targets (OR-combined). `@group` expands to its
    /// members. Required and non-empty.
    pub actions: Vec<String>,
    /// Optional principal match (all fields AND-combined).
    #[serde(default)]
    pub principal: Option<PrincipalMatch>,
    /// Optional resource pattern (same trailing-`*` glob as actions).
    #[serde(default)]
    pub resource: Option<String>,
    /// Optional extra conditions (all AND-combined with the above).
    #[serde(default)]
    pub when: Vec<WhenCondition>,
    /// Regulation references this rule satisfies (carried to Pramana, P07).
    #[serde(default)]
    pub regulation: Vec<String>,
    /// Optional Marg budget/rate for the rule's principal.
    #[serde(default)]
    pub budget: Option<Budget>,
}

/// A principal match; all present fields must hold.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrincipalMatch {
    /// The kind of principal (user / agent / service / scheduler / external).
    #[serde(default)]
    pub kind: Option<PrincipalKind>,
    /// A required role.
    #[serde(default)]
    pub role: Option<String>,
    /// A required principal id.
    #[serde(default)]
    pub id: Option<String>,
}

/// Extra conditions expressible in `when`. A typed subset of Kavach conditions.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum WhenCondition {
    /// A numeric parameter must be at most `max`.
    ParamMax {
        /// Parameter key.
        field: String,
        /// Inclusive upper bound.
        max: f64,
    },
    /// A numeric parameter must be at least `min`.
    ParamMin {
        /// Parameter key.
        field: String,
        /// Inclusive lower bound.
        min: f64,
    },
    /// A string parameter must be one of `values`.
    ParamIn {
        /// Parameter key.
        field: String,
        /// Allowed values.
        values: Vec<String>,
    },
    /// At most `max` actions within `window` (e.g. `"24h"`).
    RateLimit {
        /// Maximum count per window.
        max: u32,
        /// Window duration string.
        window: String,
    },
    /// Session must be younger than this duration (e.g. `"1h"`).
    SessionAgeMax(String),
    /// Action must fall within this time-of-day window (e.g. `"09:00-17:00"`).
    TimeWindow(String),
}

/// A Marg budget/rate for a principal.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Budget {
    /// Daily spend cap in USD.
    #[serde(default)]
    pub daily_usd: Option<f64>,
    /// Requests per minute.
    #[serde(default)]
    pub rpm: Option<u32>,
}

/// Marg gateway blocks compiled alongside the Kavach policy.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MargSource {
    /// Named budgets.
    #[serde(default)]
    pub budget: Vec<MargBudget>,
    /// Provider/model routes.
    #[serde(default)]
    pub route: Vec<MargRoute>,
}

/// A Marg budget block.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MargBudget {
    /// The principal this budget applies to.
    pub principal: String,
    /// Daily spend cap in USD.
    #[serde(default)]
    pub daily_usd: Option<f64>,
    /// Requests per minute.
    #[serde(default)]
    pub rpm: Option<u32>,
}

/// A Marg route block.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MargRoute {
    /// Route name.
    pub name: String,
    /// Provider (e.g. `anthropic`).
    pub provider: String,
    /// Allowed model patterns.
    #[serde(default)]
    pub models: Vec<String>,
}

impl LipiSource {
    /// Parse a Lipi source from TOML. An unknown key is a hard error.
    pub fn from_toml(source: &str) -> Result<Self> {
        toml::from_str(source).map_err(|e| LipiError::Parse(e.to_string()))
    }

    /// Serialize back to TOML (canonical form).
    pub fn to_toml(&self) -> Result<String> {
        toml::to_string_pretty(self).map_err(|e| LipiError::Compile(e.to_string()))
    }
}
