//! Compilation: lower a typechecked source to the Kavach policy artifact, the
//! Marg blocks, and the regulation sidecar.
//!
//! Each Lipi rule targets a set of actions (OR-combined); Kavach conditions are
//! AND-combined and match one action pattern each, so a rule lowers to one Kavach
//! policy per action, sharing the rule's other conditions. Regulation references
//! and Marg budgets are carried out-of-band (Kavach has no field for them).

use niyam_types::policy::{Condition, Policy, PolicySet};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::check::{check, expand_actions};
use crate::diagnostics::{any_error, Diagnostic};
use crate::error::{LipiError, Result};
use crate::source::{LipiSource, WhenCondition};

/// A rule's regulation references (sidecar for Pramana, P07).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegulationEntry {
    /// The rule name.
    pub rule: String,
    /// The regulation references it satisfies.
    pub refs: Vec<String>,
}

/// The Marg gateway blocks compiled from the source.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MargBlocks {
    /// Per-principal budgets/rates.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub budget: Vec<MargBudgetOut>,
    /// Provider/model routes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub route: Vec<MargRouteOut>,
}

/// A compiled Marg budget block.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MargBudgetOut {
    /// The principal the budget applies to.
    pub principal: String,
    /// Daily spend cap in USD.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub daily_usd: Option<f64>,
    /// Requests per minute.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rpm: Option<u32>,
}

/// A compiled Marg route block.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MargRouteOut {
    /// Route name.
    pub name: String,
    /// Provider.
    pub provider: String,
    /// Allowed model patterns.
    pub models: Vec<String>,
}

/// The full result of compiling a Lipi source.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Compiled {
    /// The Kavach policy artifact (what nodes enforce).
    pub kavach: PolicySet,
    /// The Kavach artifact serialized to TOML (what the control plane distributes).
    pub kavach_toml: String,
    /// The Marg gateway blocks.
    pub marg: MargBlocks,
    /// The Marg blocks serialized to TOML.
    pub marg_toml: String,
    /// The 12-hex version of the Marg blocks (sha256 of `marg_toml`). Versioned
    /// independently of `version` because a Marg-only edit (a budget or route)
    /// need not change any Kavach rule, and nodes must still detect it.
    pub marg_version: String,
    /// The OPA Rego export (integration artifact; Kavach remains the enforcer).
    pub rego: String,
    /// The human-review Markdown document (for auditor/security sign-off).
    pub review_doc: String,
    /// The regulation sidecar (rule -> references).
    pub regulation: Vec<RegulationEntry>,
    /// The 12-hex version (sha256 of `kavach_toml`), matching how the control
    /// plane versions distributed policy.
    pub version: String,
    /// Non-fatal warnings (shadowing, odd time windows, ...).
    pub warnings: Vec<Diagnostic>,
    /// The number of compiled Kavach policies.
    pub rule_count: usize,
}

/// Compile a Lipi source: typecheck, then lower. Returns [`LipiError::Check`]
/// with the errors if the source does not typecheck.
pub fn compile(source: &LipiSource) -> Result<Compiled> {
    let diags = check(source);
    if any_error(&diags) {
        return Err(LipiError::Check(
            diags.into_iter().filter(Diagnostic::is_error).collect(),
        ));
    }
    let warnings = diags; // only warnings remain

    let mut policies = Vec::new();
    let mut regulation = Vec::new();
    let mut budgets: Vec<MargBudgetOut> = Vec::new();

    for rule in &source.rule {
        let actions = expand_actions(source, rule);
        let multi = actions.len() > 1;
        for action in &actions {
            let name = if multi {
                format!("{} [{}]", rule.name, action)
            } else {
                rule.name.clone()
            };
            let mut conditions = vec![Condition::Action(action.clone())];
            if let Some(pm) = &rule.principal {
                if let Some(kind) = pm.kind {
                    conditions.push(Condition::IdentityKind(kind));
                }
                if let Some(role) = &pm.role {
                    conditions.push(Condition::IdentityRole(role.clone()));
                }
                if let Some(id) = &pm.id {
                    conditions.push(Condition::IdentityId(id.clone()));
                }
            }
            if let Some(res) = &rule.resource {
                conditions.push(Condition::Resource(res.clone()));
            }
            for w in &rule.when {
                conditions.push(lower_when(w));
            }
            policies.push(Policy {
                name,
                effect: rule.effect,
                conditions,
                description: rule.description.clone(),
                priority: rule.priority.unwrap_or(100),
            });
        }
        if !rule.regulation.is_empty() {
            regulation.push(RegulationEntry {
                rule: rule.name.clone(),
                refs: rule.regulation.clone(),
            });
        }
        if let Some(b) = &rule.budget {
            let principal = rule
                .principal
                .as_ref()
                .and_then(|p| p.id.clone())
                .unwrap_or_else(|| rule.name.clone());
            budgets.push(MargBudgetOut { principal, daily_usd: b.daily_usd, rpm: b.rpm });
        }
    }

    let kavach = PolicySet { policies };
    let kavach_toml = kavach.to_toml().map_err(|e| LipiError::Compile(e.to_string()))?;

    if let Some(ms) = &source.marg {
        for mb in &ms.budget {
            budgets.push(MargBudgetOut {
                principal: mb.principal.clone(),
                daily_usd: mb.daily_usd,
                rpm: mb.rpm,
            });
        }
    }
    let routes: Vec<MargRouteOut> = source
        .marg
        .as_ref()
        .map(|m| {
            m.route
                .iter()
                .map(|r| MargRouteOut {
                    name: r.name.clone(),
                    provider: r.provider.clone(),
                    models: r.models.clone(),
                })
                .collect()
        })
        .unwrap_or_default();
    let marg = MargBlocks { budget: budgets, route: routes };
    let marg_toml =
        toml::to_string_pretty(&marg).map_err(|e| LipiError::Compile(e.to_string()))?;

    let version = hex12(&Sha256::digest(kavach_toml.as_bytes()));
    let marg_version = hex12(&Sha256::digest(marg_toml.as_bytes()));
    let rule_count = kavach.policies.len();

    // The remaining backends off the same typed source (P12): an OPA Rego export
    // and a human-review document.
    let rego = crate::backends::to_rego(&kavach, source.meta.as_ref());
    let review_doc = crate::backends::to_review_doc(source, &version, rule_count, &marg);

    Ok(Compiled {
        kavach,
        kavach_toml,
        marg,
        marg_toml,
        marg_version,
        rego,
        review_doc,
        regulation,
        version,
        warnings,
        rule_count,
    })
}

fn lower_when(w: &WhenCondition) -> Condition {
    match w {
        WhenCondition::ParamMax { field, max } => {
            Condition::ParamMax { field: field.clone(), max: *max }
        }
        WhenCondition::ParamMin { field, min } => {
            Condition::ParamMin { field: field.clone(), min: *min }
        }
        WhenCondition::ParamIn { field, values } => {
            Condition::ParamIn { field: field.clone(), values: values.clone() }
        }
        WhenCondition::RateLimit { max, window } => {
            Condition::RateLimit { max: *max, window: window.clone() }
        }
        WhenCondition::SessionAgeMax(d) => Condition::SessionAgeMax(d.clone()),
        WhenCondition::TimeWindow(t) => Condition::TimeWindow(t.clone()),
    }
}

/// The first 6 bytes of a hash as 12 lowercase hex chars.
fn hex12(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(12);
    for b in bytes.iter().take(6) {
        s.push_str(&format!("{b:02x}"));
    }
    s
}
