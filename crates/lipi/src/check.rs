//! The typechecker. Catching policy bugs at compile time is the point of Lipi.
//!
//! It reports (as [`Diagnostic`]s): duplicate rule names, empty or malformed
//! targets, unknown group references, undeclared roles, malformed durations, and
//! shadowed / unreachable rules. Errors block the compile; warnings do not.

use std::collections::HashSet;

use crate::diagnostics::Diagnostic;
use crate::source::{LipiSource, Rule, WhenCondition};

/// Typecheck a source, returning all diagnostics (errors and warnings).
pub fn check(source: &LipiSource) -> Vec<Diagnostic> {
    let mut diags = Vec::new();

    // ── group definitions ───────────────────────────────────────────────────
    for (name, members) in &source.groups {
        if members.is_empty() {
            diags.push(Diagnostic::error(
                "empty-group",
                None,
                format!("group '@{name}' has no members"),
            ));
        }
        for m in members {
            if m.starts_with('@') {
                diags.push(Diagnostic::error(
                    "nested-group",
                    None,
                    format!("group '@{name}' member '{m}' must be a literal action pattern, not another group"),
                ));
            }
        }
    }
    let known_groups: HashSet<&str> = source.groups.keys().map(String::as_str).collect();
    let declared_roles: HashSet<&str> = source.roles.iter().map(String::as_str).collect();

    // ── per-rule checks ─────────────────────────────────────────────────────
    let mut seen_names: HashSet<&str> = HashSet::new();
    for rule in &source.rule {
        if !seen_names.insert(rule.name.as_str()) {
            diags.push(Diagnostic::error(
                "duplicate-rule",
                Some(&rule.name),
                format!("rule name '{}' is used more than once", rule.name),
            ));
        }
        if rule.actions.is_empty() {
            diags.push(Diagnostic::error(
                "empty-actions",
                Some(&rule.name),
                "a rule must target at least one action".to_string(),
            ));
        }
        for a in &rule.actions {
            if let Some(group) = a.strip_prefix('@') {
                if !known_groups.contains(group) {
                    diags.push(Diagnostic::error(
                        "unknown-group",
                        Some(&rule.name),
                        format!("action group '@{group}' is not defined"),
                    ));
                }
            }
        }
        if let Some(pm) = &rule.principal {
            if let Some(role) = &pm.role {
                if !declared_roles.is_empty() && !declared_roles.contains(role.as_str()) {
                    diags.push(Diagnostic::error(
                        "unknown-role",
                        Some(&rule.name),
                        format!("role '{role}' is not declared in [roles]"),
                    ));
                }
            }
        }
        for cond in &rule.when {
            check_when(&rule.name, cond, &mut diags);
        }
    }

    // ── shadowing / unreachable ─────────────────────────────────────────────
    shadowing(source, &mut diags);

    diags
}

fn check_when(rule: &str, cond: &WhenCondition, diags: &mut Vec<Diagnostic>) {
    match cond {
        WhenCondition::RateLimit { window, .. } => {
            if !valid_duration(window) {
                diags.push(Diagnostic::error(
                    "bad-duration",
                    Some(rule),
                    format!("rate_limit window '{window}' is not a duration like '24h' or '30m'"),
                ));
            }
        }
        WhenCondition::SessionAgeMax(d) => {
            if !valid_duration(d) {
                diags.push(Diagnostic::error(
                    "bad-duration",
                    Some(rule),
                    format!("session_age_max '{d}' is not a duration like '1h' or '15m'"),
                ));
            }
        }
        WhenCondition::TimeWindow(w) => {
            if !valid_time_window(w) {
                diags.push(Diagnostic::warning(
                    "odd-time-window",
                    Some(rule),
                    format!("time_window '{w}' is not in HH:MM-HH:MM form"),
                ));
            }
        }
        WhenCondition::ParamIn { field, values } => {
            if values.is_empty() {
                diags.push(Diagnostic::error(
                    "empty-param-in",
                    Some(rule),
                    format!("param_in on '{field}' has no allowed values"),
                ));
            }
        }
        WhenCondition::ParamMax { .. } | WhenCondition::ParamMin { .. } => {}
    }
}

/// Flag rules that can never fire because an earlier, broader rule with no
/// narrowing conditions already decides all of their actions. Conservative: only
/// reports when the earlier rule matches a superset of contexts (sound, no false
/// positives).
fn shadowing(source: &LipiSource, diags: &mut Vec<Diagnostic>) {
    // Precedence order: lower priority first, ties by declaration order.
    let mut order: Vec<usize> = (0..source.rule.len()).collect();
    order.sort_by(|&a, &b| {
        let pa = source.rule[a].priority.unwrap_or(100);
        let pb = source.rule[b].priority.unwrap_or(100);
        pa.cmp(&pb).then(a.cmp(&b))
    });

    let expanded: Vec<Vec<String>> = source
        .rule
        .iter()
        .map(|r| expand_actions(source, r))
        .collect();

    for (rank, &bi) in order.iter().enumerate() {
        let b_actions = &expanded[bi];
        if b_actions.is_empty() {
            continue;
        }
        for &ai in order.iter().take(rank) {
            let a = &source.rule[ai];
            if !is_unconditional(a) {
                continue; // A narrows, so it does not always match where B would.
            }
            let a_actions = &expanded[ai];
            let covers_all = b_actions
                .iter()
                .all(|ba| a_actions.iter().any(|aa| action_covers(aa, ba)));
            if covers_all {
                diags.push(Diagnostic::warning(
                    "unreachable",
                    Some(&source.rule[bi].name),
                    format!(
                        "rule '{}' is unreachable: earlier rule '{}' already decides all of its actions",
                        source.rule[bi].name, a.name
                    ),
                ));
                break;
            }
        }
    }
}

/// A rule that narrows only by action (no principal / resource / when).
fn is_unconditional(rule: &Rule) -> bool {
    rule.principal.is_none() && rule.resource.is_none() && rule.when.is_empty()
}

/// Resolve a rule's `actions` (expanding `@group` references) to literal patterns.
pub fn expand_actions(source: &LipiSource, rule: &Rule) -> Vec<String> {
    let mut out = Vec::new();
    for a in &rule.actions {
        if let Some(group) = a.strip_prefix('@') {
            if let Some(members) = source.groups.get(group) {
                out.extend(members.iter().cloned());
            }
        } else {
            out.push(a.clone());
        }
    }
    out
}

/// Whether action pattern `a` (trailing-`*` prefix glob) covers `b`.
pub fn action_covers(a: &str, b: &str) -> bool {
    match a.strip_suffix('*') {
        Some(prefix) => b.starts_with(prefix),
        None => a == b,
    }
}

/// A duration like `500ms`, `30s`, `15m`, `24h`, `7d`.
fn valid_duration(s: &str) -> bool {
    let s = s.trim();
    let digits_end = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    if digits_end == 0 {
        return false;
    }
    let (num, unit) = s.split_at(digits_end);
    num.parse::<u64>().is_ok() && matches!(unit, "ms" | "s" | "m" | "h" | "d")
}

/// A `HH:MM-HH:MM` time-of-day window.
fn valid_time_window(s: &str) -> bool {
    let Some((start, end)) = s.split_once('-') else {
        return false;
    };
    valid_hh_mm(start) && valid_hh_mm(end)
}

fn valid_hh_mm(s: &str) -> bool {
    let Some((h, m)) = s.split_once(':') else {
        return false;
    };
    matches!((h.parse::<u32>(), m.parse::<u32>()), (Ok(h), Ok(m)) if h < 24 && m < 60)
}
