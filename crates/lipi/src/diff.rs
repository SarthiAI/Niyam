//! A rule-level diff between two compiled policy artifacts, for `lipi diff` and
//! the console's before/after view.

use niyam_types::policy::PolicySet;
use serde::{Deserialize, Serialize};

/// The difference between two compiled Kavach policy sets, by rule name.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PolicyDiff {
    /// Rule names present only in the new set.
    pub added: Vec<String>,
    /// Rule names present only in the old set.
    pub removed: Vec<String>,
    /// Rule names in both but whose compiled form changed.
    pub changed: Vec<String>,
}

impl PolicyDiff {
    /// Whether there is any difference.
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && self.changed.is_empty()
    }
}

/// Diff two compiled policy sets by policy name.
pub fn diff(old: &PolicySet, new: &PolicySet) -> PolicyDiff {
    let mut out = PolicyDiff::default();
    for np in &new.policies {
        match old.policies.iter().find(|op| op.name == np.name) {
            None => out.added.push(np.name.clone()),
            Some(op) if op != np => out.changed.push(np.name.clone()),
            Some(_) => {}
        }
    }
    for op in &old.policies {
        if !new.policies.iter().any(|np| np.name == op.name) {
            out.removed.push(op.name.clone());
        }
    }
    out.added.sort();
    out.removed.sort();
    out.changed.sort();
    out
}
