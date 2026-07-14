//! Loading, verifying, and mining the audit chain for regulation-linked evidence.
//!
//! Pramana reads Kavach-format chains (Pariksha eval runs and node audit), verifies
//! each end to end with `kavach_pq::audit::verify_chain`, and decodes every entry at
//! the JSON level (so it does not depend on the concrete `SignedAuditEntry` layout).
//! An entry becomes an [`EvidenceItem`] when it carries regulation refs: a Pariksha
//! case states them explicitly in `context_snapshot.regulation`; a node gate verdict
//! is linked through the Lipi regulation sidecar (rule name -> refs).

use kavach_pq::audit::{parse_jsonl, verify_chain};
use kavach_pq::{PublicKeyBundle, Verifier};
use serde::{Deserialize, Serialize};

/// A chain Pramana draws evidence from.
pub struct SourceChain {
    /// Chain id (a Pariksha run id or a node id).
    pub id: String,
    /// A human source label (e.g. `eval:baseline` or `node:checkout`).
    pub source: String,
    /// The signed chain, newline-delimited JSON.
    pub jsonl: String,
    /// The public bundle that signs the chain.
    pub bundle: PublicKeyBundle,
    /// Whether the chain is hybrid.
    pub hybrid: bool,
}

/// One regulation-linked entry pulled from a verified chain.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceItem {
    /// The chain source label.
    pub source: String,
    /// The chain id.
    pub chain_id: String,
    /// `supporting` (eval pass / gate permit), `enforced` (gate refuse - a blocked
    /// attempt), or `failure` (eval fail or error).
    pub kind: String,
    /// The raw verdict on the entry.
    pub verdict: String,
    /// The regulation refs this entry provides evidence for.
    pub refs: Vec<String>,
    /// A short human description of the entry.
    pub description: String,
    /// The entry's chain hash (its position proof).
    pub entry_hash: String,
    /// When the entry was recorded.
    pub timestamp: Option<String>,
    /// Whether the entry's chain verified end to end.
    pub chain_verified: bool,
}

/// Pramana's attestation that a source chain was loaded and end-to-end verified.
/// The chain is embedded so the bundle re-verifies independently.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainProof {
    /// The chain id.
    pub chain_id: String,
    /// The source label.
    pub source: String,
    /// Number of entries.
    pub entry_count: u64,
    /// Whether the chain verified end to end.
    pub verified: bool,
    /// The head (latest) entry hash as of generation.
    pub head_hash: String,
    /// The signed chain, embedded for independent re-verification.
    pub jsonl: String,
    /// The public bundle that signs it.
    pub bundle: PublicKeyBundle,
    /// Hybrid signing.
    pub hybrid: bool,
}

/// The result of scanning one source chain.
pub struct Scan {
    /// Whether the chain verified.
    pub verified: bool,
    /// Number of entries.
    pub entry_count: u64,
    /// The head entry hash.
    pub head_hash: String,
    /// The regulation-linked items found.
    pub items: Vec<EvidenceItem>,
}

/// Verify `chain` end to end and extract its regulation-linked evidence items.
/// `sidecar` maps a policy rule name to its regulation refs, used to link node gate
/// verdicts (which carry no explicit refs) to controls.
pub fn scan(chain: &SourceChain, sidecar: &[(String, Vec<String>)]) -> Scan {
    let verifier = Verifier::from_bundle(&chain.bundle, chain.hybrid);
    let verified = match parse_jsonl(chain.jsonl.as_bytes()) {
        Ok(entries) => verify_chain(&entries, &verifier).is_ok(),
        Err(_) => false,
    };

    let mut items = Vec::new();
    let mut head_hash = String::new();
    let mut entry_count = 0u64;

    for line in chain.jsonl.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        entry_count += 1;
        let entry: serde_json::Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(_) => continue,
        };
        if let Some(h) = entry.get("entry_hash").and_then(|h| h.as_str()) {
            head_hash = h.to_string();
        }
        let payload = match decode_payload(&entry) {
            Some(p) => p,
            None => continue,
        };

        let action = payload.get("action_name").and_then(|a| a.as_str()).unwrap_or("");
        let verdict = payload.get("verdict").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let ctx = payload.get("context_snapshot").cloned().unwrap_or(serde_json::Value::Null);
        let is_eval = action.starts_with("pariksha.eval");

        let refs = extract_refs(&ctx, &payload, sidecar, is_eval);
        if refs.is_empty() {
            continue;
        }

        let entry_hash = entry.get("entry_hash").and_then(|h| h.as_str()).unwrap_or("").to_string();
        let timestamp = payload
            .get("timestamp")
            .and_then(|t| t.as_str())
            .map(|s| s.to_string());
        items.push(EvidenceItem {
            source: chain.source.clone(),
            chain_id: chain.id.clone(),
            kind: classify(is_eval, &verdict).to_string(),
            verdict,
            refs,
            description: describe(&ctx, &payload, action, is_eval),
            entry_hash,
            timestamp,
            chain_verified: verified,
        });
    }

    Scan { verified, entry_count, head_hash, items }
}

/// Decode an entry's `signed_payload.data` (a byte array) into the audit payload JSON.
fn decode_payload(entry: &serde_json::Value) -> Option<serde_json::Value> {
    let data = entry.get("signed_payload")?.get("data")?.as_array()?;
    let bytes: Vec<u8> = data.iter().filter_map(|x| x.as_u64().map(|n| n as u8)).collect();
    serde_json::from_slice(&bytes).ok()
}

/// The regulation refs an entry provides evidence for. A Pariksha case states them
/// in `context_snapshot.regulation`; a gate verdict is linked to policy rules whose
/// name appears in the verdict detail / decided-by, then to that rule's refs.
fn extract_refs(
    ctx: &serde_json::Value,
    payload: &serde_json::Value,
    sidecar: &[(String, Vec<String>)],
    is_eval: bool,
) -> Vec<String> {
    if is_eval {
        if let Some(arr) = ctx.get("regulation").and_then(|r| r.as_array()) {
            let refs: Vec<String> = arr.iter().filter_map(|x| x.as_str().map(String::from)).collect();
            return refs;
        }
        return Vec::new();
    }
    // Gate verdict: link to the deciding policy rule. Prefer the STRUCTURED path -
    // Kavach's `decided_by` field holding the exact rule name (an exact match, no
    // false positives from one rule name being a substring of another). Fall back to
    // the best-effort substring scan of the verdict detail only when `decided_by`
    // does not itself name a known rule (older entries, or a decision made outside a
    // named rule).
    let decided = payload.get("decided_by").and_then(|d| d.as_str()).unwrap_or("").trim();
    if !decided.is_empty() {
        if let Some((_, rule_refs)) = sidecar.iter().find(|(rule, _)| rule == decided) {
            let mut refs = rule_refs.clone();
            refs.sort();
            refs.dedup();
            return refs;
        }
    }
    // Fallback: best-effort substring match in the verdict detail.
    let detail = payload.get("verdict_detail").and_then(|d| d.as_str()).unwrap_or("");
    let hay = format!("{detail} {decided}").to_lowercase();
    let mut refs = Vec::new();
    for (rule, rule_refs) in sidecar {
        if !rule.is_empty() && hay.contains(&rule.to_lowercase()) {
            refs.extend(rule_refs.iter().cloned());
        }
    }
    refs.sort();
    refs.dedup();
    refs
}

/// Classify an entry: eval pass -> supporting, eval fail/error -> failure; gate
/// permit -> supporting, gate refuse -> enforced (a blocked attempt), else failure.
fn classify(is_eval: bool, verdict: &str) -> &'static str {
    let v = verdict.to_lowercase();
    if is_eval {
        match v.as_str() {
            "pass" => "supporting",
            "fail" | "error" => "failure",
            _ => "supporting",
        }
    } else {
        match v.as_str() {
            "permit" => "supporting",
            "refuse" | "deny" | "denied" => "enforced",
            _ => "failure",
        }
    }
}

/// A short human description of an entry.
fn describe(ctx: &serde_json::Value, payload: &serde_json::Value, action: &str, is_eval: bool) -> String {
    if is_eval {
        let case = ctx.get("case").and_then(|c| c.as_str()).unwrap_or("eval case");
        let suite = ctx.get("suite").and_then(|s| s.as_str());
        match suite {
            Some(s) => format!("eval case \"{case}\" in suite \"{s}\""),
            None => format!("eval case \"{case}\""),
        }
    } else {
        let principal = payload.get("principal_id").and_then(|p| p.as_str()).unwrap_or("");
        if principal.is_empty() {
            format!("gate decision on {action}")
        } else {
            format!("gate decision on {action} by {principal}")
        }
    }
}
