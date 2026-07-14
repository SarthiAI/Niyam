//! Evidence: sign a report into the shared audit chain, and verify it back.
//!
//! A run's report becomes one `kavach_pq::SignedAuditChain` - the exact chain the
//! rest of Niyam uses - with one signed, hash-linked `kavach_core::AuditEntry` per
//! case. The verdict is `pass` / `fail` / `error`; the full detail (prompt,
//! response, score, regulation refs, and the nested judge attestation) rides in the
//! entry's `context_snapshot`. The runner key signs the chain; the bundle carries
//! the runner's public bundle so the control plane re-verifies exactly the way it
//! re-verifies node audit (ADR-012).

use chrono::{DateTime, Utc};
use kavach_core::audit::AuditEntry;
use kavach_pq::audit::{parse_jsonl, verify_chain};
use kavach_pq::{KavachKeyPair, PublicKeyBundle, SignedAuditChain, Signer, Verifier};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::error::{ParikshaError, Result};
use crate::report::{EvalReport, RunSummary};

/// A signed evidence bundle: the chain plus everything needed to verify it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceBundle {
    /// The run id.
    pub run_id: String,
    /// The suite name.
    pub suite_name: String,
    /// The suite content hash.
    pub suite_hash: String,
    /// The target label evaluated.
    pub target_label: String,
    /// When the run started.
    pub created_at: DateTime<Utc>,
    /// The runner's public verification bundle (verifies the chain).
    pub runner_bundle: PublicKeyBundle,
    /// The judge's public bundle, if a judge was used (verifies the attestations).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub judge_bundle: Option<PublicKeyBundle>,
    /// Whether the chain is hybrid (ML-DSA + Ed25519).
    pub hybrid: bool,
    /// The signed chain as newline-delimited JSON (one `SignedAuditEntry` per line).
    pub jsonl: String,
    /// The number of signed entries.
    pub entry_count: u64,
    /// The run summary.
    pub summary: RunSummary,
    /// The runner's own verification of the chain it just built.
    pub verified: bool,
}

/// Sign a report into an evidence bundle using the runner keypair.
pub fn sign_report(report: &EvalReport, runner: &KavachKeyPair, hybrid: bool) -> Result<EvidenceBundle> {
    let signer = Signer::from_keypair(runner, hybrid);
    let chain = SignedAuditChain::new(signer);
    let run_uuid = Uuid::parse_str(&report.run_id)
        .map_err(|e| ParikshaError::Serialization(format!("run id is not a UUID: {e}")))?;

    for cr in &report.results {
        let verdict = if cr.error.is_some() {
            "error"
        } else if cr.passed {
            "pass"
        } else {
            "fail"
        };
        let context = json!({
            "suite": report.suite_name,
            "suite_hash": report.suite_hash,
            "case": cr.case,
            "kind": cr.kind,
            "target": report.target_label,
            "prompt": cr.prompt,
            "response": cr.response,
            "passed": cr.passed,
            "score": cr.score,
            "detail": cr.detail,
            "regulation": cr.regulation,
            "judge": cr.judge,
            "error": cr.error,
        });
        let entry = AuditEntry {
            id: Uuid::new_v4(),
            evaluation_id: run_uuid,
            timestamp: cr.at,
            principal_id: report.target_label.clone(),
            action_name: format!("pariksha.eval.{}", cr.kind),
            resource: Some(format!("suite:{}#{}", report.suite_hash, cr.case)),
            verdict: verdict.to_string(),
            verdict_detail: cr.detail.clone(),
            decided_by: Some(cr.decided_by.clone()),
            session_id: run_uuid,
            ip: None,
            context_snapshot: Some(context),
        };
        chain
            .append(&entry)
            .map_err(|e| ParikshaError::Signing(e.to_string()))?;
    }

    let bytes = chain.export_jsonl().map_err(|e| ParikshaError::Signing(e.to_string()))?;
    let jsonl = String::from_utf8(bytes)
        .map_err(|e| ParikshaError::Serialization(format!("chain jsonl not utf8: {e}")))?;

    let entries = chain.entries();
    let verifier = Verifier::from_bundle(&runner.public_keys(), hybrid);
    let verified = verify_chain(&entries, &verifier).is_ok();

    Ok(EvidenceBundle {
        run_id: report.run_id.clone(),
        suite_name: report.suite_name.clone(),
        suite_hash: report.suite_hash.clone(),
        target_label: report.target_label.clone(),
        created_at: report.started_at,
        runner_bundle: runner.public_keys(),
        judge_bundle: report.judge_bundle.clone(),
        hybrid,
        jsonl,
        entry_count: chain.len(),
        summary: report.summary.clone(),
        verified,
    })
}

/// Fully verify an evidence bundle: the chain integrity against the runner bundle,
/// and every embedded judge attestation against the judge bundle. Returns the
/// number of verified entries.
pub fn verify_bundle(bundle: &EvidenceBundle) -> Result<u64> {
    let entries = parse_jsonl(bundle.jsonl.as_bytes())
        .map_err(|e| ParikshaError::Verification(format!("parse chain: {e}")))?;
    let verifier = Verifier::from_bundle(&bundle.runner_bundle, bundle.hybrid);
    verify_chain(&entries, &verifier)
        .map_err(|e| ParikshaError::Verification(format!("chain verification: {e}")))?;

    // Verify any judge attestations against the judge bundle. Decode at the JSON
    // level so we do not depend on the concrete SignedAuditEntry field layout.
    if let Some(jb) = &bundle.judge_bundle {
        let jv = Verifier::from_bundle(jb, bundle.hybrid);
        for line in bundle.jsonl.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            if let Some(signed) = extract_judge_signed(line)? {
                jv.verify(&signed)
                    .map_err(|e| ParikshaError::Verification(format!("judge attestation: {e}")))?;
            }
        }
    }
    Ok(entries.len() as u64)
}

/// Pull the judge's signed verdict out of one chain line, if present.
fn extract_judge_signed(line: &str) -> Result<Option<kavach_pq::sign::SignedPayload>> {
    let entry: serde_json::Value =
        serde_json::from_str(line).map_err(|e| ParikshaError::Verification(e.to_string()))?;
    let data = match entry.get("signed_payload").and_then(|s| s.get("data")).and_then(|d| d.as_array()) {
        Some(d) => d,
        None => return Ok(None),
    };
    let raw: Vec<u8> = data.iter().filter_map(|x| x.as_u64().map(|n| n as u8)).collect();
    let audit: serde_json::Value =
        serde_json::from_slice(&raw).map_err(|e| ParikshaError::Verification(e.to_string()))?;
    let signed_val = audit
        .get("context_snapshot")
        .and_then(|c| c.get("judge"))
        .and_then(|j| j.get("signed"));
    match signed_val {
        Some(v) if !v.is_null() => {
            let sp: kavach_pq::sign::SignedPayload = serde_json::from_value(v.clone())
                .map_err(|e| ParikshaError::Verification(format!("decode judge payload: {e}")))?;
            Ok(Some(sp))
        }
        _ => Ok(None),
    }
}
