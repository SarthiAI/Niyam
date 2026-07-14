//! Assembling, signing, and verifying a compliance bundle.
//!
//! [`build_report`] assesses every control in a framework against the verified
//! evidence and the policy coverage, and packages the per-control sections plus the
//! embedded chain proofs into an unsigned [`ComplianceReport`]. [`sign_bundle`] signs
//! the whole thing with the control plane's issuer key into a [`ComplianceBundle`];
//! [`verify_bundle`] checks the top-level signature and re-verifies every embedded
//! chain, so the bundle is tamper-evident and re-verifiable on its own.

use kavach_pq::audit::{parse_jsonl, verify_chain};
use kavach_pq::sign::SignedPayload;
use kavach_pq::{PublicKeyBundle, Signer, Verifier};
use serde::{Deserialize, Serialize};

use crate::error::{PramanaError, Result};
use crate::evidence::{scan, ChainProof, EvidenceItem, SourceChain};
use crate::framework::Framework;

/// The per-framework totals in a bundle.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Totals {
    /// Total controls assessed.
    pub controls: usize,
    /// Controls with passing evidence.
    pub satisfied: usize,
    /// Controls covered by policy but not yet proven by evidence.
    pub partial: usize,
    /// Controls with failing evidence linked to them.
    pub at_risk: usize,
    /// Controls with no coverage or evidence at all.
    pub gap: usize,
}

/// A summary of the sources a bundle drew from.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceSummary {
    /// Chains scanned.
    pub chains_total: usize,
    /// Chains that verified end to end.
    pub chains_verified: usize,
    /// Regulation-linked evidence items found.
    pub evidence_items: usize,
    /// Policy rules carrying regulation refs (the Lipi sidecar size).
    pub policy_rules: usize,
}

/// The bundle manifest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleManifest {
    /// Unique bundle id.
    pub bundle_id: String,
    /// The framework assessed.
    pub framework_id: String,
    /// The framework name.
    pub framework_name: String,
    /// When the bundle was generated (RFC3339).
    pub generated_at: String,
    /// The DID of the issuer (the control plane) that signed it.
    pub issuer_did: String,
    /// The per-status totals.
    pub totals: Totals,
    /// The source summary.
    pub sources: SourceSummary,
}

/// The assessment of one control.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlAssessment {
    /// Control id.
    pub id: String,
    /// Control title.
    pub title: String,
    /// Control intent.
    pub description: String,
    /// The regulation-ref tokens that satisfy it.
    pub refs: Vec<String>,
    /// `satisfied` / `partial` / `at_risk` / `gap`.
    pub status: String,
    /// Policy rules (from the Lipi sidecar) that cover this control.
    pub policy_rules: Vec<String>,
    /// The evidence items linked to this control.
    pub evidence: Vec<EvidenceItem>,
    /// Human notes about coverage, risks, or gaps.
    pub notes: Vec<String>,
}

/// An unsigned compliance report (everything the signature will cover).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComplianceReport {
    /// The manifest.
    pub manifest: BundleManifest,
    /// The per-control assessments.
    pub controls: Vec<ControlAssessment>,
    /// The embedded, re-verifiable chain proofs.
    pub chain_proofs: Vec<ChainProof>,
}

/// A signed compliance bundle.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComplianceBundle {
    /// The manifest.
    pub manifest: BundleManifest,
    /// The per-control assessments.
    pub controls: Vec<ControlAssessment>,
    /// The embedded, re-verifiable chain proofs.
    pub chain_proofs: Vec<ChainProof>,
    /// The issuer's public bundle (verifies the signature).
    pub issuer_bundle: PublicKeyBundle,
    /// The issuer's signature over {manifest, controls, chain_proofs}.
    pub signature: SignedPayload,
}

/// The result of verifying a bundle.
#[derive(Debug, Clone)]
pub struct VerifyReport {
    /// Controls in the bundle.
    pub controls: usize,
    /// Embedded chains.
    pub chains: usize,
    /// Chains that re-verified.
    pub chains_verified: usize,
    /// The issuer DID (cross-check against the known control plane).
    pub issuer_did: String,
}

/// Assess `framework` against the verified evidence in `chains` and the Lipi
/// regulation `sidecar` (rule name -> refs), producing an unsigned report.
pub fn build_report(
    framework: &Framework,
    sidecar: &[(String, Vec<String>)],
    chains: &[SourceChain],
) -> ComplianceReport {
    // Scan + verify every chain; collect all regulation-linked items, and embed the
    // chains that actually contributed evidence so the bundle re-verifies on its own.
    let mut all_items: Vec<EvidenceItem> = Vec::new();
    let mut chain_proofs: Vec<ChainProof> = Vec::new();
    let mut chains_verified = 0usize;
    for chain in chains {
        let s = scan(chain, sidecar);
        if s.verified {
            chains_verified += 1;
        }
        if !s.items.is_empty() {
            chain_proofs.push(ChainProof {
                chain_id: chain.id.clone(),
                source: chain.source.clone(),
                entry_count: s.entry_count,
                verified: s.verified,
                head_hash: s.head_hash,
                jsonl: chain.jsonl.clone(),
                bundle: chain.bundle.clone(),
                hybrid: chain.hybrid,
            });
        }
        all_items.extend(s.items);
    }

    let mut controls = Vec::with_capacity(framework.controls.len());
    let mut totals = Totals { controls: framework.controls.len(), satisfied: 0, partial: 0, at_risk: 0, gap: 0 };

    for control in &framework.controls {
        let policy_rules: Vec<String> = sidecar
            .iter()
            .filter(|(_, refs)| refs.iter().any(|r| control.matches(r)))
            .map(|(rule, _)| rule.clone())
            .collect();
        let evidence: Vec<EvidenceItem> = all_items
            .iter()
            .filter(|item| item.refs.iter().any(|r| control.matches(r)))
            .cloned()
            .collect();

        let has_failure = evidence.iter().any(|e| e.kind == "failure");
        let has_support = evidence.iter().any(|e| e.kind == "supporting" || e.kind == "enforced");
        let status = if has_failure {
            "at_risk"
        } else if has_support {
            "satisfied"
        } else if !policy_rules.is_empty() {
            "partial"
        } else {
            "gap"
        };
        match status {
            "satisfied" => totals.satisfied += 1,
            "partial" => totals.partial += 1,
            "at_risk" => totals.at_risk += 1,
            _ => totals.gap += 1,
        }

        let notes = control_notes(status, &policy_rules, &evidence);
        controls.push(ControlAssessment {
            id: control.id.clone(),
            title: control.title.clone(),
            description: control.description.clone(),
            refs: control.refs.clone(),
            status: status.to_string(),
            policy_rules,
            evidence,
            notes,
        });
    }

    let manifest = BundleManifest {
        bundle_id: uuid::Uuid::new_v4().to_string(),
        framework_id: framework.id.clone(),
        framework_name: framework.name.clone(),
        generated_at: chrono::Utc::now().to_rfc3339(),
        issuer_did: String::new(), // set at signing time
        totals,
        sources: SourceSummary {
            chains_total: chains.len(),
            chains_verified,
            evidence_items: all_items.len(),
            policy_rules: sidecar.len(),
        },
    };

    ComplianceReport { manifest, controls, chain_proofs }
}

fn control_notes(status: &str, policy_rules: &[String], evidence: &[EvidenceItem]) -> Vec<String> {
    match status {
        "gap" => vec!["No policy rule or eval evidence references this control.".to_string()],
        "partial" => vec![format!(
            "Covered by policy ({} rule{}) but not yet proven by passing evidence.",
            policy_rules.len(),
            if policy_rules.len() == 1 { "" } else { "s" }
        )],
        "at_risk" => {
            let f = evidence.iter().filter(|e| e.kind == "failure").count();
            vec![format!(
                "{f} failing eval{} linked to this control - do not rely on it until resolved.",
                if f == 1 { "" } else { "s" }
            )]
        }
        "satisfied" => {
            let enforced = evidence.iter().filter(|e| e.kind == "enforced").count();
            if enforced > 0 {
                vec![format!("{enforced} attempt{} blocked by enforcement.", if enforced == 1 { "" } else { "s" })]
            } else {
                Vec::new()
            }
        }
        _ => Vec::new(),
    }
}

/// The exact bytes the top-level signature covers.
#[derive(Serialize)]
struct Signable<'a> {
    manifest: &'a BundleManifest,
    controls: &'a [ControlAssessment],
    chain_proofs: &'a [ChainProof],
}

fn signable_bytes(
    manifest: &BundleManifest,
    controls: &[ControlAssessment],
    chain_proofs: &[ChainProof],
) -> Result<Vec<u8>> {
    serde_json::to_vec(&Signable { manifest, controls, chain_proofs })
        .map_err(|e| PramanaError::Serialization(e.to_string()))
}

/// Sign a report into a bundle with the issuer key, stamping the issuer DID.
pub fn sign_bundle(
    mut report: ComplianceReport,
    issuer_did: &str,
    signer: &Signer,
    issuer_bundle: PublicKeyBundle,
) -> Result<ComplianceBundle> {
    report.manifest.issuer_did = issuer_did.to_string();
    let bytes = signable_bytes(&report.manifest, &report.controls, &report.chain_proofs)?;
    let signature = signer.sign(&bytes).map_err(|e| PramanaError::Signing(e.to_string()))?;
    Ok(ComplianceBundle {
        manifest: report.manifest,
        controls: report.controls,
        chain_proofs: report.chain_proofs,
        issuer_bundle,
        signature,
    })
}

/// Fully verify a bundle: the top-level signature over its content against the
/// embedded issuer bundle, and every embedded chain proof re-verified end to end.
pub fn verify_bundle(bundle: &ComplianceBundle) -> Result<VerifyReport> {
    // 1. Top-level signature, bound to the exact content bytes.
    let bytes = signable_bytes(&bundle.manifest, &bundle.controls, &bundle.chain_proofs)?;
    if bytes != bundle.signature.data {
        return Err(PramanaError::Verification(
            "bundle content does not match its signature".to_string(),
        ));
    }
    let hybrid = bundle.signature.ed25519_signature.is_some();
    Verifier::from_bundle(&bundle.issuer_bundle, hybrid)
        .verify(&bundle.signature)
        .map_err(|e| PramanaError::Verification(format!("bundle signature: {e}")))?;

    // 2. Re-verify every embedded chain, and confirm each recorded proof is honest.
    let mut chains_verified = 0usize;
    for p in &bundle.chain_proofs {
        let entries = parse_jsonl(p.jsonl.as_bytes())
            .map_err(|e| PramanaError::Verification(format!("chain {}: parse: {e}", p.chain_id)))?;
        let ok = verify_chain(&entries, &Verifier::from_bundle(&p.bundle, p.hybrid)).is_ok();
        if ok != p.verified {
            return Err(PramanaError::Verification(format!(
                "chain {} proof is dishonest (recorded verified={}, recomputed={})",
                p.chain_id, p.verified, ok
            )));
        }
        if ok {
            chains_verified += 1;
        }
    }

    Ok(VerifyReport {
        controls: bundle.controls.len(),
        chains: bundle.chain_proofs.len(),
        chains_verified,
        issuer_did: bundle.manifest.issuer_did.clone(),
    })
}
