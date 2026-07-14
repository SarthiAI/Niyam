//! The control-plane persistent store: a single JSON file written atomically,
//! guarded by an async RwLock. Holds the node registry, the issued client-auth
//! keys, the current central policy, the latest audit pushed by each node, and an
//! admin action log. Single-instance control plane; one writer.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

use crate::protocol::{ComplianceReportInfo, KeyRecord};

#[derive(Serialize, Deserialize, Clone)]
pub struct Node {
    pub id: String,
    pub name: String,
    pub token_hash: String,
    pub enrolled_at: String,
    pub last_seen: Option<String>,
    /// The node's public verification bundle (JSON), pinned at enrollment.
    #[serde(default)]
    pub public_bundle: String,
    #[serde(default)]
    pub hybrid: bool,
    #[serde(default)]
    pub audit_jsonl: String,
    #[serde(default)]
    pub audit_entries: u64,
    /// The node's own self-report.
    #[serde(default)]
    pub audit_verified: bool,
    /// The control plane's independent verification of the pushed chain.
    #[serde(default)]
    pub audit_center_verified: bool,
    /// The `entry_hash` of the last stored audit entry, so an incremental push can be
    /// verified to link onto the chain the centre already holds without re-verifying
    /// from genesis (P13).
    #[serde(default)]
    pub audit_last_hash: String,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct AdminAction {
    pub at: String,
    pub action: String,
    pub detail: String,
}

/// A registered agent identity (public parts only; the secret keypair was shown
/// once at creation and is held by the agent, never stored here).
#[derive(Serialize, Deserialize, Clone)]
pub struct StoredAgent {
    pub did: String,
    pub name: String,
    pub method: mudra::DidMethod,
    pub bundle: kavach_pq::PublicKeyBundle,
    pub created_at: String,
}

/// Metadata for a minted capability token (never the token itself; it is a bearer
/// capability shown once at mint time).
#[derive(Serialize, Deserialize, Clone)]
pub struct StoredToken {
    pub token_id: String,
    pub subject_did: String,
    pub scopes: Vec<mudra::Scope>,
    pub issued_at: String,
    pub expires_at: String,
    pub revoked: bool,
}

/// A submitted, centre-verified evidence run (Pariksha, P06). The signed chain is
/// kept verbatim so the console can decode each case and hand it to an auditor; the
/// public bundles are kept so the run stays independently re-verifiable.
#[derive(Serialize, Deserialize, Clone)]
pub struct StoredEvidence {
    pub run_id: String,
    pub suite_name: String,
    pub suite_hash: String,
    pub target_label: String,
    pub at: String,
    pub entry_count: u64,
    pub hybrid: bool,
    pub runner_bundle: serde_json::Value,
    #[serde(default)]
    pub judge_bundle: Option<serde_json::Value>,
    pub jsonl: String,
    pub summary: pariksha::RunSummary,
    /// The runner's own self-report.
    pub self_verified: bool,
    /// The control plane's independent verification (authoritative).
    pub center_verified: bool,
    /// The pinned runner that submitted this evidence (P14). `None` for evidence
    /// submitted before runner pinning existed.
    #[serde(default)]
    pub runner_id: Option<String>,
    #[serde(default)]
    pub runner_name: Option<String>,
}

/// A pinned evaluation runner (P14): a trusted identity that may submit signed eval
/// evidence. Its public signing bundle is pinned so submitted evidence must be signed
/// by exactly this key; its submit token authorizes only the evidence endpoint, never
/// the admin surface (separation of duties from the admin token).
#[derive(Serialize, Deserialize, Clone)]
pub struct StoredRunner {
    pub id: String,
    pub name: String,
    /// The runner's pinned public signing bundle. Submitted evidence must carry a
    /// `runner_bundle` equal to this.
    pub bundle: kavach_pq::PublicKeyBundle,
    /// sha256 of the scoped submit token (never the token itself).
    pub submit_token_hash: String,
    pub created_at: String,
    #[serde(default)]
    pub revoked: bool,
}

#[derive(Serialize, Deserialize, Default)]
pub struct StoreData {
    #[serde(default)]
    pub nodes: HashMap<String, Node>,
    #[serde(default)]
    pub keys: Vec<KeyRecord>,
    #[serde(default)]
    pub policy_toml: String,
    #[serde(default)]
    pub policy_version: String,
    /// The Lipi policy source (the single source of truth). Empty if policy was
    /// set as raw Kavach TOML via the legacy endpoint.
    #[serde(default)]
    pub policy_source: String,
    /// The per-rule regulation references from the last compile (sidecar for
    /// Pramana, P07).
    #[serde(default)]
    pub policy_regulation: Vec<lipi::RegulationEntry>,
    /// The Marg blocks from the last compile.
    #[serde(default)]
    pub policy_marg_toml: String,
    /// The 12-hex version of the Marg blocks, so nodes detect a Marg-only change
    /// (a budget or route edit that changed no Kavach rule) (P12).
    #[serde(default)]
    pub policy_marg_version: String,
    #[serde(default)]
    pub admin_actions: Vec<AdminAction>,
    #[serde(default)]
    pub agents: HashMap<String, StoredAgent>,
    #[serde(default)]
    pub tokens: Vec<StoredToken>,
    /// Signed eval evidence runs submitted by Pariksha (P06).
    #[serde(default)]
    pub evidence: Vec<StoredEvidence>,
    /// History of generated compliance bundles (Pramana, P07).
    #[serde(default)]
    pub compliance_reports: Vec<ComplianceReportInfo>,
    /// Pinned evaluation runners allowed to submit signed evidence (P14).
    #[serde(default)]
    pub runners: HashMap<String, StoredRunner>,
    /// Operator-registered custom compliance frameworks, alongside the built-ins (P14).
    #[serde(default)]
    pub custom_frameworks: Vec<pramana::Framework>,
}

pub struct ControlStore {
    path: PathBuf,
    data: RwLock<StoreData>,
}

impl ControlStore {
    pub async fn load(path: PathBuf) -> anyhow::Result<Arc<Self>> {
        let data = if path.exists() {
            let text = tokio::fs::read_to_string(&path).await?;
            serde_json::from_str(&text)
                .map_err(|e| anyhow::anyhow!("parsing control store {}: {e}", path.display()))?
        } else {
            StoreData::default()
        };
        Ok(Arc::new(Self { path, data: RwLock::new(data) }))
    }

    async fn persist(&self, data: &StoreData) -> anyhow::Result<()> {
        let tmp = self.path.with_extension("json.tmp");
        let text = serde_json::to_string_pretty(data)?;
        tokio::fs::write(&tmp, text).await?;
        tokio::fs::rename(&tmp, &self.path).await?;
        Ok(())
    }

    pub async fn register_node(&self, node: Node) -> anyhow::Result<()> {
        let mut data = self.data.write().await;
        data.nodes.insert(node.id.clone(), node);
        self.persist(&data).await
    }

    pub async fn node_by_token_hash(&self, hash: &str) -> Option<Node> {
        let data = self.data.read().await;
        data.nodes.values().find(|n| n.token_hash == hash).cloned()
    }

    pub async fn set_policy(&self, toml: String, version: String) -> anyhow::Result<()> {
        let mut data = self.data.write().await;
        data.policy_toml = toml;
        data.policy_version = version;
        self.persist(&data).await
    }

    pub async fn policy(&self) -> (String, String) {
        let data = self.data.read().await;
        (data.policy_version.clone(), data.policy_toml.clone())
    }

    /// Set policy from a compiled Lipi source: store the source and the compiled
    /// artifact (what nodes pull), plus the regulation sidecar and Marg blocks.
    #[allow(clippy::too_many_arguments)]
    pub async fn set_policy_source(
        &self,
        source: String,
        compiled_toml: String,
        version: String,
        regulation: Vec<lipi::RegulationEntry>,
        marg_toml: String,
        marg_version: String,
    ) -> anyhow::Result<()> {
        let mut data = self.data.write().await;
        data.policy_source = source;
        data.policy_toml = compiled_toml;
        data.policy_version = version;
        data.policy_regulation = regulation;
        data.policy_marg_toml = marg_toml;
        data.policy_marg_version = marg_version;
        self.persist(&data).await
    }

    /// The stored Lipi source, its regulation sidecar, and Marg blocks.
    pub async fn policy_source(&self) -> (String, Vec<lipi::RegulationEntry>, String) {
        let data = self.data.read().await;
        (
            data.policy_source.clone(),
            data.policy_regulation.clone(),
            data.policy_marg_toml.clone(),
        )
    }

    /// The central Marg config the control plane distributes to nodes: its version
    /// and the compiled blocks TOML (P12).
    pub async fn marg_config(&self) -> (String, String) {
        let data = self.data.read().await;
        (data.policy_marg_version.clone(), data.policy_marg_toml.clone())
    }

    pub async fn add_key(&self, key: KeyRecord) -> anyhow::Result<()> {
        let mut data = self.data.write().await;
        data.keys.push(key);
        self.persist(&data).await
    }

    pub async fn keys(&self) -> Vec<KeyRecord> {
        self.data.read().await.keys.clone()
    }

    /// Mark a client-auth key revoked. Nodes learn this on their next key pull and
    /// revoke it in their Marg store, so it is rejected at the gateway (P11).
    pub async fn revoke_key(&self, key_id: &str) -> anyhow::Result<bool> {
        let mut data = self.data.write().await;
        let mut found = false;
        for k in data.keys.iter_mut() {
            if k.id == key_id {
                k.revoked = true;
                found = true;
            }
        }
        if found {
            self.persist(&data).await?;
        }
        Ok(found)
    }

    /// Replace a node's stored audit chain wholesale (a full (re)sync push, P13).
    pub async fn replace_audit(
        &self,
        token_hash: &str,
        jsonl: String,
        entry_count: u64,
        node_verified: bool,
        center_verified: bool,
        last_hash: String,
    ) -> anyhow::Result<bool> {
        let mut data = self.data.write().await;
        let now = chrono::Utc::now().to_rfc3339();
        match data.nodes.values_mut().find(|n| n.token_hash == token_hash) {
            Some(node) => {
                node.audit_jsonl = jsonl;
                node.audit_entries = entry_count;
                node.audit_verified = node_verified;
                node.audit_center_verified = center_verified;
                node.audit_last_hash = last_hash;
                node.last_seen = Some(now);
                self.persist(&data).await?;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Append a verified segment onto a node's stored audit chain (an incremental
    /// push, P13). The caller has already verified the segment links onto the stored
    /// chain; this only concatenates and advances the counters.
    pub async fn append_audit(
        &self,
        token_hash: &str,
        segment_jsonl: &str,
        added: u64,
        node_verified: bool,
        center_verified: bool,
        last_hash: String,
    ) -> anyhow::Result<bool> {
        let mut data = self.data.write().await;
        let now = chrono::Utc::now().to_rfc3339();
        match data.nodes.values_mut().find(|n| n.token_hash == token_hash) {
            Some(node) => {
                if !node.audit_jsonl.is_empty() && !node.audit_jsonl.ends_with('\n') {
                    node.audit_jsonl.push('\n');
                }
                node.audit_jsonl.push_str(segment_jsonl);
                node.audit_entries += added;
                node.audit_verified = node_verified;
                node.audit_center_verified = center_verified;
                node.audit_last_hash = last_hash;
                node.last_seen = Some(now);
                self.persist(&data).await?;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Mark a node's stored audit chain as failing independent verification (a
    /// tampered or non-linking segment was rejected, P13).
    pub async fn mark_audit_unverified(&self, token_hash: &str) -> anyhow::Result<bool> {
        let mut data = self.data.write().await;
        let now = chrono::Utc::now().to_rfc3339();
        match data.nodes.values_mut().find(|n| n.token_hash == token_hash) {
            Some(node) => {
                node.audit_center_verified = false;
                node.last_seen = Some(now);
                self.persist(&data).await?;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    pub async fn nodes(&self) -> Vec<Node> {
        let mut v: Vec<Node> = self.data.read().await.nodes.values().cloned().collect();
        v.sort_by(|a, b| a.enrolled_at.cmp(&b.enrolled_at));
        v
    }

    pub async fn admin_actions(&self) -> Vec<AdminAction> {
        self.data.read().await.admin_actions.clone()
    }

    // ── agents + capability tokens (P04) ─────────────────────────────────────

    pub async fn add_agent(&self, agent: StoredAgent) -> anyhow::Result<()> {
        let mut data = self.data.write().await;
        data.agents.insert(agent.did.clone(), agent);
        self.persist(&data).await
    }

    pub async fn agent_by_did(&self, did: &str) -> Option<StoredAgent> {
        self.data.read().await.agents.get(did).cloned()
    }

    pub async fn agents(&self) -> Vec<StoredAgent> {
        let mut v: Vec<StoredAgent> = self.data.read().await.agents.values().cloned().collect();
        v.sort_by(|a, b| a.created_at.cmp(&b.created_at));
        v
    }

    pub async fn add_token(&self, token: StoredToken) -> anyhow::Result<()> {
        let mut data = self.data.write().await;
        data.tokens.push(token);
        self.persist(&data).await
    }

    pub async fn tokens(&self) -> Vec<StoredToken> {
        self.data.read().await.tokens.clone()
    }

    /// The ids of every revoked token, for distribution to enrolled nodes/SDKs so
    /// their in-process guards refuse revoked capabilities (P08 node-side pull).
    pub async fn revoked_token_ids(&self) -> Vec<String> {
        self.data
            .read()
            .await
            .tokens
            .iter()
            .filter(|t| t.revoked)
            .map(|t| t.token_id.clone())
            .collect()
    }

    pub async fn revoke_token(&self, token_id: &str) -> anyhow::Result<bool> {
        let mut data = self.data.write().await;
        let mut found = false;
        for t in data.tokens.iter_mut() {
            if t.token_id == token_id {
                t.revoked = true;
                found = true;
            }
        }
        if found {
            self.persist(&data).await?;
        }
        Ok(found)
    }

    // ── eval evidence (Pariksha, P06) ────────────────────────────────────────

    pub async fn add_evidence(&self, evidence: StoredEvidence) -> anyhow::Result<()> {
        let mut data = self.data.write().await;
        data.evidence.push(evidence);
        self.persist(&data).await
    }

    pub async fn evidence(&self) -> Vec<StoredEvidence> {
        let mut v: Vec<StoredEvidence> = self.data.read().await.evidence.clone();
        v.sort_by(|a, b| a.at.cmp(&b.at));
        v
    }

    // ── compliance bundle history (Pramana, P07) ─────────────────────────────

    pub async fn add_compliance_report(&self, report: ComplianceReportInfo) -> anyhow::Result<()> {
        let mut data = self.data.write().await;
        data.compliance_reports.push(report);
        self.persist(&data).await
    }

    pub async fn compliance_reports(&self) -> Vec<ComplianceReportInfo> {
        self.data.read().await.compliance_reports.clone()
    }

    // ── eval runners + custom frameworks (P14) ───────────────────────────────

    pub async fn add_runner(&self, runner: StoredRunner) -> anyhow::Result<()> {
        let mut data = self.data.write().await;
        data.runners.insert(runner.id.clone(), runner);
        self.persist(&data).await
    }

    /// Resolve a runner by its submit-token hash (the auth check for evidence submit).
    /// A revoked runner does not resolve.
    pub async fn runner_by_token_hash(&self, hash: &str) -> Option<StoredRunner> {
        self.data
            .read()
            .await
            .runners
            .values()
            .find(|r| r.submit_token_hash == hash && !r.revoked)
            .cloned()
    }

    pub async fn runners(&self) -> Vec<StoredRunner> {
        let mut v: Vec<StoredRunner> = self.data.read().await.runners.values().cloned().collect();
        v.sort_by(|a, b| a.created_at.cmp(&b.created_at));
        v
    }

    pub async fn revoke_runner(&self, id: &str) -> anyhow::Result<bool> {
        let mut data = self.data.write().await;
        match data.runners.get_mut(id) {
            Some(r) => {
                r.revoked = true;
                self.persist(&data).await?;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Add or replace a custom framework (matched by id).
    pub async fn add_custom_framework(&self, fw: pramana::Framework) -> anyhow::Result<()> {
        let mut data = self.data.write().await;
        data.custom_frameworks.retain(|f| f.id != fw.id);
        data.custom_frameworks.push(fw);
        self.persist(&data).await
    }

    pub async fn custom_frameworks(&self) -> Vec<pramana::Framework> {
        self.data.read().await.custom_frameworks.clone()
    }

    pub async fn record_admin(&self, action: &str, detail: &str) -> anyhow::Result<()> {
        let mut data = self.data.write().await;
        data.admin_actions.push(AdminAction {
            at: chrono::Utc::now().to_rfc3339(),
            action: action.to_string(),
            detail: detail.to_string(),
        });
        self.persist(&data).await
    }
}
