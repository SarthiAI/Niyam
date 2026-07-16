//! The control-plane store: state in memory for fast reads, written THROUGH a
//! pluggable backend (SQLite by default, or the shared Postgres) per mutation, so
//! the write path is O(changed) not O(whole file) (P18, ADR-025). Holds the node
//! registry, issued client-auth keys, the central policy, agents + capability
//! tokens, signed eval evidence, compliance history, pinned runners, custom
//! frameworks, and an admin action log. Audit lives in its own append-only table.

use std::collections::HashMap;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

use crate::config::ResolvedControlStore;
use crate::control_backend::{
    ControlBackend, SqlxBackend, T_ADMIN, T_AGENTS, T_COMPLIANCE, T_EVIDENCE, T_FRAMEWORKS, T_KEYS,
    T_NODES, T_POLICY, T_RUNNERS, T_TOKENS,
};
use crate::metrics::Metrics;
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

/// The policy singleton, stored as one row (key `"current"`).
#[derive(Serialize, Deserialize, Default)]
struct PolicyDoc {
    policy_toml: String,
    policy_version: String,
    policy_source: String,
    policy_regulation: Vec<lipi::RegulationEntry>,
    policy_marg_toml: String,
    policy_marg_version: String,
}

fn to_doc<T: Serialize>(v: &T) -> anyhow::Result<String> {
    Ok(serde_json::to_string(v)?)
}

/// Serialize a node's record. The record is metadata only: the audit chain lives
/// in its own append-only table and is served from there on demand, never held in
/// this record (P19, ADR-026).
fn node_meta_doc(node: &Node) -> anyhow::Result<String> {
    Ok(serde_json::to_string(node)?)
}

fn policy_doc(d: &StoreData) -> PolicyDoc {
    PolicyDoc {
        policy_toml: d.policy_toml.clone(),
        policy_version: d.policy_version.clone(),
        policy_source: d.policy_source.clone(),
        policy_regulation: d.policy_regulation.clone(),
        policy_marg_toml: d.policy_marg_toml.clone(),
        policy_marg_version: d.policy_marg_version.clone(),
    }
}

pub struct ControlStore {
    backend: Arc<dyn ControlBackend>,
    data: RwLock<StoreData>,
    metrics: Metrics,
}

impl ControlStore {
    /// Open the store on the resolved backend and rebuild the in-memory state. The
    /// `metrics` handle counts store-write failures at the one choke point (ADR-027).
    pub async fn load(store: ResolvedControlStore, metrics: Metrics) -> anyhow::Result<Arc<Self>> {
        let backend: Arc<dyn ControlBackend> = Arc::new(SqlxBackend::connect(&store).await?);
        let data = Self::load_all(backend.as_ref()).await?;
        Ok(Arc::new(Self { backend, data: RwLock::new(data), metrics }))
    }

    /// A backend upsert that counts a store-write failure before re-raising, so every
    /// write path is instrumented in one place (ADR-027).
    async fn wupsert(&self, table: &str, key: &str, doc: &str) -> anyhow::Result<()> {
        let r = self.backend.upsert(table, key, doc).await;
        if r.is_err() {
            self.metrics.store_write_errors_total.inc();
        }
        r
    }

    async fn wreplace_audit(&self, node_id: &str, jsonl: &str) -> anyhow::Result<()> {
        let r = self.backend.replace_audit(node_id, jsonl).await;
        if r.is_err() {
            self.metrics.store_write_errors_total.inc();
        }
        r
    }

    async fn wappend_audit_segment(&self, node_id: &str, seq: i64, jsonl: &str) -> anyhow::Result<()> {
        let r = self.backend.append_audit_segment(node_id, seq, jsonl).await;
        if r.is_err() {
            self.metrics.store_write_errors_total.inc();
        }
        r
    }

    async fn load_all(b: &dyn ControlBackend) -> anyhow::Result<StoreData> {
        let mut d = StoreData::default();
        for doc in b.load_docs(T_NODES).await? {
            let n: Node = serde_json::from_str(&doc)?;
            d.nodes.insert(n.id.clone(), n);
        }
        // Audit is NOT loaded into RAM: node records carry only metadata (entry
        // count, last hash, verified flags), and the audit chain is served from the
        // append-only table on demand (P19, ADR-026).
        for doc in b.load_docs(T_KEYS).await? {
            d.keys.push(serde_json::from_str(&doc)?);
        }
        for doc in b.load_docs(T_TOKENS).await? {
            d.tokens.push(serde_json::from_str(&doc)?);
        }
        for doc in b.load_docs(T_AGENTS).await? {
            let a: StoredAgent = serde_json::from_str(&doc)?;
            d.agents.insert(a.did.clone(), a);
        }
        for doc in b.load_docs(T_EVIDENCE).await? {
            d.evidence.push(serde_json::from_str(&doc)?);
        }
        for doc in b.load_docs(T_COMPLIANCE).await? {
            d.compliance_reports.push(serde_json::from_str(&doc)?);
        }
        for doc in b.load_docs(T_RUNNERS).await? {
            let r: StoredRunner = serde_json::from_str(&doc)?;
            d.runners.insert(r.id.clone(), r);
        }
        for doc in b.load_docs(T_FRAMEWORKS).await? {
            d.custom_frameworks.push(serde_json::from_str(&doc)?);
        }
        for doc in b.load_docs(T_ADMIN).await? {
            d.admin_actions.push(serde_json::from_str(&doc)?);
        }
        d.admin_actions.sort_by(|a, b| a.at.cmp(&b.at));
        if let Some(doc) = b.load_docs(T_POLICY).await?.into_iter().next() {
            let p: PolicyDoc = serde_json::from_str(&doc)?;
            d.policy_toml = p.policy_toml;
            d.policy_version = p.policy_version;
            d.policy_source = p.policy_source;
            d.policy_regulation = p.policy_regulation;
            d.policy_marg_toml = p.policy_marg_toml;
            d.policy_marg_version = p.policy_marg_version;
        }
        Ok(d)
    }

    pub async fn register_node(&self, node: Node) -> anyhow::Result<()> {
        let mut data = self.data.write().await;
        self.wupsert(T_NODES, &node.id, &node_meta_doc(&node)?).await?;
        data.nodes.insert(node.id.clone(), node);
        self.metrics.nodes_total.set(data.nodes.len() as i64);
        Ok(())
    }

    /// Set the registered-node gauge from the current in-memory count (called at
    /// startup so a restart reports the loaded fleet size, ADR-027).
    pub async fn refresh_node_gauge(&self) {
        let n = self.data.read().await.nodes.len();
        self.metrics.nodes_total.set(n as i64);
    }

    /// Reload the in-memory read cache from the store, so a control-plane instance
    /// sees writes made by ANOTHER instance sharing the same Postgres (HA, ADR-030).
    /// The store is the source of truth (every write is write-through). Held under the
    /// data write lock across the reload so it never races a concurrent local write
    /// (no lost update); the brief read-pause is bounded by the store read and only
    /// happens every `cache_refresh_seconds`. Audit blobs are NOT loaded (P19); only
    /// entity state + node metadata are reconciled. A no-op for a single instance
    /// (leave `cache_refresh_seconds = 0`).
    pub async fn reconcile_from_store(&self) -> anyhow::Result<()> {
        let mut data = self.data.write().await;
        let fresh = Self::load_all(self.backend.as_ref()).await?;
        *data = fresh;
        let n = data.nodes.len();
        drop(data);
        self.metrics.nodes_total.set(n as i64);
        Ok(())
    }

    pub async fn node_by_token_hash(&self, hash: &str) -> Option<Node> {
        let data = self.data.read().await;
        data.nodes.values().find(|n| n.token_hash == hash).cloned()
    }

    pub async fn set_policy(&self, toml: String, version: String) -> anyhow::Result<()> {
        let mut data = self.data.write().await;
        let mut doc = policy_doc(&data);
        doc.policy_toml = toml.clone();
        doc.policy_version = version.clone();
        self.wupsert(T_POLICY, "current", &to_doc(&doc)?).await?;
        data.policy_toml = toml;
        data.policy_version = version;
        Ok(())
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
        let doc = PolicyDoc {
            policy_toml: compiled_toml.clone(),
            policy_version: version.clone(),
            policy_source: source.clone(),
            policy_regulation: regulation.clone(),
            policy_marg_toml: marg_toml.clone(),
            policy_marg_version: marg_version.clone(),
        };
        self.wupsert(T_POLICY, "current", &to_doc(&doc)?).await?;
        data.policy_source = source;
        data.policy_toml = compiled_toml;
        data.policy_version = version;
        data.policy_regulation = regulation;
        data.policy_marg_toml = marg_toml;
        data.policy_marg_version = marg_version;
        Ok(())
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
        self.wupsert(T_KEYS, &key.id, &to_doc(&key)?).await?;
        data.keys.push(key);
        Ok(())
    }

    pub async fn keys(&self) -> Vec<KeyRecord> {
        self.data.read().await.keys.clone()
    }

    /// Mark a client-auth key revoked. Nodes learn this on their next key pull and
    /// revoke it in their Marg store, so it is rejected at the gateway (P11).
    pub async fn revoke_key(&self, key_id: &str) -> anyhow::Result<bool> {
        let mut data = self.data.write().await;
        let Some(idx) = data.keys.iter().position(|k| k.id == key_id) else {
            return Ok(false);
        };
        let mut rec = data.keys[idx].clone();
        rec.revoked = true;
        self.wupsert(T_KEYS, &rec.id, &to_doc(&rec)?).await?;
        data.keys[idx] = rec;
        Ok(true)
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
        let Some(node_id) = data
            .nodes
            .values()
            .find(|n| n.token_hash == token_hash)
            .map(|n| n.id.clone())
        else {
            return Ok(false);
        };
        self.wreplace_audit(&node_id, &jsonl).await?;
        let node = data.nodes.get_mut(&node_id).expect("node just found");
        node.audit_entries = entry_count;
        node.audit_verified = node_verified;
        node.audit_center_verified = center_verified;
        node.audit_last_hash = last_hash;
        node.last_seen = Some(now);
        let meta = node_meta_doc(node)?;
        self.wupsert(T_NODES, &node_id, &meta).await?;
        Ok(true)
    }

    /// Append a verified segment onto a node's stored audit chain (an incremental
    /// push, P13). The caller has already verified the segment links onto the stored
    /// chain; this only records the new segment and advances the counters.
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
        let Some(node_id) = data
            .nodes
            .values()
            .find(|n| n.token_hash == token_hash)
            .map(|n| n.id.clone())
        else {
            return Ok(false);
        };
        // Durable append first (O(added), its own table), then node metadata.
        let seq = self.backend.max_audit_seq(&node_id).await? + 1;
        self.wappend_audit_segment(&node_id, seq, segment_jsonl).await?;
        let node = data.nodes.get_mut(&node_id).expect("node just found");
        node.audit_entries += added;
        node.audit_verified = node_verified;
        node.audit_center_verified = center_verified;
        node.audit_last_hash = last_hash;
        node.last_seen = Some(now);
        let meta = node_meta_doc(node)?;
        self.wupsert(T_NODES, &node_id, &meta).await?;
        Ok(true)
    }

    /// Mark a node's stored audit chain as failing independent verification (a
    /// tampered or non-linking segment was rejected, P13).
    pub async fn mark_audit_unverified(&self, token_hash: &str) -> anyhow::Result<bool> {
        let mut data = self.data.write().await;
        let now = chrono::Utc::now().to_rfc3339();
        let Some(node_id) = data
            .nodes
            .values()
            .find(|n| n.token_hash == token_hash)
            .map(|n| n.id.clone())
        else {
            return Ok(false);
        };
        let node = data.nodes.get_mut(&node_id).expect("node just found");
        node.audit_center_verified = false;
        node.last_seen = Some(now);
        let meta = node_meta_doc(node)?;
        self.wupsert(T_NODES, &node_id, &meta).await?;
        Ok(true)
    }

    pub async fn nodes(&self) -> Vec<Node> {
        let mut v: Vec<Node> = self.data.read().await.nodes.values().cloned().collect();
        v.sort_by(|a, b| a.enrolled_at.cmp(&b.enrolled_at));
        v
    }

    /// One node's full audit chain (JSONL), read from the append-only segment table
    /// on demand. The control plane no longer holds this in RAM; a read path loads
    /// only the chains it needs to serve (P19, ADR-026).
    pub async fn node_audit(&self, node_id: &str) -> anyhow::Result<String> {
        self.backend.load_audit_node(node_id).await
    }

    pub async fn admin_actions(&self) -> Vec<AdminAction> {
        self.data.read().await.admin_actions.clone()
    }

    // ── agents + capability tokens (P04) ─────────────────────────────────────

    pub async fn add_agent(&self, agent: StoredAgent) -> anyhow::Result<()> {
        let mut data = self.data.write().await;
        self.wupsert(T_AGENTS, &agent.did, &to_doc(&agent)?).await?;
        data.agents.insert(agent.did.clone(), agent);
        Ok(())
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
        self.wupsert(T_TOKENS, &token.token_id, &to_doc(&token)?).await?;
        data.tokens.push(token);
        Ok(())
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
        let Some(idx) = data.tokens.iter().position(|t| t.token_id == token_id) else {
            return Ok(false);
        };
        let mut rec = data.tokens[idx].clone();
        rec.revoked = true;
        self.wupsert(T_TOKENS, &rec.token_id, &to_doc(&rec)?).await?;
        data.tokens[idx] = rec;
        Ok(true)
    }

    // ── eval evidence (Pariksha, P06) ────────────────────────────────────────

    pub async fn add_evidence(&self, evidence: StoredEvidence) -> anyhow::Result<()> {
        let mut data = self.data.write().await;
        self.wupsert(T_EVIDENCE, &evidence.run_id, &to_doc(&evidence)?).await?;
        data.evidence.push(evidence);
        Ok(())
    }

    pub async fn evidence(&self) -> Vec<StoredEvidence> {
        let mut v: Vec<StoredEvidence> = self.data.read().await.evidence.clone();
        v.sort_by(|a, b| a.at.cmp(&b.at));
        v
    }

    // ── compliance bundle history (Pramana, P07) ─────────────────────────────

    pub async fn add_compliance_report(&self, report: ComplianceReportInfo) -> anyhow::Result<()> {
        let mut data = self.data.write().await;
        self.wupsert(T_COMPLIANCE, &report.bundle_id, &to_doc(&report)?).await?;
        data.compliance_reports.push(report);
        Ok(())
    }

    pub async fn compliance_reports(&self) -> Vec<ComplianceReportInfo> {
        self.data.read().await.compliance_reports.clone()
    }

    // ── eval runners + custom frameworks (P14) ───────────────────────────────

    pub async fn add_runner(&self, runner: StoredRunner) -> anyhow::Result<()> {
        let mut data = self.data.write().await;
        self.wupsert(T_RUNNERS, &runner.id, &to_doc(&runner)?).await?;
        data.runners.insert(runner.id.clone(), runner);
        Ok(())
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
        let Some(mut rec) = data.runners.get(id).cloned() else {
            return Ok(false);
        };
        rec.revoked = true;
        self.wupsert(T_RUNNERS, &rec.id, &to_doc(&rec)?).await?;
        data.runners.insert(id.to_string(), rec);
        Ok(true)
    }

    /// Add or replace a custom framework (matched by id).
    pub async fn add_custom_framework(&self, fw: pramana::Framework) -> anyhow::Result<()> {
        let mut data = self.data.write().await;
        self.wupsert(T_FRAMEWORKS, &fw.id, &to_doc(&fw)?).await?;
        data.custom_frameworks.retain(|f| f.id != fw.id);
        data.custom_frameworks.push(fw);
        Ok(())
    }

    pub async fn custom_frameworks(&self) -> Vec<pramana::Framework> {
        self.data.read().await.custom_frameworks.clone()
    }

    pub async fn record_admin(&self, action: &str, detail: &str) -> anyhow::Result<()> {
        let mut data = self.data.write().await;
        let entry = AdminAction {
            at: chrono::Utc::now().to_rfc3339(),
            action: action.to_string(),
            detail: detail.to_string(),
        };
        let key = uuid::Uuid::new_v4().to_string();
        self.wupsert(T_ADMIN, &key, &to_doc(&entry)?).await?;
        data.admin_actions.push(entry);
        Ok(())
    }
}
