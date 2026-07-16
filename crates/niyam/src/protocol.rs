//! Wire DTOs shared by the control-plane server, the data-plane enrollment
//! client, and the admin CLI. Small, explicit, versioned under /v1.

use serde::{Deserialize, Serialize};

/// The node<->centre wire protocol version this binary speaks (ADR-028). Bump it when
/// the enroll/pull/push contract changes in a way that needs a compatibility gate.
pub const PROTOCOL_VERSION: u32 = 1;
/// The oldest protocol version this binary still interoperates with. A peer outside
/// `[MIN_SUPPORTED_PROTOCOL, PROTOCOL_VERSION]` is refused loudly at enrollment rather
/// than allowed to mis-govern silently.
pub const MIN_SUPPORTED_PROTOCOL: u32 = 1;

/// Whether `peer` is within this binary's supported protocol window.
pub fn protocol_compatible(peer: u32) -> bool {
    peer >= MIN_SUPPORTED_PROTOCOL && peer <= PROTOCOL_VERSION
}

/// Serde default for an omitted `protocol_version`: treat a legacy peer that predates
/// versioning as speaking the current version (it shipped before the field existed).
fn default_protocol_version() -> u32 {
    PROTOCOL_VERSION
}

/// Opt-in server-side paging for the admin list reads (P13). When `limit` is absent
/// the endpoint returns everything (so full exports like `ctl audit export` are
/// unaffected); when present it returns at most `limit` items from `offset`, and the
/// response carries the untruncated `total` so the console can page.
#[derive(Deserialize, Default)]
pub struct PageParams {
    pub limit: Option<usize>,
    pub offset: Option<usize>,
}

impl PageParams {
    /// Apply the window to a vec, returning `(page, total)`. No-op (returns all) when
    /// `limit` is None.
    pub fn apply<T>(&self, mut items: Vec<T>) -> (Vec<T>, usize) {
        let total = items.len();
        let Some(limit) = self.limit else {
            return (items, total);
        };
        let offset = self.offset.unwrap_or(0).min(total);
        let end = offset.saturating_add(limit).min(total);
        let page = items.drain(offset..end).collect();
        (page, total)
    }
}

#[derive(Serialize, Deserialize)]
pub struct EnrollRequest {
    pub name: String,
    /// The node's public verification bundle (JSON), pinned by the control plane
    /// so it can independently re-verify every audit chain the node pushes.
    #[serde(default)]
    pub public_bundle: String,
    /// Whether the node's chain uses hybrid (ML-DSA + Ed25519) signatures.
    #[serde(default)]
    pub hybrid: bool,
    /// The protocol version the node speaks (ADR-028). Omitted by a legacy node,
    /// which defaults to the current version.
    #[serde(default = "default_protocol_version")]
    pub protocol_version: u32,
}

#[derive(Serialize, Deserialize)]
pub struct EnrollResponse {
    pub node_id: String,
    pub node_token: String,
    /// The protocol version the CENTRE speaks, so the node can check the centre is
    /// within its supported window and refuse loudly otherwise (ADR-028).
    #[serde(default = "default_protocol_version")]
    pub protocol_version: u32,
}

#[derive(Serialize, Deserialize)]
pub struct PolicyResponse {
    pub version: String,
    pub toml: String,
}

/// The central Marg gateway configuration (budgets + sanctioned routes) the
/// control plane compiled from the one Lipi source and distributes to nodes, so
/// the centre owns the governance-relevant Marg config rather than each node's
/// local file (P12). Versioned independently of the Kavach policy. Backs the
/// node-facing `GET /v1/marg-config`.
#[derive(Serialize, Deserialize)]
pub struct MargConfigResponse {
    pub version: String,
    pub toml: String,
}

/// A client-auth key the control plane has minted, distributed to nodes for
/// installation into their Marg storage. Never carries the raw token.
#[derive(Serialize, Deserialize, Clone)]
pub struct KeyRecord {
    pub id: String,
    pub token_hash: String,
    pub token_prefix: String,
    pub principal_id: String,
    pub principal_kind: String,
    pub team: Option<String>,
    pub daily_usd: Option<f64>,
    pub rpm: Option<u32>,
    /// Whether this key has been revoked centrally. Nodes apply the revocation to
    /// their Marg store on the next key pull so the key is rejected at the gateway (P11).
    #[serde(default)]
    pub revoked: bool,
}

#[derive(Serialize, Deserialize)]
pub struct KeysResponse {
    pub keys: Vec<KeyRecord>,
}

/// A minted key as the admin UI sees it: identity and limits, never any secret
/// material (not even the token hash). Backs `GET /v1/admin/keys`.
#[derive(Serialize, Deserialize)]
pub struct KeyInfo {
    pub id: String,
    pub token_prefix: String,
    pub principal_id: String,
    pub principal_kind: String,
    pub team: Option<String>,
    pub daily_usd: Option<f64>,
    pub rpm: Option<u32>,
    /// Whether the key has been revoked (shown in the console, read-only).
    #[serde(default)]
    pub revoked: bool,
}

#[derive(Serialize, Deserialize)]
pub struct KeysAdminResponse {
    pub keys: Vec<KeyInfo>,
}

/// One administrative action recorded in the control plane, exposed to the UI's
/// activity view. Backs `GET /v1/admin/activity`.
#[derive(Serialize, Deserialize)]
pub struct AdminActionInfo {
    pub at: String,
    pub action: String,
    pub detail: String,
}

#[derive(Serialize, Deserialize)]
pub struct AdminActivityResponse {
    pub actions: Vec<AdminActionInfo>,
}

#[derive(Serialize, Deserialize)]
pub struct MintKeyRequest {
    pub principal_id: String,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub team: Option<String>,
    #[serde(default)]
    pub daily_usd: Option<f64>,
    #[serde(default)]
    pub rpm: Option<u32>,
}

#[derive(Serialize, Deserialize)]
pub struct MintKeyResponse {
    pub key_id: String,
    pub token: String,
    pub token_prefix: String,
}

#[derive(Serialize, Deserialize)]
pub struct SetPolicyRequest {
    pub toml: String,
}

// ── Lipi: one typed policy source, compiled centrally (P05) ──────────────────

#[derive(Serialize, Deserialize)]
pub struct SetPolicySourceRequest {
    /// The Lipi policy source (TOML).
    pub source: String,
}

#[derive(Serialize, Deserialize)]
pub struct PolicySourceResponse {
    pub source: String,
    pub version: String,
    /// The compiled Kavach artifact nodes enforce.
    pub compiled_toml: String,
    /// The compiled Marg blocks (distributed to nodes as central config, P12).
    pub marg_toml: String,
    /// The 12-hex version of the Marg blocks (independent of `version`).
    #[serde(default)]
    pub marg_version: String,
    /// The OPA Rego export off the same source (integration artifact).
    #[serde(default)]
    pub rego: String,
    /// The human-review Markdown document for sign-off.
    #[serde(default)]
    pub review_doc: String,
    /// The per-rule regulation references.
    pub regulation: Vec<lipi::RegulationEntry>,
    /// Non-fatal warnings (shadowing, ...).
    pub warnings: Vec<lipi::Diagnostic>,
    pub rule_count: usize,
}

/// Result of typechecking a source without applying it.
#[derive(Serialize, Deserialize)]
pub struct CheckPolicyResponse {
    pub ok: bool,
    pub version: Option<String>,
    pub rule_count: usize,
    /// All diagnostics (errors and warnings).
    pub diagnostics: Vec<lipi::Diagnostic>,
    /// The compiled artifact, present only when `ok`.
    pub compiled_toml: Option<String>,
}

/// An incremental audit push (P13). `jsonl` carries only the entries after the
/// centre's last-held index, not the whole chain, so push cost is O(new). When
/// `from_index == 0` it is a full (re)sync and the centre replaces the stored chain;
/// otherwise the centre verifies the segment links onto the entry it already holds
/// (`previous_hash`) and appends it.
#[derive(Serialize, Deserialize)]
pub struct AuditPushRequest {
    /// The new segment as JSONL (the whole chain when `from_index == 0`).
    pub jsonl: String,
    /// Number of entries in this segment.
    pub entry_count: u64,
    /// The node's total chain length after this segment.
    #[serde(default)]
    pub total_entries: u64,
    /// Index of the first entry in this segment (== entries already at the centre).
    #[serde(default)]
    pub from_index: u64,
    /// The `entry_hash` this segment chains from (empty when `from_index == 0`).
    #[serde(default)]
    pub previous_hash: String,
    /// The node's own verification of this segment.
    pub verified: bool,
}

/// The centre's response to an audit push: what it now holds, and whether the node
/// must resend the whole chain (a divergence the centre cannot append onto).
#[derive(Serialize, Deserialize)]
pub struct AuditPushResponse {
    pub ok: bool,
    /// The centre's independent verification of the stored chain after this push.
    pub center_verified: bool,
    /// The entry count the centre now holds; the node sets its cursor to this.
    pub next_index: u64,
    /// True when the centre could not append this segment (index/link mismatch): the
    /// node must resend from index 0 on the next push.
    #[serde(default)]
    pub resync: bool,
}

#[derive(Serialize, Deserialize)]
pub struct NodeInfo {
    pub id: String,
    pub name: String,
    pub enrolled_at: String,
    pub last_seen: Option<String>,
    pub audit_entries: u64,
    /// The node's own self-reported verification.
    pub audit_verified: bool,
    /// The control plane's own independent verification of the pushed chain
    /// against the node's pinned public bundle. This is the authoritative one.
    pub center_verified: bool,
}

#[derive(Serialize, Deserialize)]
pub struct NodesResponse {
    pub nodes: Vec<NodeInfo>,
    /// Total nodes before paging (P13).
    #[serde(default)]
    pub total: usize,
}

#[derive(Serialize, Deserialize)]
pub struct NodeAuditSummary {
    pub node_id: String,
    pub name: String,
    pub entries: u64,
    /// The node's self-report.
    pub verified: bool,
    /// The control plane's own independent verification (authoritative).
    pub center_verified: bool,
    /// This node's own pushed audit chain (JSONL). Carried per node so the UI can
    /// attribute each record to the node that produced it and filter by node,
    /// while `AggregatedAuditResponse.jsonl` stays a flat export of the whole set.
    pub jsonl: String,
}

#[derive(Serialize, Deserialize)]
pub struct AggregatedAuditResponse {
    pub jsonl: String,
    pub total_entries: u64,
    pub nodes: Vec<NodeAuditSummary>,
    /// Total nodes before paging; `nodes`/`jsonl` cover only the returned page when a
    /// `limit` is passed (P13).
    #[serde(default)]
    pub total_nodes: usize,
}

// ── Mudra: agent identities + capability tokens (P04) ────────────────────────

#[derive(Serialize, Deserialize)]
pub struct CreateAgentRequest {
    pub name: String,
    /// "key" (default) or "web".
    #[serde(default)]
    pub method: Option<String>,
    /// Domain for did:web.
    #[serde(default)]
    pub domain: Option<String>,
    /// Optional path segments for did:web.
    #[serde(default)]
    pub path: Vec<String>,
}

#[derive(Serialize, Deserialize)]
pub struct CreateAgentResponse {
    pub did: String,
    pub name: String,
    pub method: String,
    /// The agent's secret keypair (hex), shown exactly once so the agent
    /// deployment can hold it. The control plane keeps only the public bundle.
    pub secret_key: String,
    pub did_document: serde_json::Value,
}

#[derive(Serialize, Deserialize)]
pub struct AgentInfo {
    pub did: String,
    pub name: String,
    pub method: String,
    pub created_at: String,
    pub token_count: u64,
}

#[derive(Serialize, Deserialize)]
pub struct AgentsResponse {
    pub agents: Vec<AgentInfo>,
}

/// A capability scope on the wire (mirrors `mudra::Scope`).
#[derive(Serialize, Deserialize, Clone)]
pub struct ScopeDto {
    pub action: String,
    #[serde(default)]
    pub resource: Option<String>,
}

#[derive(Serialize, Deserialize)]
pub struct MintTokenRequest {
    pub subject_did: String,
    pub scopes: Vec<ScopeDto>,
    #[serde(default = "default_ttl_seconds")]
    pub ttl_seconds: i64,
}

fn default_ttl_seconds() -> i64 {
    3600
}

#[derive(Serialize, Deserialize)]
pub struct MintTokenResponse {
    pub token_id: String,
    pub subject_did: String,
    pub expires_at: String,
    /// The capability token (JSON), shown exactly once. It is a bearer capability.
    pub token: String,
}

#[derive(Serialize, Deserialize)]
pub struct TokenInfo {
    pub token_id: String,
    pub subject_did: String,
    pub scopes: Vec<ScopeDto>,
    pub issued_at: String,
    pub expires_at: String,
    pub revoked: bool,
}

#[derive(Serialize, Deserialize)]
pub struct TokensResponse {
    pub tokens: Vec<TokenInfo>,
}

#[derive(Serialize, Deserialize)]
pub struct IssuerResponse {
    pub issuer_did: String,
    pub bundle: serde_json::Value,
}

/// The set of revoked capability-token ids, pulled by an enrolled node/SDK so its
/// in-process dispatch guard refuses revoked tokens without a per-call round trip.
/// Backs the node-facing `GET /v1/revocations`.
#[derive(Serialize, Deserialize)]
pub struct RevocationsResponse {
    pub revoked: Vec<String>,
}

// ── Pariksha: signed model/agent eval evidence (P06) ─────────────────────────

/// One signed evidence run as the admin UI sees it. Carries the run's own signed
/// chain (JSONL) so the console decodes each case exactly like the audit view, and
/// distinguishes the runner's self-report from the centre's own verification.
#[derive(Serialize, Deserialize)]
pub struct EvidenceRunInfo {
    pub run_id: String,
    pub suite_name: String,
    pub suite_hash: String,
    pub target_label: String,
    pub at: String,
    pub entry_count: u64,
    pub summary: pariksha::RunSummary,
    /// The runner's own verification of the chain it produced.
    pub self_verified: bool,
    /// The control plane's independent re-verification (authoritative).
    pub center_verified: bool,
    pub hybrid: bool,
    /// The signed chain (one SignedAuditEntry per line).
    pub jsonl: String,
    /// The pinned runner that submitted this evidence, if any (P14).
    #[serde(default)]
    pub runner_name: Option<String>,
}

#[derive(Serialize, Deserialize)]
pub struct EvidenceResponse {
    pub runs: Vec<EvidenceRunInfo>,
    /// Total evidence runs before paging (P13).
    #[serde(default)]
    pub total: usize,
}

// ── Pariksha runners: pinned evidence-submit identities (P14) ─────────────────

/// Register a pinned evaluation runner: its public signing bundle (JSON, so
/// submitted evidence must be signed by this exact key) and a name.
#[derive(Serialize, Deserialize)]
pub struct CreateRunnerRequest {
    pub name: String,
    /// The runner's public signing bundle (JSON).
    pub public_bundle: String,
}

#[derive(Serialize, Deserialize)]
pub struct CreateRunnerResponse {
    pub runner_id: String,
    pub name: String,
    /// The scoped evidence-submit token, shown once. It authorizes only
    /// `POST /v1/evidence`, never the admin surface.
    pub submit_token: String,
}

/// A pinned runner as the admin UI sees it (no token material).
#[derive(Serialize, Deserialize)]
pub struct RunnerInfo {
    pub id: String,
    pub name: String,
    pub created_at: String,
    pub revoked: bool,
}

#[derive(Serialize, Deserialize)]
pub struct RunnersResponse {
    pub runners: Vec<RunnerInfo>,
}

// ── Pramana: signed compliance bundles (P07) ─────────────────────────────────

/// Register a custom compliance framework from TOML (P14).
#[derive(Serialize, Deserialize)]
pub struct AddFrameworkRequest {
    pub toml: String,
}

/// A framework as the UI's picker sees it.
#[derive(Serialize, Deserialize)]
pub struct FrameworkInfo {
    pub id: String,
    pub name: String,
    pub description: String,
    pub control_count: usize,
    /// Whether this is an operator-registered custom framework (vs a built-in) (P14).
    #[serde(default)]
    pub custom: bool,
}

#[derive(Serialize, Deserialize)]
pub struct FrameworksResponse {
    pub frameworks: Vec<FrameworkInfo>,
}

/// Request to generate + sign a compliance bundle for a framework.
#[derive(Serialize, Deserialize)]
pub struct ComplianceBundleRequest {
    pub framework: String,
}

/// A lightweight record of a generated bundle, kept as compliance history (the full
/// signed bundle is returned to the requester, not stored, to avoid bloat).
#[derive(Serialize, Deserialize, Clone)]
pub struct ComplianceReportInfo {
    pub bundle_id: String,
    pub framework_id: String,
    pub framework_name: String,
    pub generated_at: String,
    pub totals: pramana::Totals,
    /// Whether the bundle signed and verified cleanly at generation.
    pub signed: bool,
}

#[derive(Serialize, Deserialize)]
pub struct ComplianceHistoryResponse {
    pub reports: Vec<ComplianceReportInfo>,
    /// Total compliance reports before paging (P13).
    #[serde(default)]
    pub total: usize,
}
