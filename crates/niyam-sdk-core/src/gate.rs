//! The embedded governed gate: the one integration point a team wraps around its
//! tool-dispatch layer.
//!
//! On enrollment it pulls the compiled central policy, the capability-token issuer
//! bundle and the revocation set, then builds an in-process Mudra
//! [`DispatchGuard`] over its own post-quantum audit chain. Every `dispatch` runs
//! the deterministic gate locally (no per-call network hop) and records the
//! decision in the chain. A background loop keeps policy and revocations fresh from
//! the centre and pushes the signed audit chain up, where it is re-verified
//! independently. Policy is only ever pulled, never authored here: an embedded gate
//! cannot weaken the central rules.

use std::collections::HashSet;
use std::sync::Mutex;

use kavach_pq::audit::{parse_jsonl, verify_chain, verify_chain_from};
use kavach_pq::{KavachKeyPair, ManagedAuditChain, PublicKeyBundle, RetentionPolicy, Signer, Verifier};
use mudra::{CapabilityToken, DispatchGuard, RevocationSet, ToolRequest};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::runtime::Runtime;
use tokio::sync::RwLock;
use tokio::task::JoinHandle;

/// Distinguishes the on-disk audit sink files of multiple ephemeral gates in one
/// process, so they never share a file.
static AUDIT_SEQ: AtomicU64 = AtomicU64::new(0);

use crate::client::Client;
use crate::error::{Result, SdkError};

/// The outcome of a guarded tool dispatch, binding-agnostic.
#[derive(Debug, Clone)]
pub struct Decision {
    /// Whether the tool call may proceed.
    pub allowed: bool,
    /// The recorded verdict (`permit` / `refuse`).
    pub verdict: String,
    /// Human-readable reason.
    pub reason: String,
    /// The capability token id involved.
    pub token_id: String,
    /// The subject DID.
    pub subject: String,
    /// The audit chain length after recording this decision.
    pub audit_index: u64,
}

impl From<mudra::Decision> for Decision {
    fn from(d: mudra::Decision) -> Self {
        Self {
            allowed: d.allowed,
            verdict: d.verdict,
            reason: d.reason,
            token_id: d.token_id,
            subject: d.subject,
            audit_index: d.audit_index,
        }
    }
}

/// A parsed, unverified view of a capability token, for display at the edge.
#[derive(Debug, Clone)]
pub struct TokenView {
    pub token_id: String,
    pub issuer: String,
    pub subject: String,
    /// `(action, resource)` pairs.
    pub scopes: Vec<(String, Option<String>)>,
    pub not_before: String,
    pub expires_at: String,
    /// Number of holder attenuation layers appended.
    pub layers: usize,
}

/// Parse and summarize a capability token without verifying it. For showing a
/// token's scope at the edge; enforcement always goes through [`GovernedGate`].
pub fn inspect_token(token_json: &str) -> Result<TokenView> {
    let t = CapabilityToken::from_json(token_json).map_err(|e| SdkError::Token(e.to_string()))?;
    Ok(TokenView {
        token_id: t.grant.token_id.clone(),
        issuer: t.grant.issuer.clone(),
        subject: t.grant.subject.clone(),
        scopes: t
            .grant
            .scopes
            .iter()
            .map(|s| (s.action.clone(), s.resource.clone()))
            .collect(),
        not_before: t.grant.not_before.to_rfc3339(),
        expires_at: t.grant.expires_at.to_rfc3339(),
        layers: t.layers.len(),
    })
}

/// How to enroll a [`GovernedGate`] to a control plane.
#[derive(Clone)]
pub struct EnrollConfig {
    /// Control-plane base URL, e.g. `http://127.0.0.1:9090`.
    pub server: String,
    /// The bootstrap enrollment token.
    pub enrollment_token: String,
    /// A human name for this SDK instance in the node registry.
    pub node_name: String,
    /// Hybrid (ML-DSA-65 + Ed25519) signing for the audit chain. Should match the
    /// control plane's expectation; hybrid is the platform default.
    pub hybrid: bool,
    /// Optional path to persist the SDK's audit signing keypair, giving it a stable
    /// verification identity across restarts. `None` => ephemeral per process.
    pub keypair_path: Option<String>,
    /// Seconds between background policy/revocation refresh and audit push. `0`
    /// disables the background loop (call [`GovernedGate::refresh`] /
    /// [`GovernedGate::flush_audit`] manually).
    pub sync_interval_seconds: u64,
}

impl EnrollConfig {
    /// A config with the platform defaults (hybrid on, 30s sync, ephemeral key).
    pub fn new(
        server: impl Into<String>,
        enrollment_token: impl Into<String>,
        node_name: impl Into<String>,
    ) -> Self {
        Self {
            server: server.into(),
            enrollment_token: enrollment_token.into(),
            node_name: node_name.into(),
            hybrid: true,
            keypair_path: None,
            sync_interval_seconds: 30,
        }
    }
}

/// The shared, thread-safe state behind a [`GovernedGate`]. Held in an `Arc` so the
/// background sync task and every binding thread share one gate and one chain.
struct Shared {
    /// The live gate; swapped under a write lock when central policy or revocations
    /// change. Always writes into `chain`.
    guard: RwLock<DispatchGuard>,
    /// The one audit chain this SDK signs and pushes. It is a bounded-memory
    /// [`ManagedAuditChain`]: old entries spill to `sink_path` on disk under a
    /// retention policy, so a long-running gate never grows resident memory without
    /// bound (Kavach's audit-sink design).
    chain: Arc<ManagedAuditChain>,
    /// The on-disk JSONL the chain evicts old entries to. `drain()` then reading this
    /// file yields the full chain from genesis for export, verify, and push.
    sink_path: PathBuf,
    /// The SDK's audit signing keypair (kept for independent local verification).
    keypair: KavachKeyPair,
    hybrid: bool,
    /// The issuer bundle tokens are verified against (fixed for the SDK's lifetime).
    issuer_bundle: PublicKeyBundle,
    client: Client,
    policy_version: Mutex<String>,
    revoked_ids: Mutex<Vec<String>>,
    /// How many audit entries the control plane already holds. Each push sends only
    /// entries after this index, so push cost is O(new) not O(total) (P13).
    push_cursor: AtomicU64,
}

/// The embedded governed gate. One per process (or per team boundary). Wrap
/// [`GovernedGate::dispatch`] around your tool-dispatch layer exactly once.
pub struct GovernedGate {
    rt: Runtime,
    shared: Arc<Shared>,
    sync: Option<JoinHandle<()>>,
    node_id: String,
    issuer_did: String,
    server: String,
}

impl GovernedGate {
    /// Enroll to the control plane and build the in-process gate. Blocks until the
    /// policy, issuer and revocations are pulled and the gate is ready.
    pub fn enroll(cfg: EnrollConfig) -> Result<Self> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|e| SdkError::Gate(format!("building async runtime: {e}")))?;

        // 1. The SDK's own audit signing identity + a bounded-memory chain. Old
        //    entries spill to `sink_path` on disk under the retention policy, so a
        //    long-running gate keeps flat resident memory instead of retaining every
        //    decision in RAM. The sink file starts fresh so it matches this run's
        //    genesis (any prior run's history was already pushed to the centre).
        let keypair = load_or_generate_keypair(cfg.keypair_path.as_deref())?;
        let signer = Signer::from_keypair(&keypair, cfg.hybrid);
        let sink_path = audit_sink_path(cfg.keypair_path.as_deref());
        let _ = std::fs::remove_file(&sink_path);
        let chain = Arc::new(ManagedAuditChain::with_file_sink(
            signer,
            &sink_path,
            RetentionPolicy::default(),
        ));
        let public_bundle = serde_json::to_string(&keypair.public_keys())
            .map_err(|e| SdkError::Serde(e.to_string()))?;

        // 2. Enroll and pull policy + issuer + revocations before serving any call.
        let pulled = rt.block_on(async {
            let client = Client::enroll(
                &cfg.server,
                &cfg.enrollment_token,
                &cfg.node_name,
                public_bundle,
                cfg.hybrid,
            )
            .await?;
            let (policy_version, policy_toml) = client.pull_policy().await?;
            if policy_toml.trim().is_empty() {
                return Err(SdkError::Policy(
                    "the control plane has no policy set; author it centrally before enrolling an enforcing SDK".to_string(),
                ));
            }
            let (issuer_did, issuer_bundle) = client.pull_issuer().await?;
            let revoked = client.pull_revocations().await?;
            Ok::<_, SdkError>((
                client,
                policy_version,
                policy_toml,
                issuer_did,
                issuer_bundle,
                revoked,
            ))
        })?;
        let (client, policy_version, policy_toml, issuer_did, issuer_bundle, revoked) = pulled;

        // 3. Build the in-process gate over the pulled policy.
        let guard = DispatchGuard::new(
            &policy_toml,
            chain.clone(),
            issuer_bundle.clone(),
            RevocationSet::from_ids(revoked.clone()),
        )
        .map_err(|e| SdkError::Gate(e.to_string()))?;

        let node_id = client.node_id().to_string();
        let server = client.server().to_string();
        let shared = Arc::new(Shared {
            guard: RwLock::new(guard),
            chain,
            sink_path,
            keypair,
            hybrid: cfg.hybrid,
            issuer_bundle,
            client,
            policy_version: Mutex::new(policy_version),
            revoked_ids: Mutex::new(revoked),
            push_cursor: AtomicU64::new(0),
        });

        // 4. Background: keep policy/revocations fresh and push audit centrally.
        let sync = if cfg.sync_interval_seconds > 0 {
            let sh = shared.clone();
            let interval = cfg.sync_interval_seconds.max(5);
            Some(rt.spawn(sync_loop(sh, interval)))
        } else {
            None
        };

        Ok(Self { rt, shared, sync, node_id, issuer_did, server })
    }

    /// Guard one tool call. `token_json` is the capability token the agent holds.
    /// Returns the recorded decision; the call proceeds only if `allowed`. This is
    /// deterministic and local: no network round trip per dispatch.
    pub fn dispatch(&self, token_json: &str, action: &str, resource: Option<&str>) -> Result<Decision> {
        let token =
            CapabilityToken::from_json(token_json).map_err(|e| SdkError::Token(e.to_string()))?;
        let req = match resource {
            Some(r) => ToolRequest::on(action.to_string(), r.to_string()),
            None => ToolRequest::new(action.to_string()),
        };
        let shared = self.shared.clone();
        let decision = self
            .rt
            .block_on(async move {
                let g = shared.guard.read().await;
                g.dispatch(&token, &req).await
            })
            .map_err(|e| SdkError::Gate(e.to_string()))?;
        Ok(decision.into())
    }

    /// Pull the latest policy and revocations now and rebuild the gate if they
    /// changed. Returns whether the gate was updated. The background loop does this
    /// automatically; this is for callers who want an immediate refresh.
    pub fn refresh(&self) -> Result<bool> {
        let shared = self.shared.clone();
        self.rt.block_on(async move { refresh_once(&shared).await })
    }

    /// Push the current signed audit chain to the control plane now.
    pub fn flush_audit(&self) -> Result<()> {
        let shared = self.shared.clone();
        self.rt.block_on(async move { push_once(&shared).await })
    }

    /// Verify the SDK's own audit chain locally against its signing identity. Reads
    /// the full chain (the on-disk prefix plus the in-memory tail) from a consistent
    /// snapshot.
    pub fn verify_audit(&self) -> bool {
        let bytes = match full_chain_bytes(&self.shared) {
            Ok(b) => b,
            Err(_) => return false,
        };
        if bytes.is_empty() {
            return true;
        }
        let entries = match parse_jsonl(&bytes) {
            Ok(e) => e,
            Err(_) => return false,
        };
        let bundle = self.shared.keypair.public_keys();
        let verifier = Verifier::from_bundle(&bundle, self.shared.hybrid);
        verify_chain(&entries, &verifier).is_ok()
    }

    /// The full audit chain as JSONL (one signed entry per line), from genesis.
    pub fn export_audit_jsonl(&self) -> Result<String> {
        let bytes = full_chain_bytes(&self.shared)?;
        String::from_utf8(bytes).map_err(|e| SdkError::Audit(e.to_string()))
    }

    /// Number of recorded decisions.
    pub fn audit_len(&self) -> u64 {
        self.shared.chain.len()
    }

    /// The node id the control plane assigned this SDK at enrollment.
    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    /// The capability-token issuer DID this gate verifies against.
    pub fn issuer_did(&self) -> &str {
        &self.issuer_did
    }

    /// The control-plane server this gate is enrolled to.
    pub fn server(&self) -> &str {
        &self.server
    }

    /// The version of the central policy currently enforced.
    pub fn policy_version(&self) -> String {
        self.shared.policy_version.lock().expect("policy_version lock poisoned").clone()
    }
}

impl Drop for GovernedGate {
    fn drop(&mut self) {
        if let Some(h) = self.sync.take() {
            h.abort();
        }
        // Best-effort final push so the last decisions reach the centre.
        let shared = self.shared.clone();
        let _ = self.rt.block_on(async move { push_once(&shared).await });
    }
}

/// Pull policy + revocations and rebuild the gate if either changed. Never holds a
/// std lock across an await point.
async fn refresh_once(shared: &Arc<Shared>) -> Result<bool> {
    let (version, toml) = shared.client.pull_policy().await?;
    let revoked = shared.client.pull_revocations().await?;

    let (cur_version, cur_revoked) = {
        let v = shared.policy_version.lock().expect("policy_version lock poisoned").clone();
        let r = shared.revoked_ids.lock().expect("revoked_ids lock poisoned").clone();
        (v, r)
    };
    let revoked_changed = !same_set(&revoked, &cur_revoked);
    if toml.trim().is_empty() || (version == cur_version && !revoked_changed) {
        return Ok(false);
    }

    let new_guard = DispatchGuard::new(
        &toml,
        shared.chain.clone(),
        shared.issuer_bundle.clone(),
        RevocationSet::from_ids(revoked.clone()),
    )
    .map_err(|e| SdkError::Gate(e.to_string()))?;
    *shared.guard.write().await = new_guard;
    {
        *shared.policy_version.lock().expect("policy_version lock poisoned") = version;
        *shared.revoked_ids.lock().expect("revoked_ids lock poisoned") = revoked;
    }
    Ok(true)
}

/// Drain the bounded-memory chain to its disk sink and read back the full chain
/// from genesis. `drain()` evicts every resident entry to the file first, so the
/// file is a complete, race-free snapshot (any decisions appended afterwards ride
/// the next drain). This keeps resident memory bounded while still handing the whole
/// chain to export, verify, and push.
fn full_chain_bytes(shared: &Shared) -> Result<Vec<u8>> {
    shared
        .chain
        .drain()
        .map_err(|e| SdkError::Audit(e.to_string()))?;
    match std::fs::read(&shared.sink_path) {
        Ok(b) => Ok(b),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(SdkError::Audit(format!(
            "reading audit sink {}: {e}",
            shared.sink_path.display()
        ))),
    }
}

/// Entries per audit-push segment, so a large backlog drains in bounded chunks rather
/// than one oversized body that overflows the control-plane limit (P15).
const AUDIT_PUSH_CHUNK_ENTRIES: usize = 512;
/// Max chunks drained per `push_once` call; the cursor persists so the next tick
/// continues draining a very large backlog.
const AUDIT_PUSH_MAX_CHUNKS_PER_CALL: usize = 64;

/// Push only the audit entries the control plane does not yet hold (P13), in bounded
/// chunks (P15). Reads the full chain locally once, then serializes and verifies only
/// each new segment, so the network body and the signature verification are O(chunk).
/// The cursor advances by the centre's acknowledged `next_index` per chunk, or resets
/// to 0 on a resync request. Draining loops until the tail is reached, the cursor stops
/// advancing (a rejected segment), or the per-call chunk cap is hit.
async fn push_once(shared: &Arc<Shared>) -> Result<()> {
    if shared.chain.len() == 0 {
        return Ok(());
    }
    let bytes = full_chain_bytes(shared)?;
    if bytes.is_empty() {
        return Ok(());
    }
    let text = String::from_utf8(bytes.clone()).map_err(|e| SdkError::Audit(e.to_string()))?;
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    let total = lines.len() as u64;
    let entries = parse_jsonl(&bytes).map_err(|e| SdkError::Audit(e.to_string()))?;
    let verifier = Verifier::from_bundle(&shared.keypair.public_keys(), shared.hybrid);

    let mut chunks = 0usize;
    loop {
        let from = shared.push_cursor.load(Ordering::Relaxed);
        let start = if from > total { 0 } else { from } as usize;
        if start as u64 >= total {
            break; // caught up to the tail
        }
        let end = (start + AUDIT_PUSH_CHUNK_ENTRIES).min(total as usize);
        let previous_hash = if start == 0 {
            String::new()
        } else {
            entries[start - 1].entry_hash.clone()
        };
        let verified = if start == 0 {
            verify_chain(&entries[..end], &verifier).is_ok()
        } else {
            verify_chain_from(&entries[start..end], &verifier, &previous_hash).is_ok()
        };
        let mut segment = lines[start..end].join("\n");
        segment.push('\n');

        let resp = shared
            .client
            .push_audit(&crate::dto::AuditPushRequest {
                jsonl: segment,
                entry_count: (end - start) as u64,
                total_entries: total,
                from_index: start as u64,
                previous_hash,
                verified,
            })
            .await?;
        chunks += 1;
        if resp.resync {
            shared.push_cursor.store(0, Ordering::Relaxed);
            break; // restart from genesis on the next interval
        }
        shared.push_cursor.store(resp.next_index, Ordering::Relaxed);
        // Stop if the centre did not advance past the segment we just sent (a rejected
        // or non-linking segment), so we retry next interval instead of spinning.
        if resp.next_index <= start as u64 {
            break;
        }
        if (end - start) < AUDIT_PUSH_CHUNK_ENTRIES {
            break; // drained to the tail
        }
        if chunks >= AUDIT_PUSH_MAX_CHUNKS_PER_CALL {
            break; // continue next interval
        }
    }
    Ok(())
}

/// The background loop: refresh central policy/revocations, then push audit.
async fn sync_loop(shared: Arc<Shared>, interval: u64) {
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(interval));
    // The first immediate tick fires right away; skip it so we do not double-pull.
    tick.tick().await;
    loop {
        tick.tick().await;
        if let Err(e) = refresh_once(&shared).await {
            tracing::warn!(error = %e, "central policy refresh failed");
        }
        if let Err(e) = push_once(&shared).await {
            tracing::warn!(error = %e, "audit push failed");
        }
    }
}

fn same_set(a: &[String], b: &[String]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let sa: HashSet<&String> = a.iter().collect();
    b.iter().all(|x| sa.contains(x))
}

/// Where the bounded-memory chain evicts old entries to. Next to the persistent
/// keypair when one is configured (stable across restarts), otherwise a
/// process-and-sequence-unique file in the temp dir so multiple ephemeral gates in
/// one process never share a sink.
fn audit_sink_path(keypair_path: Option<&str>) -> PathBuf {
    match keypair_path {
        Some(p) => PathBuf::from(format!("{p}.audit.jsonl")),
        None => std::env::temp_dir().join(format!(
            "niyam-sdk-audit-{}-{}.jsonl",
            std::process::id(),
            AUDIT_SEQ.fetch_add(1, Ordering::Relaxed)
        )),
    }
}

fn load_or_generate_keypair(path: Option<&str>) -> Result<KavachKeyPair> {
    match path {
        Some(p) if std::path::Path::new(p).exists() => {
            KavachKeyPair::load_from_file(p).map_err(|e| SdkError::Crypto(e.to_string()))
        }
        Some(p) => {
            let kp = KavachKeyPair::generate().map_err(|e| SdkError::Crypto(e.to_string()))?;
            kp.save_to_file(p).map_err(|e| SdkError::Crypto(e.to_string()))?;
            Ok(kp)
        }
        None => KavachKeyPair::generate().map_err(|e| SdkError::Crypto(e.to_string())),
    }
}
