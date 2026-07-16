//! The data-plane runtime: gateway + safety + gate in one process on one
//! listener, all writing to one shared audit chain. When a `[control_plane]`
//! section is present, the node enrolls, pulls and applies the central policy
//! (it cannot override it locally), installs the issued client-auth keys, then
//! keeps policy fresh and pushes audit to the centre on an interval.
//!
//! Enrollment happens BEFORE the gateway is built, so the pulled policy file and
//! the installed keys are already in place when the embedded Marg gateway
//! assembles (which loads the policy file and opens the key store at build time).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use anyhow::Context;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use kavach_pq::PublicKeyBundle;
use marg_server::GatewayBuilder;
use mudra::{
    CapabilityToken, DispatchGuard, InMemoryReplayCache, PopPolicy, ProofOfPossession, ReplayCache,
    RequestFacts, RevocationSet, ToolRequest,
};
use tokio::net::TcpListener;
use tokio::sync::RwLock;

use crate::audit::AuditPlane;
use crate::config::{ControlPlaneClientConfig, NiyamConfig, SafetyMode};
use crate::enroll::{apply_marg_config, open_marg_store, sync_keys, ControlPlaneClient};
use marg_storage::Storage;
use crate::metrics::Metrics;
use crate::safety::SafetyPlane;

/// The largest request body the capability middleware will buffer to bind a proof
/// and derive the action. Chat requests are far smaller; this only bounds abuse.
const MAX_CAP_BODY: usize = 4 * 1024 * 1024;

struct Enrolled {
    client: ControlPlaneClient,
    cp: ControlPlaneClientConfig,
    policy_version: String,
    /// The last-applied central policy TOML, used to rebuild the capability guard
    /// when the revocation set changes without a policy version change.
    policy_toml: String,
    /// Capability enforcement over gateway traffic (P11). Present when the node is
    /// enrolled and the centre has a policy; `None` disables the middleware.
    capability: Option<CapabilityState>,
    /// The revocation set last applied, to detect changes on refresh.
    last_revoked: Vec<String>,
    /// The central Marg config version last applied, to detect a Marg-only change
    /// on refresh (P12).
    marg_config_version: String,
    /// The node's Marg store (SQLite or Postgres), opened once and reused for every
    /// key sync and budget apply, so central keys/budgets land in the SAME store the
    /// gateway reads regardless of backend.
    marg_store: Arc<dyn Storage>,
}

/// Shared state for the gateway capability-enforcement middleware. Cloned into the
/// axum layer and the sync task; the guard is swapped under the lock on refresh, the
/// replay cache and pop policy persist across rebuilds (ADR-018).
#[derive(Clone)]
struct CapabilityState {
    guard: Arc<RwLock<DispatchGuard>>,
    replay: Arc<dyn ReplayCache>,
    pop_policy: Arc<PopPolicy>,
    /// The issuer bundle, kept so the guard can be rebuilt on refresh.
    issuer_bundle: PublicKeyBundle,
    /// Governance metrics (capability accept/reject counts, P20 ADR-027).
    metrics: Metrics,
}

/// Enforce a presented Mudra capability token on a gateway request (P11, ADR-018).
/// Additive: a request with no `X-Niyam-Capability` header passes through to Marg
/// unchanged (plain client-key traffic). A request that presents a capability token
/// MUST also present a valid holder-binding proof (`X-Niyam-PoP`); the guard then
/// checks proof-of-possession, revocation, scope, and central policy, recording the
/// decision in the node's shared audit chain, before the request reaches Marg.
async fn capability_mw(State(state): State<CapabilityState>, req: Request, next: Next) -> Response {
    let cap_json = match header(&req, "x-niyam-capability") {
        Some(c) => c,
        None => return next.run(req).await, // no capability token: nothing to enforce here
    };
    let reject = |reason: &str, code: &str, msg: &str| -> Response {
        state.metrics.capability_rejected_total.with_label_values(&[reason]).inc();
        deny(code, msg)
    };
    let pop_json = match header(&req, "x-niyam-pop") {
        Some(p) => p,
        None => {
            return reject(
                "pop_required",
                "capability_pop_required",
                "a capability token requires an X-Niyam-PoP proof-of-possession header",
            )
        }
    };
    let token = match CapabilityToken::from_json(&cap_json) {
        Ok(t) => t,
        Err(e) => return reject("token_invalid", "capability_token_invalid", &e.to_string()),
    };
    let pop = match ProofOfPossession::from_json(&pop_json) {
        Ok(p) => p,
        Err(e) => return reject("pop_invalid", "capability_pop_invalid", &e.to_string()),
    };

    let method = req.method().as_str().to_string();
    let path = req.uri().path().to_string();
    let (parts, body) = req.into_parts();
    let bytes = match axum::body::to_bytes(body, MAX_CAP_BODY).await {
        Ok(b) => b,
        Err(_) => return reject("body", "capability_body", "request body too large or unreadable"),
    };

    let action = chat_action(&bytes);
    let treq = ToolRequest::new(action);
    let facts = RequestFacts { token_id: token.token_id(), method: &method, path: &path, body: &bytes };
    let decision = {
        let g = state.guard.read().await;
        g.dispatch_bound(&token, &treq, &pop, &facts, &state.pop_policy, state.replay.as_ref())
            .await
    };
    match decision {
        Ok(d) if d.allowed => {
            state.metrics.capability_accepted_total.inc();
            let req = Request::from_parts(parts, Body::from(bytes));
            next.run(req).await
        }
        Ok(d) => reject("denied", "capability_denied", &d.reason),
        Err(e) => reject("error", "capability_error", &e.to_string()),
    }
}

/// The action name a capability token is checked against for a chat request:
/// `marg.chat.<model>`, matching the action Marg records, or `marg.chat` if the body
/// names no model.
fn chat_action(body: &Bytes) -> String {
    match serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|v| v.get("model").and_then(|m| m.as_str()).map(str::to_string))
    {
        Some(model) => format!("marg.chat.{model}"),
        None => "marg.chat".to_string(),
    }
}

fn header(req: &Request, name: &str) -> Option<String> {
    req.headers().get(name).and_then(|v| v.to_str().ok()).map(str::to_string)
}

/// Count every governed request at the gateway edge by response status code, so an
/// operator sees rps (the rate) and the 503-shed count (overload) (P20, ADR-027).
async fn metrics_mw(State(metrics): State<Metrics>, req: Request, next: Next) -> Response {
    let resp = next.run(req).await;
    metrics
        .gateway_requests_total
        .with_label_values(&[resp.status().as_str()])
        .inc();
    resp
}

fn deny(code: &str, message: &str) -> Response {
    let body = serde_json::json!({
        "error": { "type": code, "message": format!("blocked by niyam capability gate: {message}") }
    });
    let mut resp = axum::Json(body).into_response();
    *resp.status_mut() = axum::http::StatusCode::FORBIDDEN;
    resp
}

pub async fn run(cfg: NiyamConfig) -> anyhow::Result<()> {
    let gateway_cfg = cfg
        .gateway
        .as_ref()
        .context("data-plane mode requires a [gateway] section")?;
    if !gateway_cfg.enabled {
        anyhow::bail!("gateway plane is required (gateway.enabled = false is unsupported)");
    }

    // 0. Metrics (always instrumented; the endpoint is opt-in, on its own bind, ADR-027).
    let metrics = Metrics::new();
    if cfg.metrics.enabled {
        let bind = cfg.metrics.bind.clone();
        let m = metrics.clone();
        tokio::spawn(async move {
            if let Err(e) = crate::metrics::serve(bind, m).await {
                tracing::error!(error = %e, "metrics endpoint stopped");
            }
        });
    }

    // 1. The one shared bounded-memory audit chain (persistent signing key when
    //    configured). Old entries spill to a disk sink so resident memory stays flat.
    let sink_path = match cfg.audit.keypair_path.as_deref() {
        Some(kp) => std::path::PathBuf::from(format!("{kp}.audit.jsonl")),
        None => std::path::PathBuf::from(format!("{}.sink.jsonl", cfg.audit.export_path)),
    };
    let audit = Arc::new(
        AuditPlane::new(cfg.audit.hybrid, cfg.audit.keypair_path.as_deref(), sink_path)
            .context("building audit plane")?,
    );
    tracing::info!(hybrid = cfg.audit.hybrid, "audit plane ready");

    // 2. Safety plane (optional). Embedded loads the ONNX models in-process;
    //    remote points a client at a shared drishti-server (P17).
    let (pre, post) = if cfg.safety.enabled {
        let plane = match cfg.safety.mode {
            SafetyMode::Embedded => {
                let path = cfg.safety.drishti_config_path.clone().context(
                    "embedded safety enabled but safety.drishti_config_path is not set",
                )?;
                // Embedded Drishti construction uses a blocking HTTP client (model
                // fetch) that owns its own runtime; building it inline would drop
                // that runtime inside this async context and panic. Build it on a
                // blocking thread instead. (Remote mode has no local model load,
                // so it needs no blocking thread.)
                tokio::task::spawn_blocking(move || SafetyPlane::embedded(&path))
                    .await
                    .context("safety plane init task panicked")?
                    .context("loading the embedded safety plane")?
            }
            SafetyMode::Remote => {
                SafetyPlane::remote(&cfg.safety).context("building the remote safety client")?
            }
        };
        tracing::info!(mode = ?cfg.safety.mode, fail_closed = cfg.safety.fail_closed, "safety plane ready");
        (
            Some(plane.pre_hook(
                cfg.safety.injection_threshold,
                cfg.safety.redact_pii,
                cfg.safety.fail_closed,
                metrics.clone(),
            )),
            Some(plane.post_hook(cfg.safety.fail_closed, metrics.clone())),
        )
    } else {
        tracing::warn!("safety plane disabled (no Drishti backend configured)");
        (None, None)
    };

    // 3. Enroll and pull policy + keys BEFORE building the gateway, so the policy
    //    file exists and the keys are installed when Marg assembles.
    let enrolled: Option<Enrolled> = if let Some(cp) = cfg.control_plane.clone() {
        let bundle = audit.public_bundle_json().context("serializing public bundle")?;
        let client = ControlPlaneClient::enroll(&cp, bundle, audit.hybrid())
            .await
            .context("enrolling")?;
        let policy = client.pull_policy().await.context("pulling policy")?;
        let policy_nonempty = !policy.toml.trim().is_empty();
        let policy_version = if policy_nonempty {
            std::fs::write(&cp.policy_write_path, &policy.toml)
                .with_context(|| format!("writing pulled policy to {}", cp.policy_write_path))?;
            tracing::info!(version = %policy.version, "applied central policy");
            policy.version.clone()
        } else {
            tracing::warn!(
                "central policy is empty; set it centrally before starting enforce-mode nodes"
            );
            String::new()
        };
        // Open the node's Marg store once, on the configured backend (Postgres in
        // production, SQLite for dev). Every key sync and budget apply reuses it, and
        // it is the SAME store the gateway reads.
        let resolved = cp
            .resolved_marg_store(cfg.postgres.as_ref())
            .context("resolving the Marg store config")?;
        let marg_store = open_marg_store(&resolved).await.context("opening the Marg store")?;

        let keys = client.pull_keys().await.context("pulling keys")?;
        let (installed, revoked_keys) = sync_keys(marg_store.as_ref(), &keys)
            .await
            .context("installing client-auth keys")?;
        tracing::info!(
            installed,
            revoked = revoked_keys,
            total = keys.len(),
            "synced client-auth keys"
        );

        // Central Marg config (P12): pull the compiled Marg blocks (budgets +
        // sanctioned routes) and apply the per-principal budgets onto this node's
        // keys, so the centre owns the governance-relevant Marg config. Runs after
        // sync_keys so it is authoritative over the per-key budget minted with each
        // key. The blocks are also written to disk for transparency when configured.
        let marg_cfg = client
            .pull_marg_config()
            .await
            .context("pulling central Marg config")?;
        let marg_config_version = if marg_cfg.toml.trim().is_empty() {
            tracing::warn!("central Marg config is empty; node keeps its local Marg config");
            String::new()
        } else {
            let applied = apply_marg_config(marg_store.as_ref(), &keys, &marg_cfg.toml)
                .await
                .context("applying central Marg config")?;
            if let Some(path) = &cp.marg_config_write_path {
                if let Err(e) = std::fs::write(path, &marg_cfg.toml) {
                    tracing::warn!(error = %e, path, "writing central Marg config failed");
                }
            }
            tracing::info!(
                version = %marg_cfg.version,
                budgets_applied = applied,
                "applied central Marg config"
            );
            marg_cfg.version.clone()
        };

        // Capability enforcement (P11, ADR-018): pull the issuer bundle + revocation
        // list and build the Mudra guard the gateway middleware runs. Needs a central
        // policy (the guard runs the same policy the SDK gate does).
        let (issuer_did, issuer_bundle) =
            client.pull_issuer().await.context("pulling the capability-token issuer")?;
        let revoked = client.pull_revocations().await.context("pulling revocations")?;
        let capability = if policy_nonempty {
            let guard = DispatchGuard::new(
                &policy.toml,
                audit.chain(),
                issuer_bundle.clone(),
                RevocationSet::from_ids(revoked.clone()),
            )
            .map_err(|e| anyhow::anyhow!("building the capability guard: {e}"))?;
            tracing::info!(
                issuer = %issuer_did,
                revoked = revoked.len(),
                "capability enforcement ready on gateway traffic"
            );
            Some(CapabilityState {
                guard: Arc::new(RwLock::new(guard)),
                replay: Arc::new(InMemoryReplayCache::default()),
                pop_policy: Arc::new(PopPolicy::default()),
                issuer_bundle,
                metrics: metrics.clone(),
            })
        } else {
            tracing::warn!(
                "no central policy; gateway capability enforcement is off until policy is set"
            );
            None
        };

        Some(Enrolled {
            client,
            cp,
            policy_version,
            policy_toml: policy.toml,
            capability,
            last_revoked: revoked,
            marg_config_version,
            marg_store,
        })
    } else {
        None
    };

    // 4. Gateway plane: embed Marg, inject the shared chain, register the hooks.
    let mut builder = GatewayBuilder::from_config_path(&gateway_cfg.marg_config_path)
        .await
        .map_err(|e| {
            anyhow::anyhow!("building Marg gateway from {}: {e:#}", gateway_cfg.marg_config_path)
        })?
        .with_managed_audit_chain(audit.chain());
    if let Some(pre) = pre {
        builder = builder.with_pre_hook(pre);
    }
    if let Some(post) = post {
        builder = builder.with_post_hook(post);
    }
    let gateway = Arc::new(
        builder
            .build()
            .await
            .map_err(|e| anyhow::anyhow!("assembling the gateway: {e}"))?,
    );

    // 5. Merge routers onto the single niyam listener. When enrolled with a central
    //    policy, wrap the gateway router in the Mudra capability middleware (P11): it
    //    runs on every gateway request before Marg, enforcing a presented capability
    //    token (holder-binding + revocation + scope + policy) and recording to the
    //    node's shared audit chain. Health stays outside it.
    let gw_router = match enrolled.as_ref().and_then(|e| e.capability.clone()) {
        Some(cap) => {
            tracing::info!("gateway capability enforcement middleware active");
            gateway.router().layer(axum::middleware::from_fn_with_state(cap, capability_mw))
        }
        None => gateway.router(),
    };
    let mut app = axum::Router::new()
        .route("/niyam/health", axum::routing::get(|| async { "ok" }))
        .merge(gw_router);
    if let Some(prefix) = gateway_cfg.admin_mount.as_deref() {
        if let Some(admin) = gateway.admin_router() {
            app = app.nest(prefix, admin);
            tracing::info!(prefix, "mounted Marg admin router");
        }
    }
    // Count every governed request by status code (rps + 503 shed) at the outer edge.
    let app = app.layer(axum::middleware::from_fn_with_state(metrics.clone(), metrics_mw));

    // 6. Sync task (if enrolled): refresh central policy + revocations on change,
    //    rebuild the capability guard, push audit. The push cursor (shared with the
    //    shutdown final push) tracks how much the centre already holds, so each push
    //    sends only new entries (P13).
    let push_cursor = Arc::new(AtomicU64::new(0));
    let sync_handle = match &enrolled {
        Some(e) => {
            let client = e.client.clone();
            let audit = audit.clone();
            let cursor = push_cursor.clone();
            let gateway = gateway.clone();
            let policy_path = e.cp.policy_write_path.clone();
            let marg_store = e.marg_store.clone();
            let interval = e.cp.push_interval_seconds.max(5);
            let mut last_version = e.policy_version.clone();
            let mut last_policy_toml = e.policy_toml.clone();
            let capability = e.capability.clone();
            let mut last_revoked = e.last_revoked.clone();
            let marg_config_write_path = e.cp.marg_config_write_path.clone();
            let mut last_marg_version = e.marg_config_version.clone();
            let metrics = metrics.clone();
            Some(tokio::spawn(async move {
                let mut tick = tokio::time::interval(std::time::Duration::from_secs(interval));
                loop {
                    tick.tick().await;
                    let mut policy_changed = false;
                    match client.pull_policy().await {
                        Ok(p) if !p.toml.trim().is_empty() && p.version != last_version => {
                            if let Err(e) = std::fs::write(&policy_path, &p.toml) {
                                tracing::warn!(error = %e, "writing refreshed policy failed");
                            } else if let Err(e) = gateway.reload().await {
                                tracing::warn!(error = %e, "reloading refreshed policy failed");
                            } else {
                                last_version = p.version.clone();
                                last_policy_toml = p.toml.clone();
                                policy_changed = true;
                                tracing::info!(version = %p.version, "central policy updated live");
                            }
                        }
                        Ok(_) => {}
                        Err(e) => tracing::warn!(error = %e, "policy refresh pull failed"),
                    }
                    // Capability guard: rebuild when policy or the revocation set moved,
                    // so a revoked capability token is denied within the interval (P11).
                    if let Some(cap) = &capability {
                        match client.pull_revocations().await {
                            Ok(revoked) => {
                                if (policy_changed || !same_ids(&revoked, &last_revoked))
                                    && !last_policy_toml.trim().is_empty()
                                {
                                    match DispatchGuard::new(
                                        &last_policy_toml,
                                        audit.chain(),
                                        cap.issuer_bundle.clone(),
                                        RevocationSet::from_ids(revoked.clone()),
                                    ) {
                                        Ok(g) => {
                                            *cap.guard.write().await = g;
                                            last_revoked = revoked;
                                            tracing::info!(
                                                revoked = last_revoked.len(),
                                                "capability guard refreshed"
                                            );
                                        }
                                        Err(e) => tracing::warn!(
                                            error = %e,
                                            "rebuilding the capability guard failed"
                                        ),
                                    }
                                }
                            }
                            Err(e) => tracing::warn!(error = %e, "revocation refresh pull failed"),
                        }
                    }
                    // Client-auth keys: re-pull and apply installs + revocations, so a
                    // centrally-revoked key is rejected at the gateway within the interval.
                    // Then refresh the central Marg config (P12): if its version moved,
                    // re-apply the per-principal budgets onto the freshly-pulled keys, so a
                    // central budget edit takes effect within the interval.
                    match client.pull_keys().await {
                        Ok(keys) => {
                            let installed = match sync_keys(marg_store.as_ref(), &keys).await {
                                Ok((installed, revoked)) => {
                                    if installed > 0 || revoked > 0 {
                                        tracing::info!(installed, revoked, "client-auth keys synced");
                                    }
                                    installed
                                }
                                Err(e) => {
                                    tracing::warn!(error = %e, "key sync failed");
                                    0
                                }
                            };
                            // Re-apply the central Marg budgets when the config version
                            // moved OR when new keys were installed (a fresh key for a
                            // budgeted principal must inherit the central budget).
                            match client.pull_marg_config().await {
                                Ok(mc)
                                    if !mc.toml.trim().is_empty()
                                        && (mc.version != last_marg_version || installed > 0) =>
                                {
                                    match apply_marg_config(marg_store.as_ref(), &keys, &mc.toml).await {
                                        Ok(applied) => {
                                            let version_changed = mc.version != last_marg_version;
                                            if version_changed {
                                                if let Some(path) = &marg_config_write_path {
                                                    if let Err(e) = std::fs::write(path, &mc.toml) {
                                                        tracing::warn!(error = %e, "writing central Marg config failed");
                                                    }
                                                }
                                                last_marg_version = mc.version.clone();
                                                tracing::info!(
                                                    version = %mc.version,
                                                    budgets_applied = applied,
                                                    "central Marg config updated live"
                                                );
                                            } else if applied > 0 {
                                                tracing::info!(budgets_applied = applied, "central Marg budgets applied to new keys");
                                            }
                                        }
                                        Err(e) => tracing::warn!(error = %e, "applying central Marg config failed"),
                                    }
                                }
                                Ok(_) => {}
                                Err(e) => tracing::warn!(error = %e, "Marg config refresh pull failed"),
                            }
                        }
                        Err(e) => tracing::warn!(error = %e, "key refresh pull failed"),
                    }
                    if let Err(e) = push_once(&client, &audit, &cursor, &metrics).await {
                        tracing::warn!(error = %e, "audit push failed");
                    }
                }
            }))
        }
        None => None,
    };

    // 7. Serve. Niyam owns the listener, signals and shutdown.
    let listener = TcpListener::bind(&cfg.server.bind)
        .await
        .with_context(|| format!("binding {}", cfg.server.bind))?;
    tracing::info!(bind = %cfg.server.bind, "niyam data-plane listening");
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("serving")?;

    // 8. Shutdown: stop the sync task, do a final push, export + verify locally.
    if let Some(h) = sync_handle {
        h.abort();
    }
    if let Some(e) = &enrolled {
        if let Err(err) = push_once(&e.client, &audit, &push_cursor, &metrics).await {
            tracing::warn!(error = %err, "final audit push failed");
        } else {
            tracing::info!("final audit pushed to control plane");
        }
    }
    let bytes = audit.export_jsonl()?;
    if let Some(parent) = std::path::Path::new(&cfg.audit.export_path).parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    std::fs::write(&cfg.audit.export_path, &bytes)
        .with_context(|| format!("writing audit chain to {}", cfg.audit.export_path))?;
    audit.verify().context("verifying the exported audit chain")?;
    tracing::info!(
        entries = audit.len(),
        path = %cfg.audit.export_path,
        "audit chain exported and verified"
    );
    Ok(())
}

/// Entries per audit-push segment. Bounds the body of a single `POST /v1/audit` so a
/// large backlog drains in bounded chunks rather than one oversized body. At ~6 KB per
/// hybrid-signed entry this is ~3 MB per chunk, well under the control-plane limit.
/// (P15: an uncapped push of a busy gateway's backlog overflowed the body limit -> 413.)
const AUDIT_PUSH_CHUNK_ENTRIES: usize = 512;
/// Max chunks drained per `push_once` call, so one interval's push cannot run unbounded;
/// the cursor persists, so the next tick continues draining a very large backlog.
const AUDIT_PUSH_MAX_CHUNKS_PER_CALL: usize = 64;

/// Push only the audit entries the centre does not yet hold (P13), in bounded chunks
/// (P15). `cursor` is the index of the first entry the centre still needs; it advances
/// by the centre's acknowledged `next_index` per chunk, or resets to 0 when the centre
/// asks for a full resync. Draining loops until the tail is reached or the per-call
/// chunk cap is hit (the next interval continues), so a huge backlog never becomes one
/// oversized request.
async fn push_once(
    client: &ControlPlaneClient,
    audit: &AuditPlane,
    cursor: &AtomicU64,
    metrics: &Metrics,
) -> anyhow::Result<()> {
    metrics.audit_push_total.inc();
    let r = push_drain(client, audit, cursor).await;
    if r.is_err() {
        metrics.audit_push_errors_total.inc();
    }
    r
}

async fn push_drain(
    client: &ControlPlaneClient,
    audit: &AuditPlane,
    cursor: &AtomicU64,
) -> anyhow::Result<()> {
    let s = audit.stats();
    tracing::info!(
        total = s.entries_appended,
        resident = s.resident_entries,
        resident_mb = s.resident_bytes / (1024 * 1024),
        evicted = s.entries_evicted,
        sink_healthy = s.sink_healthy,
        sink_failures = s.sink_failures,
        "audit chain bounded-memory stats"
    );
    let mut pushed_chunks = 0usize;
    let mut pushed_entries = 0u64;
    loop {
        let from = cursor.load(Ordering::Relaxed);
        let seg = audit.export_segment(from, AUDIT_PUSH_CHUNK_ENTRIES)?;
        if seg.jsonl.trim().is_empty() {
            break; // caught up to the tail
        }
        let seg_len = seg.segment_len;
        let req = crate::protocol::AuditPushRequest {
            jsonl: seg.jsonl,
            entry_count: seg.segment_len,
            total_entries: seg.total,
            from_index: seg.from_index,
            previous_hash: seg.previous_hash,
            verified: seg.verified,
        };
        let resp = client.push_audit(&req).await?;
        pushed_chunks += 1;
        pushed_entries += seg_len;
        if resp.resync {
            tracing::info!("centre requested a full audit resync; resending from genesis next push");
            cursor.store(0, Ordering::Relaxed);
            break; // restart cleanly from genesis on the next interval
        }
        cursor.store(resp.next_index, Ordering::Relaxed);
        if !resp.ok {
            // The centre rejected the segment (independent verification failed). Stop and
            // let the next interval retry rather than spin on a diverged chain.
            tracing::warn!(from_index = req.from_index, "centre rejected audit segment; will retry next interval");
            break;
        }
        if seg_len < AUDIT_PUSH_CHUNK_ENTRIES as u64 {
            break; // drained to the tail
        }
        if pushed_chunks >= AUDIT_PUSH_MAX_CHUNKS_PER_CALL {
            tracing::info!(pushed_chunks, "audit push hit the per-call chunk cap; continuing next interval");
            break;
        }
    }
    if pushed_chunks > 0 {
        tracing::info!(chunks = pushed_chunks, entries = pushed_entries, "pushed audit (chunked, incremental)");
    }
    Ok(())
}

/// Whether two id lists are the same set (order-insensitive), used to detect a
/// change in the revocation set on refresh.
fn same_ids(a: &[String], b: &[String]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let sa: std::collections::HashSet<&String> = a.iter().collect();
    b.iter().all(|x| sa.contains(x))
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    tracing::info!("shutdown signal received; draining");
}
