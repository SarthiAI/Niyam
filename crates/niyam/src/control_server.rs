//! The control-plane server (mode = "control-plane"): the central brain.
//!
//! Holds the central policy, mints client-auth keys, registers enrolled nodes,
//! and aggregates the audit each node pushes. Nodes pull policy and keys and push
//! audit; nodes cannot override policy locally. Admin surface (policy, keys,
//! nodes, audit) is what the CLI and the P03 UI drive.

use std::sync::Arc;

use anyhow::Context;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use kavach_pq::{KavachKeyPair, PublicKeyBundle, Signer};
use lipi::{LipiError, LipiSource};
use marg_core::key::MargToken;
use mudra::{AgentIdentity, CapabilityToken, DidMethod, Scope};
use rust_embed::RustEmbed;

use crate::config::NiyamConfig;
use crate::control_store::{ControlStore, Node, StoredAgent, StoredEvidence, StoredRunner, StoredToken};
use crate::metrics::Metrics;
use crate::protocol::*;

/// Max body accepted on the node audit push (`/v1/audit`). The node chunks its push
/// into bounded segments (see `dataplane::push_once`), so a single push is at most a
/// few MB even for a huge backlog; this cap is generous headroom over one chunk and a
/// defense against an oversized body. Without an explicit limit, axum's 2 MB default
/// rejected a large initial sync with 413 and the node could never catch up (P15).
const AUDIT_PUSH_BODY_LIMIT: usize = 32 * 1024 * 1024;

/// The web console, built at compile time and embedded into the binary. The
/// control-plane server serves it from the same listener as the admin API, so
/// one static `niyam` binary is the whole control plane (ADR-004).
#[derive(RustEmbed)]
#[folder = "ui/"]
struct ConsoleAssets;

#[derive(Clone)]
struct Ctx {
    store: Arc<ControlStore>,
    admin_hash: String,
    enroll_hash: String,
    /// The control plane's capability-token issuer identity (Mudra, P04).
    issuer_signer: Arc<Signer>,
    issuer_bundle: PublicKeyBundle,
    issuer_did: String,
    /// Governance + operational metrics (P20, ADR-027).
    metrics: Metrics,
}

pub async fn run(cfg: NiyamConfig) -> anyhow::Result<()> {
    let control = cfg
        .control
        .clone()
        .context("mode = \"control-plane\" requires a [control] section")?;
    let store_cfg = cfg
        .resolved_control_store()
        .context("resolving the control store backend")?;
    tracing::info!(backend = %control.store_backend, "opening control store");
    let metrics = Metrics::new();
    let store = ControlStore::load(store_cfg, metrics.clone()).await?;
    store.refresh_node_gauge().await;

    // HA cache reconcile (ADR-030): when running more than one control-plane instance
    // on a shared Postgres, periodically reload the in-memory cache from the store so a
    // write on another instance becomes visible here. Off by default (single instance
    // is authoritative for its own cache).
    if control.cache_refresh_seconds > 0 {
        let store_bg = store.clone();
        let interval = control.cache_refresh_seconds;
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(interval));
            tick.tick().await; // the first tick fires immediately; skip it (just loaded)
            loop {
                tick.tick().await;
                if let Err(e) = store_bg.reconcile_from_store().await {
                    tracing::warn!(error = %e, "control-plane cache reconcile from store failed");
                }
            }
        });
        tracing::info!(seconds = control.cache_refresh_seconds, "HA cache reconcile enabled");
    }

    // Metrics endpoint on its own bind (opt-in), separate from the admin port (ADR-027).
    if cfg.metrics.enabled {
        let bind = cfg.metrics.bind.clone();
        let m = metrics.clone();
        tokio::spawn(async move {
            if let Err(e) = crate::metrics::serve(bind, m).await {
                tracing::error!(error = %e, "metrics endpoint stopped");
            }
        });
    }

    let admin_token = control.admin_token.clone().unwrap_or_else(|| {
        let t = format!("niyam_admin_{}", uuid::Uuid::new_v4());
        println!("NIYAM ADMIN TOKEN (save this, no [control].admin_token was set): {t}");
        t
    });

    // The capability-token issuer identity: stable across restarts so tokens keep
    // verifying. Generated + saved on first run (Mudra, P04).
    let issuer_kp = load_or_generate_keypair(&control.issuer_keypair_path)
        .context("preparing the capability-token issuer keypair")?;
    let issuer_bundle = issuer_kp.public_keys();
    let issuer_signer = Arc::new(Signer::from_keypair(&issuer_kp, true));
    tracing::info!(issuer = %control.issuer_did, "capability-token issuer ready");

    let ctx = Ctx {
        store,
        admin_hash: sha256_hex(&admin_token),
        enroll_hash: sha256_hex(&control.enrollment_token),
        issuer_signer,
        issuer_bundle,
        issuer_did: control.issuer_did.clone(),
        metrics,
    };

    let app = Router::new()
        .route("/niyam/health", get(|| async { "ok" }))
        .route("/v1/enroll", post(enroll))
        .route("/v1/policy", get(get_policy))
        .route("/v1/marg-config", get(get_marg_config))
        .route("/v1/keys", get(get_keys))
        .route("/v1/issuer", get(node_get_issuer))
        .route("/v1/revocations", get(node_get_revocations))
        .route(
            "/v1/audit",
            post(push_audit).layer(DefaultBodyLimit::max(AUDIT_PUSH_BODY_LIMIT)),
        )
        .route("/v1/admin/policy", post(set_policy).get(admin_get_policy))
        .route("/v1/admin/policy/source", post(set_policy_source).get(get_policy_source))
        .route("/v1/admin/policy/check", post(check_policy_source))
        .route("/v1/admin/keys", post(mint_key).get(admin_list_keys))
        .route("/v1/admin/keys/:key_id/revoke", post(revoke_key))
        .route("/v1/admin/nodes", get(list_nodes))
        .route("/v1/admin/audit", get(get_audit))
        .route("/v1/admin/activity", get(admin_activity))
        .route("/v1/admin/agents", post(create_agent).get(list_agents))
        .route("/v1/admin/tokens", post(mint_token).get(list_tokens))
        .route("/v1/admin/tokens/:token_id/revoke", post(revoke_token))
        .route("/v1/admin/issuer", get(get_issuer))
        .route("/v1/admin/runners", post(create_runner).get(list_runners))
        .route("/v1/admin/runners/:runner_id/revoke", post(revoke_runner))
        .route("/v1/evidence", post(submit_evidence_runner))
        .route("/v1/admin/evidence", get(list_evidence))
        .route("/v1/admin/compliance/frameworks", post(add_framework).get(list_frameworks))
        .route("/v1/admin/compliance/bundle", post(generate_bundle))
        .route("/v1/admin/compliance/history", get(compliance_history))
        // Everything not matched above is the embedded console (with SPA fallback).
        .fallback(console_handler)
        .with_state(ctx);

    let listener = tokio::net::TcpListener::bind(&control.bind)
        .await
        .with_context(|| format!("binding {}", control.bind))?;
    tracing::info!(bind = %control.bind, "niyam control-plane listening");
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("serving control plane")?;
    Ok(())
}

// ── helpers ──────────────────────────────────────────────────────────────────

fn sha256_hex(s: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(s.as_bytes());
    format!("{:x}", h.finalize())
}

fn bearer(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
        .map(|s| s.to_string())
}

fn require_admin(ctx: &Ctx, headers: &HeaderMap) -> Result<(), (StatusCode, String)> {
    let tok = bearer(headers).ok_or((StatusCode::UNAUTHORIZED, "missing bearer token".to_string()))?;
    if sha256_hex(&tok) == ctx.admin_hash {
        Ok(())
    } else {
        Err((StatusCode::UNAUTHORIZED, "invalid admin token".to_string()))
    }
}

async fn require_node(ctx: &Ctx, headers: &HeaderMap) -> Result<Node, (StatusCode, String)> {
    let tok = bearer(headers).ok_or((StatusCode::UNAUTHORIZED, "missing bearer token".to_string()))?;
    ctx.store
        .node_by_token_hash(&sha256_hex(&tok))
        .await
        .ok_or((StatusCode::UNAUTHORIZED, "unknown node token".to_string()))
}

fn ise(e: anyhow::Error) -> (StatusCode, String) {
    (StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    tracing::info!("control-plane shutdown signal received");
}

// ── node endpoints ───────────────────────────────────────────────────────────

async fn enroll(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Json(req): Json<EnrollRequest>,
) -> Result<Json<EnrollResponse>, (StatusCode, String)> {
    let tok = bearer(&headers).ok_or((StatusCode::UNAUTHORIZED, "missing bearer token".to_string()))?;
    if sha256_hex(&tok) != ctx.enroll_hash {
        return Err((StatusCode::UNAUTHORIZED, "invalid enrollment token".to_string()));
    }
    // Protocol compatibility gate (ADR-028): refuse a node outside the supported window
    // loudly rather than let an incompatible pair mis-govern silently.
    if !protocol_compatible(req.protocol_version) {
        return Err((
            StatusCode::UPGRADE_REQUIRED,
            format!(
                "node protocol version {} is outside the supported range [{}, {}]; upgrade the \
                 node or the control plane so their versions are compatible (see docs/UPGRADE.md)",
                req.protocol_version, MIN_SUPPORTED_PROTOCOL, PROTOCOL_VERSION
            ),
        ));
    }
    let node_id = uuid::Uuid::new_v4().to_string();
    let node_token = format!("niyam_node_{}", uuid::Uuid::new_v4());
    let node = Node {
        id: node_id.clone(),
        name: req.name.clone(),
        token_hash: sha256_hex(&node_token),
        enrolled_at: chrono::Utc::now().to_rfc3339(),
        last_seen: None,
        public_bundle: req.public_bundle.clone(),
        hybrid: req.hybrid,
        audit_entries: 0,
        audit_verified: false,
        audit_center_verified: false,
        audit_last_hash: String::new(),
    };
    ctx.store.register_node(node).await.map_err(ise)?;
    ctx.metrics.enroll_total.inc();
    let _ = ctx
        .store
        .record_admin("enroll", &format!("node {node_id} ({})", req.name))
        .await;
    Ok(Json(EnrollResponse { node_id, node_token, protocol_version: PROTOCOL_VERSION }))
}

async fn get_policy(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
) -> Result<Json<PolicyResponse>, (StatusCode, String)> {
    require_node(&ctx, &headers).await?;
    ctx.metrics.policy_pulls_total.inc();
    let (version, toml) = ctx.store.policy().await;
    Ok(Json(PolicyResponse { version, toml }))
}

/// The central Marg config (budgets + sanctioned routes) an enrolled node pulls
/// and applies, so governance owns it rather than the node's local file (P12).
/// Node-authenticated, like the policy pull.
async fn get_marg_config(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
) -> Result<Json<MargConfigResponse>, (StatusCode, String)> {
    require_node(&ctx, &headers).await?;
    let (version, toml) = ctx.store.marg_config().await;
    Ok(Json(MargConfigResponse { version, toml }))
}

async fn get_keys(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
) -> Result<Json<KeysResponse>, (StatusCode, String)> {
    require_node(&ctx, &headers).await?;
    Ok(Json(KeysResponse { keys: ctx.store.keys().await }))
}

async fn push_audit(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Json(req): Json<AuditPushRequest>,
) -> Result<Json<AuditPushResponse>, (StatusCode, String)> {
    let node = require_node(&ctx, &headers).await?;

    // A full (re)sync (from index 0): independently re-verify the WHOLE chain against
    // the node's pinned bundle and replace the stored chain. The centre trusts its own
    // check, not the node's self-report.
    if req.from_index == 0 {
        // Post-quantum verification is CPU-heavy; run it on the blocking pool so
        // concurrent pushes from different nodes verify in parallel instead of
        // serializing on the async workers. The body moves in and back out, no clone
        // (P19, ADR-026).
        let (center_verified, last_hash, jsonl) =
            verify_full_offthread(&node, req.jsonl).await.map_err(|e| ise(e.into()))?;
        if center_verified {
            ctx.metrics.center_verify_pass_total.inc();
        } else {
            ctx.metrics.center_verify_failed_total.inc();
            tracing::warn!(node = %node.id, "full audit chain failed independent verification at the centre");
        }
        ctx.metrics.audit_records_ingested_total.inc_by(req.entry_count);
        mark_node_seen(&ctx, &node);
        // The node chunks its initial sync, so this may be only the FIRST segment of a
        // fresh chain (from_index 0), not the whole chain. Store exactly what arrived and
        // advance the cursor by that; subsequent segments append and link (P15).
        ctx.store
            .replace_audit(
                &node.token_hash,
                jsonl,
                req.entry_count,
                req.verified,
                center_verified,
                last_hash,
            )
            .await
            .map_err(ise)?;
        return Ok(Json(AuditPushResponse {
            ok: true,
            center_verified,
            next_index: req.entry_count,
            resync: false,
        }));
    }

    // Incremental push: the segment must start exactly where the centre's stored chain
    // ends AND claim the entry_hash the centre recorded. Any divergence (a restarted
    // node, a lost push) is not appendable: ask the node to resend from genesis.
    if req.from_index != node.audit_entries || req.previous_hash != node.audit_last_hash {
        tracing::info!(
            node = %node.id,
            from = req.from_index,
            have = node.audit_entries,
            "audit push does not line up with the stored chain; requesting full resync"
        );
        return Ok(Json(AuditPushResponse {
            ok: true,
            center_verified: node.audit_center_verified,
            next_index: node.audit_entries,
            resync: true,
        }));
    }

    // Verify the segment links onto the stored chain and is correctly signed, without
    // re-verifying from genesis (O(new), not O(total)). Run the PQ check on the
    // blocking pool (parallel across nodes, off the async workers); the body moves in
    // and back out (P19, ADR-026).
    let (seg_ok, last_hash, jsonl) =
        verify_segment_offthread(&node, req.jsonl, node.audit_last_hash.clone())
            .await
            .map_err(|e| ise(e.into()))?;
    if !seg_ok {
        ctx.metrics.center_verify_failed_total.inc();
        tracing::warn!(node = %node.id, "incremental audit segment failed independent verification; rejecting");
        let _ = ctx.store.mark_audit_unverified(&node.token_hash).await;
        return Ok(Json(AuditPushResponse {
            ok: false,
            center_verified: false,
            next_index: node.audit_entries,
            resync: false,
        }));
    }
    ctx.metrics.center_verify_pass_total.inc();
    ctx.metrics.audit_records_ingested_total.inc_by(req.entry_count);
    mark_node_seen(&ctx, &node);
    // The whole chain stays verified iff it was verified before AND this segment
    // verifies onto it.
    let center_verified = node.audit_center_verified && seg_ok;
    tracing::info!(
        node = %node.id,
        from = req.from_index,
        added = req.entry_count,
        total = node.audit_entries + req.entry_count,
        "appended verified audit segment (incremental)"
    );
    ctx.store
        .append_audit(
            &node.token_hash,
            &jsonl,
            req.entry_count,
            req.verified,
            center_verified,
            last_hash,
        )
        .await
        .map_err(ise)?;
    Ok(Json(AuditPushResponse {
        ok: true,
        center_verified,
        next_index: node.audit_entries + req.entry_count,
        resync: false,
    }))
}

/// Record a node's last-seen unix timestamp on the per-node gauge, so an operator can
/// alert "node dark" with `time() - niyam_node_last_seen_timestamp_seconds > threshold`
/// (P20, ADR-027).
fn mark_node_seen(ctx: &Ctx, node: &Node) {
    ctx.metrics
        .node_last_seen_timestamp
        .with_label_values(&[&node.id, &node.name])
        .set(chrono::Utc::now().timestamp());
}

/// The `entry_hash` of the last entry in a JSONL chain (empty if none parses).
fn last_entry_hash(jsonl: &str) -> String {
    match kavach_pq::audit::parse_jsonl(jsonl.as_bytes()) {
        Ok(entries) => entries.last().map(|e| e.entry_hash.clone()).unwrap_or_default(),
        Err(_) => String::new(),
    }
}

/// Verify an incremental segment links from `previous_hash` and is correctly signed
/// against the pinned bundle. False on any problem.
fn verify_segment(public_bundle: &str, hybrid: bool, jsonl: &str, previous_hash: &str) -> bool {
    if public_bundle.is_empty() {
        return false;
    }
    let bundle: PublicKeyBundle = match serde_json::from_str(public_bundle) {
        Ok(b) => b,
        Err(_) => return false,
    };
    let entries = match kavach_pq::audit::parse_jsonl(jsonl.as_bytes()) {
        Ok(e) => e,
        Err(_) => return false,
    };
    let verifier = kavach_pq::Verifier::from_bundle(&bundle, hybrid);
    kavach_pq::audit::verify_chain_from(&entries, &verifier, previous_hash).is_ok()
}

/// Verify an incremental segment on the blocking pool. The body moves INTO the task
/// and returns back OUT (no clone) alongside the verdict and the segment's last hash,
/// so many nodes' pushes verify in parallel off the async workers (P19, ADR-026).
async fn verify_segment_offthread(
    node: &Node,
    jsonl: String,
    previous_hash: String,
) -> Result<(bool, String, String), tokio::task::JoinError> {
    let public_bundle = node.public_bundle.clone();
    let hybrid = node.hybrid;
    tokio::task::spawn_blocking(move || {
        let ok = verify_segment(&public_bundle, hybrid, &jsonl, &previous_hash);
        let last_hash = last_entry_hash(&jsonl);
        (ok, last_hash, jsonl)
    })
    .await
}

/// The capability-token issuer bundle, for an enrolled node/SDK to verify the
/// tokens it is presented (Mudra) with its in-process guard. Node-authenticated:
/// the issuer bundle is public verification material, safe for any enrolled node,
/// and needed for the SDK to enforce capability tokens without admin credentials.
async fn node_get_issuer(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
) -> Result<Json<IssuerResponse>, (StatusCode, String)> {
    require_node(&ctx, &headers).await?;
    let bundle = serde_json::to_value(&ctx.issuer_bundle)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(IssuerResponse { issuer_did: ctx.issuer_did.clone(), bundle }))
}

/// The current revocation set, for an enrolled node/SDK to refuse revoked
/// capability tokens locally. Node-authenticated; carries only token ids.
async fn node_get_revocations(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
) -> Result<Json<RevocationsResponse>, (StatusCode, String)> {
    require_node(&ctx, &headers).await?;
    Ok(Json(RevocationsResponse { revoked: ctx.store.revoked_token_ids().await }))
}

/// Verify a whole pushed chain against the pinned public bundle. Returns false on
/// any problem (missing bundle, bad JSON, parse failure, or signature/link failure).
fn center_verify(public_bundle: &str, hybrid: bool, jsonl: &str) -> bool {
    if public_bundle.is_empty() {
        return false;
    }
    let bundle: PublicKeyBundle = match serde_json::from_str(public_bundle) {
        Ok(b) => b,
        Err(_) => return false,
    };
    let entries = match kavach_pq::audit::parse_jsonl(jsonl.as_bytes()) {
        Ok(e) => e,
        Err(_) => return false,
    };
    let verifier = kavach_pq::Verifier::from_bundle(&bundle, hybrid);
    kavach_pq::audit::verify_chain(&entries, &verifier).is_ok()
}

/// Verify a whole chain on the blocking pool. The body moves INTO the task and
/// returns back OUT (no clone) alongside the verdict and the chain's last hash, so
/// concurrent full syncs verify in parallel off the async workers (P19, ADR-026).
async fn verify_full_offthread(
    node: &Node,
    jsonl: String,
) -> Result<(bool, String, String), tokio::task::JoinError> {
    let public_bundle = node.public_bundle.clone();
    let hybrid = node.hybrid;
    tokio::task::spawn_blocking(move || {
        let ok = center_verify(&public_bundle, hybrid, &jsonl);
        let last_hash = last_entry_hash(&jsonl);
        (ok, last_hash, jsonl)
    })
    .await
}

// ── admin endpoints ──────────────────────────────────────────────────────────

async fn set_policy(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Json(req): Json<SetPolicyRequest>,
) -> Result<Json<PolicyResponse>, (StatusCode, String)> {
    require_admin(&ctx, &headers)?;
    // Validate it is a real Kavach policy before accepting it.
    kavach_core::policy::PolicySet::from_toml(&req.toml)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid Kavach policy: {e}")))?;
    let version = sha256_hex(&req.toml)[..12].to_string();
    ctx.store
        .set_policy(req.toml.clone(), version.clone())
        .await
        .map_err(ise)?;
    let _ = ctx.store.record_admin("set_policy", &format!("version {version}")).await;
    Ok(Json(PolicyResponse { version, toml: req.toml }))
}

async fn admin_get_policy(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
) -> Result<Json<PolicyResponse>, (StatusCode, String)> {
    require_admin(&ctx, &headers)?;
    let (version, toml) = ctx.store.policy().await;
    Ok(Json(PolicyResponse { version, toml }))
}

// ── policy source (Lipi, P05) ────────────────────────────────────────────────

/// Compile a Lipi source, mapping typecheck errors to a readable 400.
fn compile_source(source: &str) -> Result<lipi::Compiled, (StatusCode, String)> {
    let src = LipiSource::from_toml(source)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("policy source parse error: {e}")))?;
    lipi::compile(&src).map_err(|e| match e {
        LipiError::Check(errors) => {
            let msg = errors
                .iter()
                .map(|d| format!("[{}] {}: {}", d.code, d.rule.as_deref().unwrap_or("-"), d.message))
                .collect::<Vec<_>>()
                .join("\n");
            (StatusCode::BAD_REQUEST, format!("policy did not typecheck:\n{msg}"))
        }
        other => (StatusCode::BAD_REQUEST, other.to_string()),
    })
}

fn source_response(source: String, compiled: lipi::Compiled) -> PolicySourceResponse {
    PolicySourceResponse {
        source,
        version: compiled.version,
        compiled_toml: compiled.kavach_toml,
        marg_toml: compiled.marg_toml,
        marg_version: compiled.marg_version,
        rego: compiled.rego,
        review_doc: compiled.review_doc,
        regulation: compiled.regulation,
        warnings: compiled.warnings,
        rule_count: compiled.rule_count,
    }
}

async fn set_policy_source(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Json(req): Json<SetPolicySourceRequest>,
) -> Result<Json<PolicySourceResponse>, (StatusCode, String)> {
    require_admin(&ctx, &headers)?;
    let mut compiled = compile_source(&req.source)?;
    // Validate the regulation-token vocabulary (P14): a ref whose namespace no known
    // framework recognizes is almost certainly a typo. Surface it as a warning (not a
    // hard failure, so a new-standard token can still be authored ahead of its
    // framework), so the console shows it on the Policy view.
    let known = all_frameworks(&ctx).await;
    let mut unknown: Vec<String> = Vec::new();
    for entry in &compiled.regulation {
        for tok in &entry.refs {
            if !pramana::validate_regulation_token(tok, &known) && !unknown.contains(tok) {
                unknown.push(tok.clone());
                compiled.warnings.push(lipi::Diagnostic::warning(
                    "unknown-regulation-namespace",
                    Some(&entry.rule),
                    format!("regulation ref '{tok}' is not in any known framework's namespace"),
                ));
            }
        }
    }
    if !unknown.is_empty() {
        tracing::warn!(count = unknown.len(), "policy carries regulation refs outside any known framework namespace");
    }
    ctx.store
        .set_policy_source(
            req.source.clone(),
            compiled.kavach_toml.clone(),
            compiled.version.clone(),
            compiled.regulation.clone(),
            compiled.marg_toml.clone(),
            compiled.marg_version.clone(),
        )
        .await
        .map_err(ise)?;
    let _ = ctx
        .store
        .record_admin(
            "set_policy",
            &format!("version {} (lipi, {} rules)", compiled.version, compiled.rule_count),
        )
        .await;
    Ok(Json(source_response(req.source, compiled)))
}

async fn get_policy_source(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
) -> Result<Json<PolicySourceResponse>, (StatusCode, String)> {
    require_admin(&ctx, &headers)?;
    let (source, regulation, marg_toml) = ctx.store.policy_source().await;
    if source.trim().is_empty() {
        // No Lipi source set (policy may have been set as raw TOML). Return what
        // is stored so the UI can still show the compiled artifact. A Rego export
        // is still derivable from the compiled Kavach set; there is no authored
        // source to render a full review document from.
        let (version, compiled_toml) = ctx.store.policy().await;
        let (marg_version, _) = ctx.store.marg_config().await;
        let parsed = niyam_types::policy::PolicySet::from_toml(&compiled_toml).ok();
        let rule_count = parsed.as_ref().map(|p| p.policies.len()).unwrap_or(0);
        let rego = parsed.as_ref().map(|p| lipi::to_rego(p, None)).unwrap_or_default();
        return Ok(Json(PolicySourceResponse {
            source: String::new(),
            version,
            compiled_toml,
            marg_toml,
            marg_version,
            rego,
            review_doc: String::new(),
            regulation,
            warnings: Vec::new(),
            rule_count,
        }));
    }
    let compiled = compile_source(&source)?;
    Ok(Json(source_response(source, compiled)))
}

async fn check_policy_source(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Json(req): Json<SetPolicySourceRequest>,
) -> Result<Json<CheckPolicyResponse>, (StatusCode, String)> {
    require_admin(&ctx, &headers)?;
    let src = match LipiSource::from_toml(&req.source) {
        Ok(s) => s,
        Err(e) => {
            return Ok(Json(CheckPolicyResponse {
                ok: false,
                version: None,
                rule_count: 0,
                diagnostics: vec![lipi::Diagnostic::error("parse", None, e.to_string())],
                compiled_toml: None,
            }));
        }
    };
    let diagnostics = lipi::check(&src);
    if lipi::diagnostics::any_error(&diagnostics) {
        return Ok(Json(CheckPolicyResponse {
            ok: false,
            version: None,
            rule_count: 0,
            diagnostics,
            compiled_toml: None,
        }));
    }
    match lipi::compile(&src) {
        Ok(c) => Ok(Json(CheckPolicyResponse {
            ok: true,
            version: Some(c.version),
            rule_count: c.rule_count,
            diagnostics,
            compiled_toml: Some(c.kavach_toml),
        })),
        Err(e) => Ok(Json(CheckPolicyResponse {
            ok: false,
            version: None,
            rule_count: 0,
            diagnostics: vec![lipi::Diagnostic::error("compile", None, e.to_string())],
            compiled_toml: None,
        })),
    }
}

async fn mint_key(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Json(req): Json<MintKeyRequest>,
) -> Result<Json<MintKeyResponse>, (StatusCode, String)> {
    require_admin(&ctx, &headers)?;
    let token = MargToken::generate();
    let id = uuid::Uuid::new_v4().to_string();
    let rec = KeyRecord {
        id: id.clone(),
        token_hash: token.hash(),
        token_prefix: token.display_prefix(),
        principal_id: req.principal_id.clone(),
        principal_kind: req.kind.clone().unwrap_or_else(|| "user".to_string()),
        team: req.team.clone(),
        daily_usd: req.daily_usd,
        rpm: req.rpm,
        revoked: false,
    };
    ctx.store.add_key(rec).await.map_err(ise)?;
    let _ = ctx
        .store
        .record_admin("mint_key", &format!("key {id} for {}", req.principal_id))
        .await;
    Ok(Json(MintKeyResponse {
        key_id: id,
        token: token.expose().to_string(),
        token_prefix: token.display_prefix(),
    }))
}

async fn list_nodes(
    State(ctx): State<Ctx>,
    Query(page): Query<PageParams>,
    headers: HeaderMap,
) -> Result<Json<NodesResponse>, (StatusCode, String)> {
    require_admin(&ctx, &headers)?;
    let all: Vec<NodeInfo> = ctx
        .store
        .nodes()
        .await
        .into_iter()
        .map(|n| NodeInfo {
            id: n.id,
            name: n.name,
            enrolled_at: n.enrolled_at,
            last_seen: n.last_seen,
            audit_entries: n.audit_entries,
            audit_verified: n.audit_verified,
            center_verified: n.audit_center_verified,
        })
        .collect();
    let (nodes, total) = page.apply(all);
    Ok(Json(NodesResponse { nodes, total }))
}

async fn get_audit(
    State(ctx): State<Ctx>,
    Query(page): Query<PageParams>,
    headers: HeaderMap,
) -> Result<Json<AggregatedAuditResponse>, (StatusCode, String)> {
    require_admin(&ctx, &headers)?;
    let nodes = ctx.store.nodes().await;
    // The estate-wide entry total is over ALL nodes, independent of paging.
    let total_entries: u64 = nodes.iter().map(|n| n.audit_entries).sum();
    // Page over node METADATA first (cheap), then load the audit chain ONLY for the
    // nodes on the returned page - the control plane no longer holds any chain in RAM
    // (P19, ADR-026). `ctl audit export` sends no limit, so it pages all nodes and
    // gets every complete chain from the store.
    let (page_nodes, total_nodes) = page.apply(nodes);
    let mut summaries: Vec<NodeAuditSummary> = Vec::with_capacity(page_nodes.len());
    let mut jsonl = String::new();
    for n in &page_nodes {
        let node_jsonl = ctx.store.node_audit(&n.id).await.map_err(ise)?;
        if !node_jsonl.is_empty() {
            jsonl.push_str(&node_jsonl);
            if !node_jsonl.ends_with('\n') {
                jsonl.push('\n');
            }
        }
        summaries.push(NodeAuditSummary {
            node_id: n.id.clone(),
            name: n.name.clone(),
            entries: n.audit_entries,
            verified: n.audit_verified,
            center_verified: n.audit_center_verified,
            jsonl: node_jsonl,
        });
    }
    Ok(Json(AggregatedAuditResponse { jsonl, total_entries, nodes: summaries, total_nodes }))
}

async fn admin_list_keys(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
) -> Result<Json<KeysAdminResponse>, (StatusCode, String)> {
    require_admin(&ctx, &headers)?;
    // Never expose secret material (not even the token hash): identity + limits only.
    let keys = ctx
        .store
        .keys()
        .await
        .into_iter()
        .map(|k| KeyInfo {
            id: k.id,
            token_prefix: k.token_prefix,
            principal_id: k.principal_id,
            principal_kind: k.principal_kind,
            team: k.team,
            daily_usd: k.daily_usd,
            rpm: k.rpm,
            revoked: k.revoked,
        })
        .collect();
    Ok(Json(KeysAdminResponse { keys }))
}

async fn admin_activity(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
) -> Result<Json<AdminActivityResponse>, (StatusCode, String)> {
    require_admin(&ctx, &headers)?;
    let actions = ctx
        .store
        .admin_actions()
        .await
        .into_iter()
        .map(|a| AdminActionInfo { at: a.at, action: a.action, detail: a.detail })
        .collect();
    Ok(Json(AdminActivityResponse { actions }))
}

// ── agents + capability tokens (P04) ─────────────────────────────────────────

/// Load the issuer keypair from `path`, or generate and save it there on first run.
fn load_or_generate_keypair(path: &str) -> anyhow::Result<KavachKeyPair> {
    if std::path::Path::new(path).exists() {
        KavachKeyPair::load_from_file(path)
            .map_err(|e| anyhow::anyhow!("loading issuer keypair {path}: {e}"))
    } else {
        let kp = KavachKeyPair::generate()
            .map_err(|e| anyhow::anyhow!("generating issuer keypair: {e}"))?;
        kp.save_to_file(path)
            .map_err(|e| anyhow::anyhow!("saving issuer keypair {path}: {e}"))?;
        Ok(kp)
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn did_method_str(method: &DidMethod) -> String {
    match method {
        DidMethod::Key => "did:key".to_string(),
        DidMethod::Web { .. } => "did:web".to_string(),
    }
}

async fn create_agent(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Json(req): Json<CreateAgentRequest>,
) -> Result<Json<CreateAgentResponse>, (StatusCode, String)> {
    require_admin(&ctx, &headers)?;
    let identity = match req.method.as_deref() {
        Some("web") => {
            let domain = req
                .domain
                .clone()
                .ok_or((StatusCode::BAD_REQUEST, "did:web requires a domain".to_string()))?;
            AgentIdentity::generate_web(domain, req.path.clone())
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        }
        _ => AgentIdentity::generate_key()
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?,
    };
    let secret = identity
        .keypair()
        .to_secret_bytes()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let did = identity.did().to_string();
    let method_str = did_method_str(identity.method());
    let did_document = identity.did_document();
    ctx.store
        .add_agent(StoredAgent {
            did: did.clone(),
            name: req.name.clone(),
            method: identity.method().clone(),
            bundle: identity.public_bundle(),
            created_at: chrono::Utc::now().to_rfc3339(),
        })
        .await
        .map_err(ise)?;
    let _ = ctx
        .store
        .record_admin("create_agent", &format!("agent {did} ({})", req.name))
        .await;
    Ok(Json(CreateAgentResponse {
        did,
        name: req.name,
        method: method_str,
        secret_key: hex_encode(&secret),
        did_document,
    }))
}

async fn list_agents(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
) -> Result<Json<AgentsResponse>, (StatusCode, String)> {
    require_admin(&ctx, &headers)?;
    let tokens = ctx.store.tokens().await;
    let agents = ctx
        .store
        .agents()
        .await
        .into_iter()
        .map(|a| {
            let token_count = tokens.iter().filter(|t| t.subject_did == a.did).count() as u64;
            AgentInfo {
                did: a.did,
                name: a.name,
                method: did_method_str(&a.method),
                created_at: a.created_at,
                token_count,
            }
        })
        .collect();
    Ok(Json(AgentsResponse { agents }))
}

async fn mint_token(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Json(req): Json<MintTokenRequest>,
) -> Result<Json<MintTokenResponse>, (StatusCode, String)> {
    require_admin(&ctx, &headers)?;
    let agent = ctx
        .store
        .agent_by_did(&req.subject_did)
        .await
        .ok_or((StatusCode::NOT_FOUND, format!("unknown agent {}", req.subject_did)))?;
    if req.scopes.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "a token needs at least one scope".to_string()));
    }
    let record = mudra::AgentRecord {
        did: agent.did.clone(),
        method: agent.method.clone(),
        bundle: agent.bundle.clone(),
    };
    let scopes: Vec<Scope> = req
        .scopes
        .iter()
        .map(|s| Scope { action: s.action.clone(), resource: s.resource.clone() })
        .collect();
    let now = chrono::Utc::now();
    let expires = now + chrono::Duration::seconds(req.ttl_seconds.max(1));
    let token = CapabilityToken::issue(
        ctx.issuer_signer.as_ref(),
        ctx.issuer_did.clone(),
        &record,
        scopes.clone(),
        now,
        expires,
    )
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let token_id = token.token_id().to_string();
    let token_json = token
        .to_json()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    ctx.store
        .add_token(StoredToken {
            token_id: token_id.clone(),
            subject_did: req.subject_did.clone(),
            scopes,
            issued_at: now.to_rfc3339(),
            expires_at: expires.to_rfc3339(),
            revoked: false,
        })
        .await
        .map_err(ise)?;
    let _ = ctx
        .store
        .record_admin("mint_token", &format!("token {token_id} for {}", req.subject_did))
        .await;
    Ok(Json(MintTokenResponse {
        token_id,
        subject_did: req.subject_did,
        expires_at: expires.to_rfc3339(),
        token: token_json,
    }))
}

async fn list_tokens(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
) -> Result<Json<TokensResponse>, (StatusCode, String)> {
    require_admin(&ctx, &headers)?;
    let tokens = ctx
        .store
        .tokens()
        .await
        .into_iter()
        .map(|t| TokenInfo {
            token_id: t.token_id,
            subject_did: t.subject_did,
            scopes: t
                .scopes
                .iter()
                .map(|s| ScopeDto { action: s.action.clone(), resource: s.resource.clone() })
                .collect(),
            issued_at: t.issued_at,
            expires_at: t.expires_at,
            revoked: t.revoked,
        })
        .collect();
    Ok(Json(TokensResponse { tokens }))
}

async fn revoke_token(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Path(token_id): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    require_admin(&ctx, &headers)?;
    let found = ctx.store.revoke_token(&token_id).await.map_err(ise)?;
    if !found {
        return Err((StatusCode::NOT_FOUND, format!("unknown token {token_id}")));
    }
    let _ = ctx
        .store
        .record_admin("revoke_token", &format!("token {token_id}"))
        .await;
    Ok(Json(serde_json::json!({ "ok": true, "revoked": token_id })))
}

/// Revoke a client-auth key. Marks it revoked centrally; nodes apply the revocation
/// to their Marg store on the next key pull, so the key is rejected at the gateway (P11).
async fn revoke_key(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Path(key_id): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    require_admin(&ctx, &headers)?;
    let found = ctx.store.revoke_key(&key_id).await.map_err(ise)?;
    if !found {
        return Err((StatusCode::NOT_FOUND, format!("unknown key {key_id}")));
    }
    let _ = ctx.store.record_admin("revoke_key", &format!("key {key_id}")).await;
    Ok(Json(serde_json::json!({ "ok": true, "revoked": key_id })))
}

async fn get_issuer(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
) -> Result<Json<IssuerResponse>, (StatusCode, String)> {
    require_admin(&ctx, &headers)?;
    let bundle = serde_json::to_value(&ctx.issuer_bundle)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(IssuerResponse { issuer_did: ctx.issuer_did.clone(), bundle }))
}

// ── pinned eval runners + evidence submit (Pariksha, P06 + P14) ──────────────

/// Resolve the pinned runner behind a scoped submit token, or 401. Separate from
/// `require_admin`: the admin token cannot submit evidence (separation of duties).
async fn require_runner(ctx: &Ctx, headers: &HeaderMap) -> Result<StoredRunner, (StatusCode, String)> {
    let tok = bearer(headers).ok_or((StatusCode::UNAUTHORIZED, "missing bearer token".to_string()))?;
    ctx.store
        .runner_by_token_hash(&sha256_hex(&tok))
        .await
        .ok_or((StatusCode::UNAUTHORIZED, "invalid or revoked evidence-submit token".to_string()))
}

/// Register a pinned evaluation runner (admin): pin its public signing bundle and
/// mint a scoped submit token (shown once). The token authorizes only evidence
/// submission, never the admin surface.
async fn create_runner(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Json(req): Json<CreateRunnerRequest>,
) -> Result<Json<CreateRunnerResponse>, (StatusCode, String)> {
    require_admin(&ctx, &headers)?;
    let bundle: PublicKeyBundle = serde_json::from_str(&req.public_bundle)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid runner public bundle: {e}")))?;
    let id = uuid::Uuid::new_v4().to_string();
    let submit_token = format!("niyam_runner_{}", uuid::Uuid::new_v4());
    ctx.store
        .add_runner(StoredRunner {
            id: id.clone(),
            name: req.name.clone(),
            bundle,
            submit_token_hash: sha256_hex(&submit_token),
            created_at: chrono::Utc::now().to_rfc3339(),
            revoked: false,
        })
        .await
        .map_err(ise)?;
    let _ = ctx.store.record_admin("create_runner", &format!("runner {id} ({})", req.name)).await;
    Ok(Json(CreateRunnerResponse { runner_id: id, name: req.name, submit_token }))
}

async fn list_runners(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
) -> Result<Json<RunnersResponse>, (StatusCode, String)> {
    require_admin(&ctx, &headers)?;
    let runners = ctx
        .store
        .runners()
        .await
        .into_iter()
        .map(|r| RunnerInfo { id: r.id, name: r.name, created_at: r.created_at, revoked: r.revoked })
        .collect();
    Ok(Json(RunnersResponse { runners }))
}

async fn revoke_runner(
    State(ctx): State<Ctx>,
    Path(runner_id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    require_admin(&ctx, &headers)?;
    let found = ctx.store.revoke_runner(&runner_id).await.map_err(ise)?;
    if !found {
        return Err((StatusCode::NOT_FOUND, format!("unknown runner {runner_id}")));
    }
    let _ = ctx.store.record_admin("revoke_runner", &format!("runner {runner_id}")).await;
    Ok(Json(serde_json::json!({ "ok": true, "revoked": runner_id })))
}

/// Submit signed eval evidence as a pinned runner (P14). Runner-authenticated (the
/// admin token is NOT accepted here). Binds the evidence to the trusted runner: the
/// bundle must be signed by the runner's pinned key, and the chain must independently
/// re-verify at the centre.
async fn submit_evidence_runner(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Json(bundle): Json<pariksha::EvidenceBundle>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let runner = require_runner(&ctx, &headers).await?;

    // Bind: the evidence must be signed by the runner's PINNED key, not just any key
    // that happens to verify its own chain. This is what makes the run attributable to
    // a trusted runner rather than merely internally consistent.
    let presented = serde_json::to_value(&bundle.runner_bundle).unwrap_or(serde_json::Value::Null);
    let pinned = serde_json::to_value(&runner.bundle).unwrap_or(serde_json::Value::Null);
    if presented != pinned {
        tracing::warn!(runner = %runner.id, run = %bundle.run_id, "evidence not signed by the runner's pinned key");
        return Err((
            StatusCode::FORBIDDEN,
            "evidence runner_bundle does not match the pinned runner key".to_string(),
        ));
    }

    // Independently re-verify the signed chain (and any judge attestations) against the
    // bundle's own public keys - the centre trusts its own check, not the self-report.
    let center_verified = pariksha::verify_bundle(&bundle).is_ok();
    if !center_verified {
        tracing::warn!(run = %bundle.run_id, "submitted evidence failed independent verification at the centre");
    }
    let stored = StoredEvidence {
        run_id: bundle.run_id.clone(),
        suite_name: bundle.suite_name.clone(),
        suite_hash: bundle.suite_hash.clone(),
        target_label: bundle.target_label.clone(),
        at: bundle.created_at.to_rfc3339(),
        entry_count: bundle.entry_count,
        hybrid: bundle.hybrid,
        runner_bundle: presented,
        judge_bundle: bundle
            .judge_bundle
            .as_ref()
            .map(|b| serde_json::to_value(b).unwrap_or(serde_json::Value::Null)),
        jsonl: bundle.jsonl.clone(),
        summary: bundle.summary.clone(),
        self_verified: bundle.verified,
        center_verified,
        runner_id: Some(runner.id.clone()),
        runner_name: Some(runner.name.clone()),
    };
    ctx.store.add_evidence(stored).await.map_err(ise)?;
    let _ = ctx
        .store
        .record_admin(
            "submit_evidence",
            &format!(
                "run {} suite \"{}\" by runner {} -> {}/{} passed",
                bundle.run_id, bundle.suite_name, runner.name, bundle.summary.passed, bundle.summary.total
            ),
        )
        .await;
    Ok(Json(serde_json::json!({ "ok": true, "center_verified": center_verified, "runner": runner.name })))
}

async fn list_evidence(
    State(ctx): State<Ctx>,
    Query(page): Query<PageParams>,
    headers: HeaderMap,
) -> Result<Json<EvidenceResponse>, (StatusCode, String)> {
    require_admin(&ctx, &headers)?;
    let all: Vec<EvidenceRunInfo> = ctx
        .store
        .evidence()
        .await
        .into_iter()
        .map(|e| EvidenceRunInfo {
            run_id: e.run_id,
            suite_name: e.suite_name,
            suite_hash: e.suite_hash,
            target_label: e.target_label,
            at: e.at,
            entry_count: e.entry_count,
            summary: e.summary,
            self_verified: e.self_verified,
            center_verified: e.center_verified,
            hybrid: e.hybrid,
            jsonl: e.jsonl,
            runner_name: e.runner_name,
        })
        .collect();
    let (runs, total) = page.apply(all);
    Ok(Json(EvidenceResponse { runs, total }))
}

// ── compliance bundles (Pramana, P07) ────────────────────────────────────────

/// All frameworks the control plane knows: the built-ins plus any operator-registered
/// custom ones (a custom framework of the same id overrides the built-in) (P14).
async fn all_frameworks(ctx: &Ctx) -> Vec<pramana::Framework> {
    let custom = ctx.store.custom_frameworks().await;
    let custom_ids: std::collections::HashSet<String> = custom.iter().map(|f| f.id.clone()).collect();
    let mut all: Vec<pramana::Framework> =
        pramana::frameworks().into_iter().filter(|f| !custom_ids.contains(&f.id)).collect();
    all.extend(custom);
    all
}

async fn list_frameworks(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
) -> Result<Json<FrameworksResponse>, (StatusCode, String)> {
    require_admin(&ctx, &headers)?;
    let custom_ids: std::collections::HashSet<String> =
        ctx.store.custom_frameworks().await.into_iter().map(|f| f.id).collect();
    let frameworks = all_frameworks(&ctx)
        .await
        .into_iter()
        .map(|f| FrameworkInfo {
            custom: custom_ids.contains(&f.id),
            id: f.id,
            name: f.name,
            description: f.description,
            control_count: f.controls.len(),
        })
        .collect();
    Ok(Json(FrameworksResponse { frameworks }))
}

/// Register a custom compliance framework from TOML (admin). Validated before storing.
async fn add_framework(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Json(req): Json<AddFrameworkRequest>,
) -> Result<Json<FrameworkInfo>, (StatusCode, String)> {
    require_admin(&ctx, &headers)?;
    let fw = pramana::Framework::from_toml(&req.toml)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid framework: {e}")))?;
    let info = FrameworkInfo {
        id: fw.id.clone(),
        name: fw.name.clone(),
        description: fw.description.clone(),
        control_count: fw.controls.len(),
        custom: true,
    };
    ctx.store.add_custom_framework(fw).await.map_err(ise)?;
    let _ = ctx.store.record_admin("add_framework", &format!("framework {} ({})", info.id, info.name)).await;
    Ok(Json(info))
}

async fn generate_bundle(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Json(req): Json<ComplianceBundleRequest>,
) -> Result<Json<pramana::ComplianceBundle>, (StatusCode, String)> {
    require_admin(&ctx, &headers)?;
    let framework = all_frameworks(&ctx)
        .await
        .into_iter()
        .find(|f| f.id == req.framework)
        .ok_or((StatusCode::BAD_REQUEST, format!("unknown framework '{}'", req.framework)))?;

    // Feed 1: the Lipi regulation sidecar (rule -> refs).
    let (_, regulation, _) = ctx.store.policy_source().await;
    let sidecar: Vec<(String, Vec<String>)> = regulation.into_iter().map(|r| (r.rule, r.refs)).collect();

    // Feed 2 + 3: the signed eval evidence, and node audit chains.
    let mut chains: Vec<pramana::SourceChain> = Vec::new();
    for e in ctx.store.evidence().await {
        if let Ok(bundle) = serde_json::from_value::<PublicKeyBundle>(e.runner_bundle) {
            chains.push(pramana::SourceChain {
                id: e.run_id,
                source: format!("eval:{}", e.suite_name),
                jsonl: e.jsonl,
                bundle,
                hybrid: e.hybrid,
            });
        }
    }
    for n in ctx.store.nodes().await {
        if n.public_bundle.is_empty() {
            continue;
        }
        // Load this node's chain from the store on demand (no longer held in RAM).
        let node_jsonl = ctx.store.node_audit(&n.id).await.map_err(ise)?;
        if node_jsonl.is_empty() {
            continue;
        }
        if let Ok(bundle) = serde_json::from_str::<PublicKeyBundle>(&n.public_bundle) {
            chains.push(pramana::SourceChain {
                id: n.id,
                source: format!("node:{}", n.name),
                jsonl: node_jsonl,
                bundle,
                hybrid: n.hybrid,
            });
        }
    }

    let report = pramana::build_report(&framework, &sidecar, &chains);
    let bundle = pramana::sign_bundle(
        report,
        &ctx.issuer_did,
        ctx.issuer_signer.as_ref(),
        ctx.issuer_bundle.clone(),
    )
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let signed_ok = pramana::verify_bundle(&bundle).is_ok();

    ctx.store
        .add_compliance_report(ComplianceReportInfo {
            bundle_id: bundle.manifest.bundle_id.clone(),
            framework_id: bundle.manifest.framework_id.clone(),
            framework_name: bundle.manifest.framework_name.clone(),
            generated_at: bundle.manifest.generated_at.clone(),
            totals: bundle.manifest.totals.clone(),
            signed: signed_ok,
        })
        .await
        .map_err(ise)?;
    let _ = ctx
        .store
        .record_admin(
            "compliance_bundle",
            &format!(
                "{} ({}): {}/{} controls satisfied",
                bundle.manifest.framework_name,
                req.framework,
                bundle.manifest.totals.satisfied,
                bundle.manifest.totals.controls
            ),
        )
        .await;
    Ok(Json(bundle))
}

async fn compliance_history(
    State(ctx): State<Ctx>,
    Query(page): Query<PageParams>,
    headers: HeaderMap,
) -> Result<Json<ComplianceHistoryResponse>, (StatusCode, String)> {
    require_admin(&ctx, &headers)?;
    let (reports, total) = page.apply(ctx.store.compliance_reports().await);
    Ok(Json(ComplianceHistoryResponse { reports, total }))
}

// ── embedded console ───────────────────────────────────────────────────────

/// Serve an embedded console asset by path, or fall back to `index.html` for any
/// unknown route so the single-page console handles its own routing. The admin
/// API and node endpoints are matched before this, so they are never shadowed.
async fn console_handler(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    let path = if path.is_empty() { "index.html" } else { path };
    if let Some(asset) = ConsoleAssets::get(path) {
        let mime = mime_guess::from_path(path).first_or_octet_stream();
        return ([(header::CONTENT_TYPE, mime.as_ref())], asset.data.into_owned()).into_response();
    }
    match ConsoleAssets::get("index.html") {
        Some(index) => {
            ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], index.data.into_owned()).into_response()
        }
        None => (StatusCode::NOT_FOUND, "console asset not found").into_response(),
    }
}
