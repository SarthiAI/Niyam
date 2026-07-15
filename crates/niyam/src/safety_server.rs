//! Niyam as a shared content-safety service (`mode = "safety-server"`).
//!
//! This runs the SAME embedded Drishti engine a `safety`/`full` gateway runs
//! in-process, but serves it over HTTP so a fleet of CPU gateways in
//! `[safety] mode = "remote"` can offload the expensive model checks to one box -
//! ideally a GPU one (build with `--features gpu` and set `execution_provider` in
//! the Drishti config). There is no third-party server and no external image: the
//! same `niyam` binary is the gateway on one instance and the safety service on
//! another. The all-CPU embedded default still works with no server at all.
//!
//! The wire contract is exactly what `drishti_client::RemoteDrishti` speaks, so a
//! remote-mode gateway talks to this with zero glue: `POST /v1/check/{prompt,pii,
//! output}` with `{input|output, model_set?}`, bearer auth, a 409 on a model-set
//! mismatch (which the client turns into a fail-closed `Unavailable`).

use std::sync::Arc;

use anyhow::Context;
use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use drishti_core::Drishti;
use serde::Deserialize;

use crate::config::NiyamConfig;
use crate::safety::load_drishti;

#[derive(Clone)]
struct ServerState {
    engine: Arc<Drishti>,
    /// sha256 of the required bearer token, if auth is enabled.
    auth_hash: Option<String>,
    /// This server's model-set id, if pinned.
    model_set: Option<String>,
}

/// Prompt / PII request body. Field names match the client contract exactly.
#[derive(Deserialize)]
struct InputReq {
    input: String,
    #[serde(default)]
    model_set: Option<String>,
}

/// Output request body.
#[derive(Deserialize)]
struct OutputReq {
    output: String,
    #[serde(default)]
    model_set: Option<String>,
}

pub async fn run(cfg: NiyamConfig) -> anyhow::Result<()> {
    let sc = cfg
        .safety_server
        .clone()
        .context("mode = \"safety-server\" requires a [safety_server] section")?;
    let auth_token = sc.resolved_auth_token()?;

    // Load the models on a blocking thread: Drishti's model fetch owns its own
    // runtime and would panic if built inside this async context.
    let path = sc.drishti_config_path.clone();
    let engine = tokio::task::spawn_blocking(move || load_drishti(&path))
        .await
        .context("safety-server model load task panicked")?
        .context("loading the safety models")?;
    let engine = Arc::new(engine);
    tracing::info!(
        model_set = ?sc.model_set,
        auth = auth_token.is_some(),
        manifest = ?engine.model_manifest(),
        "safety-server models loaded"
    );

    let state = ServerState {
        engine,
        auth_hash: auth_token.as_deref().map(sha256_hex),
        model_set: sc.model_set.clone(),
    };

    let app = Router::new()
        .route("/readyz", get(|| async { "ok" }))
        .route("/healthz", get(|| async { "ok" }))
        .route("/v1/manifest", get(manifest))
        .route("/v1/check/prompt", post(check_prompt))
        .route("/v1/check/pii", post(check_pii))
        .route("/v1/check/output", post(check_output))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind(&sc.bind)
        .await
        .with_context(|| format!("binding {}", sc.bind))?;
    tracing::info!(bind = %sc.bind, "niyam safety-server listening");
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("serving safety-server")?;
    Ok(())
}

// ── handlers ───────────────────────────────────────────────────────────────────

async fn manifest(State(s): State<ServerState>, headers: HeaderMap) -> Response {
    if let Err(e) = authorize(&s, &headers) {
        return e.into_response();
    }
    Json(s.engine.model_manifest()).into_response()
}

async fn check_prompt(
    State(s): State<ServerState>,
    headers: HeaderMap,
    Json(req): Json<InputReq>,
) -> Response {
    if let Err(e) = precheck(&s, &headers, &req.model_set) {
        return e.into_response();
    }
    match s.engine.check_prompt(&req.input).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => engine_error(e),
    }
}

async fn check_pii(
    State(s): State<ServerState>,
    headers: HeaderMap,
    Json(req): Json<InputReq>,
) -> Response {
    if let Err(e) = precheck(&s, &headers, &req.model_set) {
        return e.into_response();
    }
    match s.engine.check_pii(&req.input).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => engine_error(e),
    }
}

async fn check_output(
    State(s): State<ServerState>,
    headers: HeaderMap,
    Json(req): Json<OutputReq>,
) -> Response {
    if let Err(e) = precheck(&s, &headers, &req.model_set) {
        return e.into_response();
    }
    match s.engine.check_output(&req.output).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => engine_error(e),
    }
}

// ── helpers ──────────────────────────────────────────────────────────────────

/// Auth + model-set pin, run before every check.
fn precheck(
    s: &ServerState,
    headers: &HeaderMap,
    req_set: &Option<String>,
) -> Result<(), (StatusCode, String)> {
    authorize(s, headers)?;
    if let (Some(server), Some(req)) = (&s.model_set, req_set) {
        if server != req {
            return Err((
                StatusCode::CONFLICT,
                format!("model-set mismatch: server serves '{server}', client pinned '{req}'"),
            ));
        }
    }
    Ok(())
}

fn authorize(s: &ServerState, headers: &HeaderMap) -> Result<(), (StatusCode, String)> {
    match &s.auth_hash {
        None => Ok(()),
        Some(want) => {
            let tok = bearer(headers)
                .ok_or((StatusCode::UNAUTHORIZED, "missing bearer token".to_string()))?;
            if constant_time_eq(&sha256_hex(&tok), want) {
                Ok(())
            } else {
                Err((StatusCode::UNAUTHORIZED, "invalid safety token".to_string()))
            }
        }
    }
}

/// A model-time fault: the engine was reachable but could not produce a verdict.
/// 503 so the client reads it as `Unavailable` and fails closed (never a silent
/// allow on a broken model).
fn engine_error(e: drishti_core::error::DrishtiError) -> Response {
    tracing::warn!(error = %e, "safety-server check failed");
    (StatusCode::SERVICE_UNAVAILABLE, format!("safety check failed: {e}")).into_response()
}

fn bearer(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
        .map(|s| s.to_string())
}

fn sha256_hex(s: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(s.as_bytes());
    format!("{:x}", h.finalize())
}

/// Length-constant compare of two equal-length hex digests, so token check time
/// does not leak the token.
fn constant_time_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    tracing::info!("shutdown signal received; safety-server draining");
}
