//! The safety plane: a backend-agnostic content-safety engine wrapped as Marg's
//! two generic content hooks.
//!
//! Marg stays content-agnostic; it only applies the `ContentDecision` these hooks
//! return. The pre-hook scores prompt injection and (optionally) redacts PII in the
//! request before it reaches the gate/provider. The post-hook classifies output
//! safety on non-streaming responses. The engine makes no policy call; the
//! thresholds and the redact/reject choice live here.
//!
//! The plane holds an `Arc<dyn drishti_core::SafetyEngine>`, so inference runs
//! EITHER embedded (the `Drishti` engine loads the ONNX models in-process, the
//! shipped default) OR remote (a `RemoteDrishti` calls a shared `drishti-server`
//! over authenticated TLS). The hook bodies are identical across both; only the
//! error handling differs by kind: a `SafetyError::Unavailable` (only the remote
//! backend produces it - unreachable/timeout/non-2xx/model-set mismatch) FAILS
//! CLOSED when `fail_closed` is set, so an ungoverned call never passes because
//! safety was down. An `Engine` fault (reachable but failed to compute) warns and
//! allows in both modes, which keeps the embedded path byte-for-byte today's
//! behaviour (the embedded engine never returns `Unavailable`). See ADR-024.

use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use async_trait::async_trait;
use bytes::Bytes;
use drishti_client::{RemoteConfig, RemoteDrishti};
use drishti_core::config::DrishtiConfig;
use drishti_core::error::SafetyError;
use drishti_core::{Drishti, SafetyEngine as DrishtiSafety, SafetyVerdict};
use drishti_models::FsSource;
use marg_server::{
    ContentDecision, RequestContentHook, RequestHookCtx, ResponseContentHook, ResponseHookCtx,
};

use crate::config::SafetyConfig;
use crate::metrics::Metrics;

/// Load the embedded Drishti engine from a config TOML. Shared by the embedded
/// safety plane and the `safety-server` mode (Niyam-as-a-safety-service). Eagerly
/// fetches and loads the ONNX models named in the config, honouring its
/// `execution_provider` (CPU by default, GPU on a `--features gpu` build).
pub fn load_drishti(path: &str) -> anyhow::Result<Drishti> {
    let toml_text = std::fs::read_to_string(path)
        .map_err(|e| anyhow::anyhow!("reading Drishti config {path}: {e}"))?;
    let cfg = DrishtiConfig::from_toml_and_env(&toml_text)
        .map_err(|e| anyhow::anyhow!("parsing Drishti config: {e}"))?;
    let source = FsSource::with_optional_cache(cfg.cache_dir.clone());
    Drishti::builder()
        .with_config(cfg)
        .build(&source)
        .map_err(|e| anyhow::anyhow!("loading Drishti models: {e}"))
}

/// Owns the chosen safety backend (embedded or remote) and hands out the two hook
/// adapters. The backend is a trait object, so the hooks are identical either way.
pub struct SafetyPlane {
    engine: Arc<dyn DrishtiSafety>,
}

impl SafetyPlane {
    /// Load the EMBEDDED Drishti engine from a config TOML. This eagerly fetches
    /// and loads the ONNX models named in the config (honouring its
    /// `execution_provider`, so a GPU build runs them on-device), so it fails if
    /// models or the ONNX runtime are missing. Only called when embedded safety
    /// is enabled. Byte-for-byte the pre-0.1.2 behaviour.
    pub fn embedded(path: &str) -> anyhow::Result<Arc<Self>> {
        Ok(Arc::new(Self { engine: Arc::new(load_drishti(path)?) }))
    }

    /// Build a REMOTE safety client pointed at a `drishti-server`. No local model
    /// load: this only constructs the HTTP client, so it is cheap and does not
    /// need a blocking runtime. A bad TLS CA or invalid setup fails the node boot
    /// (loud); the service merely being down is detected per-request at runtime
    /// and fails closed there, so the node still boots while safety recovers.
    pub fn remote(cfg: &SafetyConfig) -> anyhow::Result<Arc<Self>> {
        let base_url = cfg
            .service_url
            .clone()
            .context("remote safety enabled but safety.service_url is not set")?;
        let mut rc = RemoteConfig::new(base_url);
        if let Some(token) = cfg.resolved_auth_token()? {
            rc = rc.with_auth(token);
        }
        if let Some(model_set) = &cfg.model_set {
            rc = rc.with_model_set(model_set.clone());
        }
        rc.connect_timeout = Duration::from_secs(cfg.connect_timeout_secs);
        rc.request_timeout = Duration::from_secs(cfg.request_timeout_secs);
        if let Some(ca_path) = &cfg.tls_ca_pem_path {
            let pem = std::fs::read_to_string(ca_path)
                .map_err(|e| anyhow::anyhow!("reading safety TLS CA {ca_path}: {e}"))?;
            rc.tls_ca_pem = Some(pem);
        }
        rc.danger_accept_invalid_certs = cfg.danger_accept_invalid_certs;
        let client = RemoteDrishti::connect(rc)
            .map_err(|e| anyhow::anyhow!("building the remote safety client: {e}"))?;
        Ok(Arc::new(Self { engine: Arc::new(client) }))
    }

    pub fn pre_hook(
        self: &Arc<Self>,
        injection_threshold: f32,
        redact_pii: bool,
        fail_closed: bool,
        metrics: Metrics,
    ) -> Arc<dyn RequestContentHook> {
        Arc::new(PreHook {
            engine: self.engine.clone(),
            injection_threshold,
            redact_pii,
            fail_closed,
            metrics,
        })
    }

    pub fn post_hook(self: &Arc<Self>, fail_closed: bool, metrics: Metrics) -> Arc<dyn ResponseContentHook> {
        Arc::new(PostHook { engine: self.engine.clone(), fail_closed, metrics })
    }
}

/// Decide what to do when a safety check errors. Returns `true` to BLOCK (fail
/// closed), `false` to allow through. Only a remote backend produces
/// `Unavailable`; the embedded engine only produces `Engine`, so this keeps the
/// embedded path fail-open exactly as before while the remote path fails closed
/// on an unreachable service when `fail_closed` is set.
fn should_block(err: &SafetyError, fail_closed: bool, stage: &str) -> bool {
    match err {
        SafetyError::Unavailable(msg) if fail_closed => {
            tracing::error!(stage, error = %msg, "safety backend unavailable; failing closed (blocking)");
            true
        }
        SafetyError::Unavailable(msg) => {
            tracing::warn!(stage, error = %msg, "safety backend unavailable; fail_closed=false, allowing");
            false
        }
        SafetyError::Engine(e) => {
            tracing::warn!(stage, error = %e, "safety engine fault; allowing");
            false
        }
    }
}

struct PreHook {
    engine: Arc<dyn DrishtiSafety>,
    injection_threshold: f32,
    redact_pii: bool,
    fail_closed: bool,
    metrics: Metrics,
}

impl PreHook {
    fn allowed(&self, stage: &str) {
        self.metrics.safety_allowed_total.with_label_values(&[stage]).inc();
    }
    fn blocked(&self, stage: &str) {
        self.metrics.safety_blocked_total.with_label_values(&[stage]).inc();
    }
    fn fail_closed(&self, stage: &str) {
        self.metrics.safety_fail_closed_total.inc();
        self.blocked(stage);
    }
}

#[async_trait]
impl RequestContentHook for PreHook {
    async fn on_request(&self, ctx: &RequestHookCtx) -> ContentDecision {
        let prompt = concat_message_contents(&ctx.messages);
        if !prompt.is_empty() {
            match self.engine.check_prompt(&prompt).await {
                Ok(pc) if pc.score >= self.injection_threshold => {
                    self.blocked("prompt");
                    return reject(422, "prompt_injection_detected");
                }
                Ok(_) => self.allowed("prompt"),
                Err(e) => {
                    if should_block(&e, self.fail_closed, "prompt") {
                        self.fail_closed("prompt");
                        return reject(422, "safety_unavailable");
                    }
                }
            }
        }
        if self.redact_pii {
            match redact_request_body(self.engine.as_ref(), &ctx.raw_body, self.fail_closed).await {
                RedactResult::Modified(body) => {
                    self.allowed("pii");
                    return ContentDecision::AllowModified { body };
                }
                RedactResult::Refuse => {
                    self.blocked("pii");
                    return reject(422, "pii_policy_refused");
                }
                RedactResult::Block => {
                    self.fail_closed("pii");
                    return reject(422, "safety_unavailable");
                }
                RedactResult::Unchanged => self.allowed("pii"),
            }
        }
        ContentDecision::Allow
    }
}

struct PostHook {
    engine: Arc<dyn DrishtiSafety>,
    fail_closed: bool,
    metrics: Metrics,
}

#[async_trait]
impl ResponseContentHook for PostHook {
    async fn on_response(&self, ctx: &ResponseHookCtx) -> ContentDecision {
        let text = extract_completion_text(&ctx.body);
        if text.is_empty() {
            return ContentDecision::Allow;
        }
        match self.engine.check_output(&text).await {
            Ok(oc) if matches!(oc.overall, SafetyVerdict::Fail) => {
                self.metrics.safety_blocked_total.with_label_values(&["output"]).inc();
                reject(422, "unsafe_output")
            }
            Ok(_) => {
                self.metrics.safety_allowed_total.with_label_values(&["output"]).inc();
                ContentDecision::Allow
            }
            Err(e) => {
                if should_block(&e, self.fail_closed, "output") {
                    self.metrics.safety_fail_closed_total.inc();
                    self.metrics.safety_blocked_total.with_label_values(&["output"]).inc();
                    reject(422, "safety_unavailable")
                } else {
                    ContentDecision::Allow
                }
            }
        }
    }
}

enum RedactResult {
    Unchanged,
    Modified(Bytes),
    /// The PII policy returned a refuse verdict (a decision, not a fault).
    Refuse,
    /// The safety backend was unavailable and `fail_closed` is set: block.
    Block,
}

/// Concatenate the string `content` of each chat message for scoring.
fn concat_message_contents(messages: &serde_json::Value) -> String {
    let mut out = String::new();
    if let Some(arr) = messages.as_array() {
        for m in arr {
            if let Some(c) = m.get("content").and_then(|v| v.as_str()) {
                if !out.is_empty() {
                    out.push('\n');
                }
                out.push_str(c);
            }
        }
    }
    out
}

/// Re-parse the request body, redact PII per message content, and re-serialize.
/// On an unavailable backend with `fail_closed`, returns `Block` (never leaves
/// potentially-unscrubbed PII flowing through); otherwise leaves content and
/// warns, matching the pre-0.1.2 embedded behaviour.
async fn redact_request_body(
    engine: &dyn DrishtiSafety,
    raw: &Bytes,
    fail_closed: bool,
) -> RedactResult {
    let mut root: serde_json::Value = match serde_json::from_slice(raw) {
        Ok(v) => v,
        Err(_) => return RedactResult::Unchanged,
    };
    let mut changed = false;
    if let Some(arr) = root.get_mut("messages").and_then(|v| v.as_array_mut()) {
        for m in arr.iter_mut() {
            let content = match m.get("content").and_then(|v| v.as_str()) {
                Some(c) if !c.is_empty() => c.to_string(),
                _ => continue,
            };
            match engine.check_pii(&content).await {
                Ok(pc) => {
                    if pc.refuse {
                        return RedactResult::Refuse;
                    }
                    if !pc.spans.is_empty() {
                        m["content"] = serde_json::Value::String(pc.redacted);
                        changed = true;
                    }
                }
                Err(e) => {
                    if should_block(&e, fail_closed, "pii") {
                        return RedactResult::Block;
                    }
                }
            }
        }
    }
    if changed {
        match serde_json::to_vec(&root) {
            Ok(v) => RedactResult::Modified(Bytes::from(v)),
            Err(_) => RedactResult::Unchanged,
        }
    } else {
        RedactResult::Unchanged
    }
}

/// Pull the assistant text out of an OpenAI-shaped chat completion response.
fn extract_completion_text(body: &Bytes) -> String {
    let v: serde_json::Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(_) => return String::new(),
    };
    let mut out = String::new();
    if let Some(choices) = v.get("choices").and_then(|c| c.as_array()) {
        for ch in choices {
            if let Some(c) = ch
                .get("message")
                .and_then(|m| m.get("content"))
                .and_then(|c| c.as_str())
            {
                out.push_str(c);
            }
        }
    }
    out
}

fn reject(status: u16, code: &str) -> ContentDecision {
    let body = serde_json::json!({
        "error": {
            "type": code,
            "message": format!("blocked by niyam safety: {code}"),
        }
    });
    ContentDecision::Reject {
        status,
        body: Bytes::from(serde_json::to_vec(&body).unwrap_or_default()),
    }
}
