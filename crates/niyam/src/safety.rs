//! The safety plane: Drishti wrapped as Marg's two generic content hooks.
//!
//! Marg stays content-agnostic; it only applies the `ContentDecision` these hooks
//! return. The pre-hook scores prompt injection and (optionally) redacts PII in the
//! request before it reaches the gate/provider. The post-hook classifies output
//! safety on non-streaming responses. Drishti makes no policy call; the thresholds
//! and the redact/reject choice live here.

use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use drishti_core::{config::DrishtiConfig, Drishti, SafetyVerdict};
use drishti_models::FsSource;
use marg_server::{
    ContentDecision, RequestContentHook, RequestHookCtx, ResponseContentHook, ResponseHookCtx,
};

/// Owns the loaded Drishti engine and hands out the two hook adapters.
pub struct SafetyEngine {
    engine: Arc<Drishti>,
}

impl SafetyEngine {
    /// Load Drishti from a config TOML. This eagerly fetches and loads the ONNX
    /// models named in the config, so it fails if models or the ONNX runtime are
    /// missing. Only called when the safety plane is enabled.
    pub fn from_config_path(path: &str) -> anyhow::Result<Arc<Self>> {
        let toml_text = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("reading Drishti config {path}: {e}"))?;
        let cfg = DrishtiConfig::from_toml_and_env(&toml_text)
            .map_err(|e| anyhow::anyhow!("parsing Drishti config: {e}"))?;
        let source = FsSource::with_optional_cache(cfg.cache_dir.clone());
        let engine = Drishti::builder()
            .with_config(cfg)
            .build(&source)
            .map_err(|e| anyhow::anyhow!("loading Drishti models: {e}"))?;
        Ok(Arc::new(Self { engine: Arc::new(engine) }))
    }

    pub fn pre_hook(
        self: &Arc<Self>,
        injection_threshold: f32,
        redact_pii: bool,
    ) -> Arc<dyn RequestContentHook> {
        Arc::new(PreHook {
            engine: self.engine.clone(),
            injection_threshold,
            redact_pii,
        })
    }

    pub fn post_hook(self: &Arc<Self>) -> Arc<dyn ResponseContentHook> {
        Arc::new(PostHook { engine: self.engine.clone() })
    }
}

struct PreHook {
    engine: Arc<Drishti>,
    injection_threshold: f32,
    redact_pii: bool,
}

#[async_trait]
impl RequestContentHook for PreHook {
    async fn on_request(&self, ctx: &RequestHookCtx) -> ContentDecision {
        let prompt = concat_message_contents(&ctx.messages);
        if !prompt.is_empty() {
            match self.engine.check_prompt(&prompt).await {
                Ok(pc) if pc.score >= self.injection_threshold => {
                    return reject(422, "prompt_injection_detected");
                }
                Ok(_) => {}
                Err(e) => tracing::warn!(error = %e, "drishti check_prompt failed; allowing"),
            }
        }
        if self.redact_pii {
            match redact_request_body(&self.engine, &ctx.raw_body).await {
                RedactResult::Modified(body) => return ContentDecision::AllowModified { body },
                RedactResult::Refuse => return reject(422, "pii_policy_refused"),
                RedactResult::Unchanged => {}
            }
        }
        ContentDecision::Allow
    }
}

struct PostHook {
    engine: Arc<Drishti>,
}

#[async_trait]
impl ResponseContentHook for PostHook {
    async fn on_response(&self, ctx: &ResponseHookCtx) -> ContentDecision {
        let text = extract_completion_text(&ctx.body);
        if text.is_empty() {
            return ContentDecision::Allow;
        }
        match self.engine.check_output(&text).await {
            Ok(oc) if matches!(oc.overall, SafetyVerdict::Fail) => reject(422, "unsafe_output"),
            Ok(_) => ContentDecision::Allow,
            Err(e) => {
                tracing::warn!(error = %e, "drishti check_output failed; allowing");
                ContentDecision::Allow
            }
        }
    }
}

enum RedactResult {
    Unchanged,
    Modified(Bytes),
    Refuse,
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
async fn redact_request_body(engine: &Drishti, raw: &Bytes) -> RedactResult {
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
                Err(e) => tracing::warn!(error = %e, "drishti check_pii failed; leaving content"),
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
