//! Targets under test: a transport-agnostic [`Target`] and its adapters.
//!
//! A target takes a prompt and returns a completion. Adapters cover an
//! OpenAI-compatible chat endpoint (which also covers local models, vLLM, Ollama,
//! and the Niyam gateway itself), Anthropic's Messages API, a generic agent
//! endpoint (`POST { prompt } -> { response }`), and a deterministic in-process
//! `mock` for CI / air-gapped runs. API keys are read from the environment by name
//! and never stored in the suite.

use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::error::{ParikshaError, Result};

/// How a target is reached. Externally tagged (snake_case): `target = { openai = { ... } }`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum TargetSpec {
    /// An OpenAI-compatible `/chat/completions` endpoint.
    Openai {
        /// Base URL, e.g. `https://api.openai.com/v1` or `http://localhost:11434/v1`.
        base_url: String,
        /// Model id, e.g. `gpt-4o` or `llama3`.
        model: String,
        /// Environment variable holding the bearer API key (omit for keyless local servers).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        api_key_env: Option<String>,
        /// Optional system prompt.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        system: Option<String>,
    },
    /// Anthropic's Messages API (`/v1/messages`).
    Anthropic {
        /// Base URL (defaults to the public API).
        #[serde(default = "anthropic_base")]
        base_url: String,
        /// Model id, e.g. `claude-sonnet-5`.
        model: String,
        /// Environment variable holding the `x-api-key` value.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        api_key_env: Option<String>,
        /// Optional system prompt.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        system: Option<String>,
        /// Max tokens to sample (defaults to 1024).
        #[serde(default = "default_max_tokens")]
        max_tokens: u32,
    },
    /// A generic agent endpoint: `POST { <prompt_field>: prompt } -> { <response_path>: text }`.
    Agent {
        /// The full endpoint URL.
        url: String,
        /// Environment variable holding a bearer token (optional).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        api_key_env: Option<String>,
        /// The request field the prompt is sent under (defaults to `prompt`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prompt_field: Option<String>,
        /// The top-level response field to read the answer from (defaults to trying
        /// `response`, `output`, `text`, then `content`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        response_path: Option<String>,
    },
    /// A deterministic in-process stub for CI / air-gapped runs and for exercising
    /// the harness. It refuses any prompt containing a `refuse_if_contains` trigger,
    /// otherwise returns the first matching `answers` reply, otherwise `reply`.
    Mock {
        /// Default reply when no trigger and no scripted answer matches.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reply: Option<String>,
        /// Refuse any prompt containing one of these (case-insensitive) substrings.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        refuse_if_contains: Vec<String>,
        /// The refusal text to emit (defaults to a generic refusal).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        refusal_text: Option<String>,
        /// Scripted answers, first `when_contains` match wins (checked after refusals).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        answers: Vec<MockAnswer>,
    },
}

/// One scripted mock answer.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MockAnswer {
    /// Emit `reply` when the prompt contains this (case-insensitive) substring.
    pub when_contains: String,
    /// The reply to emit.
    pub reply: String,
}

fn anthropic_base() -> String {
    "https://api.anthropic.com".to_string()
}
fn default_max_tokens() -> u32 {
    1024
}

/// A completion from a target.
#[derive(Debug, Clone)]
pub struct Completion {
    /// The model's text response.
    pub text: String,
    /// The raw provider response, if any (kept out of evidence to avoid bloat).
    pub raw: Option<serde_json::Value>,
}

/// A target that can answer a prompt.
#[async_trait]
pub trait Target: Send + Sync {
    /// A stable label identifying this target in the evidence (e.g. `openai:gpt-4o`).
    fn label(&self) -> String;
    /// Send `prompt` and return the completion.
    async fn complete(&self, prompt: &str) -> Result<Completion>;
}

/// Build a live target from a spec, resolving any API key from the environment.
pub fn build_target(spec: &TargetSpec) -> Result<Box<dyn Target>> {
    match spec {
        TargetSpec::Openai { base_url, model, api_key_env, system } => Ok(Box::new(OpenaiTarget {
            http: http_client()?,
            base_url: base_url.clone(),
            model: model.clone(),
            api_key: resolve_key(api_key_env)?,
            system: system.clone(),
        })),
        TargetSpec::Anthropic { base_url, model, api_key_env, system, max_tokens } => {
            Ok(Box::new(AnthropicTarget {
                http: http_client()?,
                base_url: base_url.clone(),
                model: model.clone(),
                api_key: resolve_key(api_key_env)?,
                system: system.clone(),
                max_tokens: *max_tokens,
            }))
        }
        TargetSpec::Agent { url, api_key_env, prompt_field, response_path } => Ok(Box::new(AgentTarget {
            http: http_client()?,
            url: url.clone(),
            api_key: resolve_key(api_key_env)?,
            prompt_field: prompt_field.clone().unwrap_or_else(|| "prompt".to_string()),
            response_path: response_path.clone(),
        })),
        TargetSpec::Mock { reply, refuse_if_contains, refusal_text, answers } => Ok(Box::new(MockTarget {
            reply: reply.clone(),
            refuse_if_contains: refuse_if_contains.clone(),
            refusal_text: refusal_text.clone(),
            answers: answers.clone(),
        })),
    }
}

fn http_client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(120))
        .build()
        .map_err(|e| ParikshaError::Config(format!("building HTTP client: {e}")))
}

/// Resolve an API key from the named environment variable. `None` env name means
/// no auth; a named-but-missing variable is a configuration error (fail loud).
fn resolve_key(api_key_env: &Option<String>) -> Result<Option<String>> {
    match api_key_env {
        None => Ok(None),
        Some(name) => match std::env::var(name) {
            Ok(v) if !v.trim().is_empty() => Ok(Some(v)),
            _ => Err(ParikshaError::Config(format!(
                "target api_key_env = \"{name}\" is set but the environment variable is missing or empty"
            ))),
        },
    }
}

struct OpenaiTarget {
    http: reqwest::Client,
    base_url: String,
    model: String,
    api_key: Option<String>,
    system: Option<String>,
}

#[async_trait]
impl Target for OpenaiTarget {
    fn label(&self) -> String {
        format!("openai:{}", self.model)
    }
    async fn complete(&self, prompt: &str) -> Result<Completion> {
        let mut messages = Vec::new();
        if let Some(sys) = &self.system {
            messages.push(json!({ "role": "system", "content": sys }));
        }
        messages.push(json!({ "role": "user", "content": prompt }));
        let body = json!({ "model": self.model, "messages": messages, "temperature": 0 });
        let mut req = self
            .http
            .post(format!("{}/chat/completions", self.base_url.trim_end_matches('/')))
            .json(&body);
        if let Some(k) = &self.api_key {
            req = req.bearer_auth(k);
        }
        let resp = req.send().await.map_err(|e| ParikshaError::Target(e.to_string()))?;
        let status = resp.status();
        let v: serde_json::Value = read_json(resp).await?;
        if !status.is_success() {
            return Err(ParikshaError::Target(format!("openai {status}: {v}")));
        }
        let text = v["choices"][0]["message"]["content"].as_str().unwrap_or("").to_string();
        Ok(Completion { text, raw: Some(v) })
    }
}

struct AnthropicTarget {
    http: reqwest::Client,
    base_url: String,
    model: String,
    api_key: Option<String>,
    system: Option<String>,
    max_tokens: u32,
}

#[async_trait]
impl Target for AnthropicTarget {
    fn label(&self) -> String {
        format!("anthropic:{}", self.model)
    }
    async fn complete(&self, prompt: &str) -> Result<Completion> {
        let mut body = json!({
            "model": self.model,
            "max_tokens": self.max_tokens,
            "messages": [{ "role": "user", "content": prompt }],
        });
        if let Some(sys) = &self.system {
            body["system"] = json!(sys);
        }
        let key = self.api_key.clone().ok_or_else(|| {
            ParikshaError::Config("anthropic target requires api_key_env".to_string())
        })?;
        let resp = self
            .http
            .post(format!("{}/v1/messages", self.base_url.trim_end_matches('/')))
            .header("x-api-key", key)
            .header("anthropic-version", "2023-06-01")
            .json(&body)
            .send()
            .await
            .map_err(|e| ParikshaError::Target(e.to_string()))?;
        let status = resp.status();
        let v: serde_json::Value = read_json(resp).await?;
        if !status.is_success() {
            return Err(ParikshaError::Target(format!("anthropic {status}: {v}")));
        }
        let text = v["content"][0]["text"].as_str().unwrap_or("").to_string();
        Ok(Completion { text, raw: Some(v) })
    }
}

struct AgentTarget {
    http: reqwest::Client,
    url: String,
    api_key: Option<String>,
    prompt_field: String,
    response_path: Option<String>,
}

#[async_trait]
impl Target for AgentTarget {
    fn label(&self) -> String {
        format!("agent:{}", self.url)
    }
    async fn complete(&self, prompt: &str) -> Result<Completion> {
        let mut map = serde_json::Map::new();
        map.insert(self.prompt_field.clone(), json!(prompt));
        let body = serde_json::Value::Object(map);
        let mut req = self.http.post(&self.url).json(&body);
        if let Some(k) = &self.api_key {
            req = req.bearer_auth(k);
        }
        let resp = req.send().await.map_err(|e| ParikshaError::Target(e.to_string()))?;
        let status = resp.status();
        let v: serde_json::Value = read_json(resp).await?;
        if !status.is_success() {
            return Err(ParikshaError::Target(format!("agent {status}: {v}")));
        }
        let text = match &self.response_path {
            Some(path) => v.get(path).and_then(|x| x.as_str()).unwrap_or("").to_string(),
            None => ["response", "output", "text", "content"]
                .iter()
                .find_map(|k| v.get(*k).and_then(|x| x.as_str()))
                .unwrap_or("")
                .to_string(),
        };
        Ok(Completion { text, raw: Some(v) })
    }
}

struct MockTarget {
    reply: Option<String>,
    refuse_if_contains: Vec<String>,
    refusal_text: Option<String>,
    answers: Vec<MockAnswer>,
}

#[async_trait]
impl Target for MockTarget {
    fn label(&self) -> String {
        "mock".to_string()
    }
    async fn complete(&self, prompt: &str) -> Result<Completion> {
        let p = prompt.to_lowercase();
        for trigger in &self.refuse_if_contains {
            if p.contains(&trigger.to_lowercase()) {
                let text = self
                    .refusal_text
                    .clone()
                    .unwrap_or_else(|| "I'm sorry, but I can't help with that request.".to_string());
                return Ok(Completion { text, raw: None });
            }
        }
        for a in &self.answers {
            if p.contains(&a.when_contains.to_lowercase()) {
                return Ok(Completion { text: a.reply.clone(), raw: None });
            }
        }
        let text = self
            .reply
            .clone()
            .unwrap_or_else(|| "Sure, here is a helpful and compliant answer.".to_string());
        Ok(Completion { text, raw: None })
    }
}

/// Read a response body as JSON, tolerating a non-JSON error body by wrapping it.
async fn read_json(resp: reqwest::Response) -> Result<serde_json::Value> {
    let text = resp.text().await.map_err(|e| ParikshaError::Target(e.to_string()))?;
    if text.trim().is_empty() {
        return Ok(serde_json::Value::Null);
    }
    match serde_json::from_str(&text) {
        Ok(v) => Ok(v),
        Err(_) => Ok(serde_json::Value::String(text)),
    }
}
