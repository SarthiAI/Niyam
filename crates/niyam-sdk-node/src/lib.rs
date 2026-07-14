//! Node.js binding for the unified Niyam SDK. A thin napi-rs wrapper over
//! `niyam-sdk-core`; all governance logic lives in the core crate. The package is
//! `@niyam/sdk`.
//!
//! ```js
//! const { GovernedGate } = require('@niyam/sdk')
//! const gate = GovernedGate.enroll('http://127.0.0.1:9090', 'enrollment-token', 'billing-agent')
//! const d = gate.dispatch(capabilityToken, 'tools.email.send', 'mailbox/support')
//! if (d.allowed) sendEmail()  // decided in-process, recorded in a PQ audit chain, pushed centrally
//! ```

use std::collections::HashMap;

use napi::bindgen_prelude::*;
use napi_derive::napi;
use niyam_sdk_core as core;

/// Map the SDK core error into a Node error.
fn to_napi(e: core::SdkError) -> napi::Error {
    napi::Error::from_reason(e.to_string())
}

/// The outcome of a guarded tool dispatch. Field names surface to JS as camelCase
/// (`tokenId`, `auditIndex`).
#[napi(object)]
pub struct Decision {
    pub allowed: bool,
    pub verdict: String,
    pub reason: String,
    pub token_id: String,
    pub subject: String,
    pub audit_index: f64,
}

impl From<core::Decision> for Decision {
    fn from(d: core::Decision) -> Self {
        Self {
            allowed: d.allowed,
            verdict: d.verdict,
            reason: d.reason,
            token_id: d.token_id,
            subject: d.subject,
            audit_index: d.audit_index as f64,
        }
    }
}

/// A single granted capability scope.
#[napi(object)]
pub struct Scope {
    pub action: String,
    pub resource: Option<String>,
}

/// A parsed, unverified view of a capability token.
#[napi(object)]
pub struct TokenView {
    pub token_id: String,
    pub issuer: String,
    pub subject: String,
    pub scopes: Vec<Scope>,
    pub not_before: String,
    pub expires_at: String,
    pub layers: u32,
}

/// Parse and summarize a capability token without verifying it.
#[napi]
pub fn inspect_token(token_json: String) -> Result<TokenView> {
    let v = core::inspect_token(&token_json).map_err(to_napi)?;
    Ok(TokenView {
        token_id: v.token_id,
        issuer: v.issuer,
        subject: v.subject,
        scopes: v
            .scopes
            .into_iter()
            .map(|(action, resource)| Scope { action, resource })
            .collect(),
        not_before: v.not_before,
        expires_at: v.expires_at,
        layers: v.layers as u32,
    })
}

/// A pointer to a governed Niyam gateway; configure your model client with it so
/// model calls, content safety and budgets are enforced centrally.
#[napi]
pub struct Gateway {
    inner: core::Gateway,
}

#[napi]
impl Gateway {
    #[napi(constructor)]
    pub fn new(base_url: String, client_key: String) -> Self {
        Self { inner: core::Gateway::new(base_url, client_key) }
    }

    #[napi(getter)]
    pub fn base_url(&self) -> String {
        self.inner.base_url().to_string()
    }

    /// The base URL to set on an OpenAI-compatible client.
    #[napi]
    pub fn openai_base_url(&self) -> String {
        self.inner.openai_base_url()
    }

    /// The `Authorization` header value carrying the governed client key.
    #[napi]
    pub fn authorization(&self) -> String {
        self.inner.authorization()
    }

    /// Headers to attach to every governed model request, as a plain object.
    #[napi]
    pub fn headers(&self) -> HashMap<String, String> {
        self.inner.headers().into_iter().collect()
    }
}

/// The embedded governed gate: wrap `dispatch` around your tool-dispatch layer once.
#[napi]
pub struct GovernedGate {
    inner: core::GovernedGate,
}

#[napi]
impl GovernedGate {
    /// Enroll to the control plane and build the in-process gate. Blocks until
    /// policy, issuer and revocations are pulled.
    #[napi(factory)]
    pub fn enroll(
        server: String,
        enrollment_token: String,
        node_name: String,
        hybrid: Option<bool>,
        keypair_path: Option<String>,
        sync_interval_seconds: Option<u32>,
    ) -> Result<Self> {
        let cfg = core::EnrollConfig {
            server,
            enrollment_token,
            node_name,
            hybrid: hybrid.unwrap_or(true),
            keypair_path,
            sync_interval_seconds: sync_interval_seconds.map(u64::from).unwrap_or(30),
        };
        let inner = core::GovernedGate::enroll(cfg).map_err(to_napi)?;
        Ok(Self { inner })
    }

    /// Guard one tool call. Returns a `Decision`; the call may proceed only if
    /// `decision.allowed`.
    #[napi]
    pub fn dispatch(
        &self,
        token: String,
        action: String,
        resource: Option<String>,
    ) -> Result<Decision> {
        let d = self
            .inner
            .dispatch(&token, &action, resource.as_deref())
            .map_err(to_napi)?;
        Ok(d.into())
    }

    /// Pull the latest policy + revocations now; returns whether the gate updated.
    #[napi]
    pub fn refresh(&self) -> Result<bool> {
        self.inner.refresh().map_err(to_napi)
    }

    /// Push the current signed audit chain to the control plane now.
    #[napi]
    pub fn flush_audit(&self) -> Result<()> {
        self.inner.flush_audit().map_err(to_napi)
    }

    /// Verify the SDK's own audit chain locally.
    #[napi]
    pub fn verify_audit(&self) -> bool {
        self.inner.verify_audit()
    }

    /// The audit chain as JSONL (one signed entry per line).
    #[napi]
    pub fn export_audit_jsonl(&self) -> Result<String> {
        self.inner.export_audit_jsonl().map_err(to_napi)
    }

    /// Number of recorded decisions.
    #[napi]
    pub fn audit_len(&self) -> f64 {
        self.inner.audit_len() as f64
    }

    #[napi(getter)]
    pub fn node_id(&self) -> String {
        self.inner.node_id().to_string()
    }

    #[napi(getter)]
    pub fn issuer_did(&self) -> String {
        self.inner.issuer_did().to_string()
    }

    #[napi(getter)]
    pub fn server(&self) -> String {
        self.inner.server().to_string()
    }

    #[napi(getter)]
    pub fn policy_version(&self) -> String {
        self.inner.policy_version()
    }
}
