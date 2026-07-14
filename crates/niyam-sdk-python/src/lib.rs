//! Python binding for the unified Niyam SDK. A thin PyO3 wrapper over
//! `niyam-sdk-core`; all governance logic lives in the core crate. The importable
//! module is `niyam`.
//!
//! ```python
//! import niyam
//! gate = niyam.GovernedGate("http://127.0.0.1:9090", "enrollment-token", "billing-agent")
//! d = gate.dispatch(capability_token, "tools.email.send", "mailbox/support")
//! if d.allowed:
//!     send_email()   # decided in-process, recorded in a PQ audit chain, pushed centrally
//! ```

use niyam_sdk_core as core;
use pyo3::exceptions::PyRuntimeError;
use pyo3::prelude::*;

/// Map the SDK core error into a Python `RuntimeError` (orphan rule forbids a
/// blanket `From` for the foreign `PyErr`, so this is a helper).
fn to_py(e: core::SdkError) -> PyErr {
    PyRuntimeError::new_err(e.to_string())
}

/// The outcome of a guarded tool dispatch.
#[pyclass]
struct Decision {
    #[pyo3(get)]
    allowed: bool,
    #[pyo3(get)]
    verdict: String,
    #[pyo3(get)]
    reason: String,
    #[pyo3(get)]
    token_id: String,
    #[pyo3(get)]
    subject: String,
    #[pyo3(get)]
    audit_index: u64,
}

impl From<core::Decision> for Decision {
    fn from(d: core::Decision) -> Self {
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

#[pymethods]
impl Decision {
    fn __repr__(&self) -> String {
        format!(
            "Decision(allowed={}, verdict='{}', token_id='{}', audit_index={})",
            if self.allowed { "True" } else { "False" },
            self.verdict,
            self.token_id,
            self.audit_index
        )
    }
}

/// A parsed, unverified view of a capability token, for display at the edge.
#[pyclass]
struct TokenView {
    #[pyo3(get)]
    token_id: String,
    #[pyo3(get)]
    issuer: String,
    #[pyo3(get)]
    subject: String,
    #[pyo3(get)]
    scopes: Vec<(String, Option<String>)>,
    #[pyo3(get)]
    not_before: String,
    #[pyo3(get)]
    expires_at: String,
    #[pyo3(get)]
    layers: usize,
}

impl From<core::TokenView> for TokenView {
    fn from(v: core::TokenView) -> Self {
        Self {
            token_id: v.token_id,
            issuer: v.issuer,
            subject: v.subject,
            scopes: v.scopes,
            not_before: v.not_before,
            expires_at: v.expires_at,
            layers: v.layers,
        }
    }
}

/// Parse and summarize a capability token without verifying it.
#[pyfunction]
fn inspect_token(token_json: &str) -> PyResult<TokenView> {
    Ok(core::inspect_token(token_json).map_err(to_py)?.into())
}

/// A pointer to a governed Niyam gateway; configure your model client with it so
/// model calls, content safety and budgets are enforced centrally.
#[pyclass]
struct Gateway {
    inner: core::Gateway,
}

#[pymethods]
impl Gateway {
    #[new]
    fn new(base_url: &str, client_key: &str) -> Self {
        Self { inner: core::Gateway::new(base_url, client_key) }
    }

    #[getter]
    fn base_url(&self) -> String {
        self.inner.base_url().to_string()
    }

    /// The base URL to set on an OpenAI-compatible client.
    fn openai_base_url(&self) -> String {
        self.inner.openai_base_url()
    }

    /// The `Authorization` header value carrying the governed client key.
    fn authorization(&self) -> String {
        self.inner.authorization()
    }

    /// Headers (name, value) to attach to every governed model request.
    fn headers(&self) -> Vec<(String, String)> {
        self.inner.headers()
    }
}

/// The embedded governed gate: wrap `dispatch` around your tool-dispatch layer once.
#[pyclass]
struct GovernedGate {
    inner: core::GovernedGate,
}

#[pymethods]
impl GovernedGate {
    /// Enroll to the control plane and build the in-process gate. Blocks until
    /// policy, issuer and revocations are pulled.
    #[new]
    #[pyo3(signature = (server, enrollment_token, node_name, hybrid=true, keypair_path=None, sync_interval_seconds=30))]
    fn new(
        py: Python<'_>,
        server: String,
        enrollment_token: String,
        node_name: String,
        hybrid: bool,
        keypair_path: Option<String>,
        sync_interval_seconds: u64,
    ) -> PyResult<Self> {
        let cfg = core::EnrollConfig {
            server,
            enrollment_token,
            node_name,
            hybrid,
            keypair_path,
            sync_interval_seconds,
        };
        let inner = py.detach(|| core::GovernedGate::enroll(cfg)).map_err(to_py)?;
        Ok(Self { inner })
    }

    /// Guard one tool call. Returns a `Decision`; the call may proceed only if
    /// `decision.allowed`.
    #[pyo3(signature = (token, action, resource=None))]
    fn dispatch(
        &self,
        py: Python<'_>,
        token: String,
        action: String,
        resource: Option<String>,
    ) -> PyResult<Decision> {
        let d = py
            .detach(|| self.inner.dispatch(&token, &action, resource.as_deref()))
            .map_err(to_py)?;
        Ok(d.into())
    }

    /// Pull the latest policy + revocations now; returns whether the gate updated.
    fn refresh(&self, py: Python<'_>) -> PyResult<bool> {
        py.detach(|| self.inner.refresh()).map_err(to_py)
    }

    /// Push the current signed audit chain to the control plane now.
    fn flush_audit(&self, py: Python<'_>) -> PyResult<()> {
        py.detach(|| self.inner.flush_audit()).map_err(to_py)
    }

    /// Verify the SDK's own audit chain locally.
    fn verify_audit(&self) -> bool {
        self.inner.verify_audit()
    }

    /// The audit chain as JSONL (one signed entry per line).
    fn export_audit_jsonl(&self) -> PyResult<String> {
        self.inner.export_audit_jsonl().map_err(to_py)
    }

    /// Number of recorded decisions.
    fn audit_len(&self) -> u64 {
        self.inner.audit_len()
    }

    #[getter]
    fn node_id(&self) -> String {
        self.inner.node_id().to_string()
    }

    #[getter]
    fn issuer_did(&self) -> String {
        self.inner.issuer_did().to_string()
    }

    #[getter]
    fn server(&self) -> String {
        self.inner.server().to_string()
    }

    #[getter]
    fn policy_version(&self) -> String {
        self.inner.policy_version()
    }
}

#[pymodule]
fn niyam(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<GovernedGate>()?;
    m.add_class::<Decision>()?;
    m.add_class::<Gateway>()?;
    m.add_class::<TokenView>()?;
    m.add_function(wrap_pyfunction!(inspect_token, m)?)?;
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    Ok(())
}
