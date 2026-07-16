//! The Niyam metrics surface (P20, ADR-027).
//!
//! One Prometheus registry, a cheaply-cloneable `Metrics` handle (every prometheus
//! metric is Arc-backed, so a clone shares the same counter), and a `/metrics`
//! endpoint served on its OWN bind - never the AI-traffic or admin port. Metrics are
//! ALWAYS instrumented at Niyam's decision points; `[metrics].enabled` only controls
//! whether they are exposed for scraping. Turning metrics on changes exposure, never
//! behaviour.
//!
//! The governance-critical signals are first-class so an operator can alert directly:
//! `niyam_center_verify_failed_total`, `niyam_node_last_seen_timestamp_seconds`,
//! `niyam_safety_fail_closed_total`, `niyam_store_write_errors_total`,
//! `niyam_capability_rejected_total`.

use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use prometheus::{
    Encoder, IntCounter, IntCounterVec, IntGauge, IntGaugeVec, Opts, Registry, TextEncoder,
};

/// A handle to every Niyam metric plus the registry to render them. Clone freely:
/// clones share the same underlying counters (prometheus metrics are Arc-backed).
#[derive(Clone)]
pub struct Metrics {
    registry: Registry,

    // ── control plane ────────────────────────────────────────────────────────
    /// Nodes that completed enrollment.
    pub enroll_total: IntCounter,
    /// Node policy pulls served.
    pub policy_pulls_total: IntCounter,
    /// Individual audit records ingested from node pushes (not push requests).
    pub audit_records_ingested_total: IntCounter,
    /// Pushed segments that passed independent center-verification.
    pub center_verify_pass_total: IntCounter,
    /// Pushed segments that FAILED independent center-verification (tamper or a
    /// broken node). Governance-critical: alert on any increase.
    pub center_verify_failed_total: IntCounter,
    /// Control-store write failures (disk/Postgres errors). Governance-critical.
    pub store_write_errors_total: IntCounter,
    /// Registered nodes right now.
    pub nodes_total: IntGauge,
    /// Per-node unix timestamp of the last audit push. Alert "node dark" with
    /// `time() - niyam_node_last_seen_timestamp_seconds > threshold`.
    pub node_last_seen_timestamp: IntGaugeVec,

    // ── data plane ───────────────────────────────────────────────────────────
    /// Governed requests seen at the gateway edge, labelled by HTTP status code
    /// (rps is the rate; 503s are the shed count).
    pub gateway_requests_total: IntCounterVec,
    /// Capability-bound requests that passed the gate.
    pub capability_accepted_total: IntCounter,
    /// Capability-bound requests rejected, labelled by reason. Governance-critical:
    /// a spike is an attack or a misconfiguration.
    pub capability_rejected_total: IntCounterVec,
    /// Safety checks that allowed, by stage (`prompt`/`pii`/`output`).
    pub safety_allowed_total: IntCounterVec,
    /// Safety checks that blocked, by stage (includes detections AND fail-closed).
    pub safety_blocked_total: IntCounterVec,
    /// Safety blocks that happened because the backend was UNAVAILABLE and fail_closed
    /// is set (a call was blocked because safety was down). Governance-critical.
    pub safety_fail_closed_total: IntCounter,
    /// Audit push attempts from this node to the control plane.
    pub audit_push_total: IntCounter,
    /// Audit pushes that errored (control plane unreachable, rejected, etc.).
    pub audit_push_errors_total: IntCounter,
}

/// Build a counter, register it, return the handle.
fn counter(reg: &Registry, name: &str, help: &str) -> IntCounter {
    let c = IntCounter::with_opts(Opts::new(name, help)).expect("counter opts");
    reg.register(Box::new(c.clone())).expect("register counter");
    c
}
fn counter_vec(reg: &Registry, name: &str, help: &str, labels: &[&str]) -> IntCounterVec {
    let c = IntCounterVec::new(Opts::new(name, help), labels).expect("counter_vec opts");
    reg.register(Box::new(c.clone())).expect("register counter_vec");
    c
}
fn gauge(reg: &Registry, name: &str, help: &str) -> IntGauge {
    let g = IntGauge::with_opts(Opts::new(name, help)).expect("gauge opts");
    reg.register(Box::new(g.clone())).expect("register gauge");
    g
}
fn gauge_vec(reg: &Registry, name: &str, help: &str, labels: &[&str]) -> IntGaugeVec {
    let g = IntGaugeVec::new(Opts::new(name, help), labels).expect("gauge_vec opts");
    reg.register(Box::new(g.clone())).expect("register gauge_vec");
    g
}

impl Metrics {
    /// Build the registry and every metric. Cheap; call once per process.
    pub fn new() -> Self {
        let registry = Registry::new();
        Metrics {
            enroll_total: counter(&registry, "niyam_enroll_total", "Nodes enrolled to the control plane."),
            policy_pulls_total: counter(&registry, "niyam_policy_pulls_total", "Node policy pulls served."),
            audit_records_ingested_total: counter(
                &registry,
                "niyam_audit_records_ingested_total",
                "Individual audit records ingested from node pushes.",
            ),
            center_verify_pass_total: counter(
                &registry,
                "niyam_center_verify_pass_total",
                "Pushed audit segments that passed independent center-verification.",
            ),
            center_verify_failed_total: counter(
                &registry,
                "niyam_center_verify_failed_total",
                "Pushed audit segments that FAILED independent center-verification (tamper or broken node).",
            ),
            store_write_errors_total: counter(
                &registry,
                "niyam_store_write_errors_total",
                "Control-store write failures.",
            ),
            nodes_total: gauge(&registry, "niyam_nodes_total", "Registered nodes."),
            node_last_seen_timestamp: gauge_vec(
                &registry,
                "niyam_node_last_seen_timestamp_seconds",
                "Unix timestamp of a node's last audit push. Alert on time() - this > threshold.",
                &["node_id", "name"],
            ),
            gateway_requests_total: counter_vec(
                &registry,
                "niyam_gateway_requests_total",
                "Governed requests at the gateway edge, by HTTP status code.",
                &["code"],
            ),
            capability_accepted_total: counter(
                &registry,
                "niyam_capability_accepted_total",
                "Capability-bound requests that passed the gate.",
            ),
            capability_rejected_total: counter_vec(
                &registry,
                "niyam_capability_rejected_total",
                "Capability-bound requests rejected, by reason.",
                &["reason"],
            ),
            safety_allowed_total: counter_vec(
                &registry,
                "niyam_safety_allowed_total",
                "Safety checks that allowed, by stage.",
                &["stage"],
            ),
            safety_blocked_total: counter_vec(
                &registry,
                "niyam_safety_blocked_total",
                "Safety checks that blocked, by stage (detections and fail-closed).",
                &["stage"],
            ),
            safety_fail_closed_total: counter(
                &registry,
                "niyam_safety_fail_closed_total",
                "Safety blocks caused by an unavailable backend with fail_closed set.",
            ),
            audit_push_total: counter(&registry, "niyam_audit_push_total", "Audit push attempts to the control plane."),
            audit_push_errors_total: counter(
                &registry,
                "niyam_audit_push_errors_total",
                "Audit pushes that errored.",
            ),
            registry,
        }
    }

    /// Render the current metrics in Prometheus text format: `(content_type, body)`.
    pub fn render(&self) -> anyhow::Result<(String, Vec<u8>)> {
        let encoder = TextEncoder::new();
        let mut buf = Vec::new();
        encoder.encode(&self.registry.gather(), &mut buf)?;
        Ok((encoder.format_type().to_string(), buf))
    }
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

/// Serve `GET /metrics` on `bind` until shutdown. Spawn this only when
/// `[metrics].enabled` is set; instrumentation runs regardless.
pub async fn serve(bind: String, metrics: Metrics) -> anyhow::Result<()> {
    let app = Router::new().route("/metrics", get(handler)).with_state(metrics);
    let listener = tokio::net::TcpListener::bind(&bind)
        .await
        .map_err(|e| anyhow::anyhow!("binding metrics endpoint {bind}: {e}"))?;
    tracing::info!(bind = %bind, "niyam metrics endpoint listening");
    axum::serve(listener, app).await.map_err(|e| anyhow::anyhow!("serving metrics: {e}"))?;
    Ok(())
}

async fn handler(State(m): State<Metrics>) -> Response {
    match m.render() {
        Ok((content_type, body)) => ([(header::CONTENT_TYPE, content_type)], body).into_response(),
        Err(e) => {
            tracing::error!(error = %e, "rendering metrics failed");
            (StatusCode::INTERNAL_SERVER_ERROR, "metrics render error").into_response()
        }
    }
}
