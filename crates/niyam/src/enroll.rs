//! Data-plane side of enrollment: register with the control plane, pull policy
//! and keys, install keys into the local Marg storage, and push audit. A node
//! pulls policy from the control plane and cannot override it locally.

use std::sync::Arc;

use marg_core::budget::BudgetSpec;
use marg_core::key::NewKey;
use marg_storage::postgres::PostgresStorage;
use marg_storage::sqlite::SqliteStorage;
use marg_storage::Storage;

use crate::config::{ControlPlaneClientConfig, ResolvedMargStore};
use crate::protocol::*;

/// Open (and migrate) the node's Marg store on the configured backend, returning a
/// shared handle reused for every key sync and budget apply. Opening once, not per
/// refresh, matters for Postgres (one connection pool, not a new one each interval).
/// This MUST be the same store the gateway uses, so keys and budgets Niyam installs
/// here are the ones the gateway reads (P14 Postgres support).
pub async fn open_marg_store(store: &ResolvedMargStore) -> anyhow::Result<Arc<dyn Storage>> {
    match store {
        ResolvedMargStore::Sqlite { path } => {
            let s = SqliteStorage::open(path)
                .await
                .map_err(|e| anyhow::anyhow!("opening Marg SQLite store {path}: {e}"))?;
            s.migrate().await.map_err(|e| anyhow::anyhow!("migrating Marg SQLite store: {e}"))?;
            Ok(Arc::new(s))
        }
        ResolvedMargStore::Postgres { url, max_connections, min_connections } => {
            let s = PostgresStorage::connect(url, *max_connections, *min_connections)
                .await
                .map_err(|e| anyhow::anyhow!("connecting to Marg Postgres store: {e}"))?;
            s.migrate().await.map_err(|e| anyhow::anyhow!("migrating Marg Postgres store: {e}"))?;
            tracing::info!(max = *max_connections, "connected to Marg Postgres store");
            Ok(Arc::new(s))
        }
    }
}

/// An enrolled node's client for talking to the control plane.
#[derive(Clone)]
pub struct ControlPlaneClient {
    http: reqwest::Client,
    server: String,
    node_token: String,
}

impl ControlPlaneClient {
    pub async fn enroll(
        cfg: &ControlPlaneClientConfig,
        public_bundle: String,
        hybrid: bool,
    ) -> anyhow::Result<Self> {
        let http = reqwest::Client::new();
        let server = cfg.server.trim_end_matches('/').to_string();
        let resp: EnrollResponse = http
            .post(format!("{server}/v1/enroll"))
            .bearer_auth(&cfg.enrollment_token)
            .json(&EnrollRequest {
                name: cfg.node_name.clone(),
                public_bundle,
                hybrid,
                protocol_version: crate::protocol::PROTOCOL_VERSION,
            })
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        // Symmetric compatibility gate (ADR-028): refuse to proceed against a centre
        // whose protocol is outside this node's supported window, rather than mis-govern.
        if !crate::protocol::protocol_compatible(resp.protocol_version) {
            anyhow::bail!(
                "control plane protocol version {} is outside this node's supported range \
                 [{}, {}]; upgrade the node or the control plane (see docs/UPGRADE.md)",
                resp.protocol_version,
                crate::protocol::MIN_SUPPORTED_PROTOCOL,
                crate::protocol::PROTOCOL_VERSION
            );
        }
        tracing::info!(
            node_id = %resp.node_id,
            protocol = resp.protocol_version,
            "enrolled to control plane"
        );
        Ok(Self { http, server, node_token: resp.node_token })
    }

    pub async fn pull_policy(&self) -> anyhow::Result<PolicyResponse> {
        let resp = self
            .http
            .get(format!("{}/v1/policy", self.server))
            .bearer_auth(&self.node_token)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        Ok(resp)
    }

    /// Pull the central Marg config (budgets + sanctioned routes) the control
    /// plane compiled from the one Lipi source, so the centre owns it rather than
    /// the node's local file (P12).
    pub async fn pull_marg_config(&self) -> anyhow::Result<MargConfigResponse> {
        let resp = self
            .http
            .get(format!("{}/v1/marg-config", self.server))
            .bearer_auth(&self.node_token)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        Ok(resp)
    }

    pub async fn pull_keys(&self) -> anyhow::Result<Vec<KeyRecord>> {
        let resp: KeysResponse = self
            .http
            .get(format!("{}/v1/keys", self.server))
            .bearer_auth(&self.node_token)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        Ok(resp.keys)
    }

    /// Pull the capability-token issuer identity (did + public bundle) so the node
    /// can verify presented Mudra tokens without resolving the issuer DID (P11).
    pub async fn pull_issuer(&self) -> anyhow::Result<(String, kavach_pq::PublicKeyBundle)> {
        let ir: IssuerResponse = self
            .http
            .get(format!("{}/v1/issuer", self.server))
            .bearer_auth(&self.node_token)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let bundle = serde_json::from_value(ir.bundle)
            .map_err(|e| anyhow::anyhow!("parsing issuer bundle: {e}"))?;
        Ok((ir.issuer_did, bundle))
    }

    /// Pull the current set of revoked capability-token ids so the gateway refuses
    /// revoked tokens within the refresh interval (P11).
    pub async fn pull_revocations(&self) -> anyhow::Result<Vec<String>> {
        let r: RevocationsResponse = self
            .http
            .get(format!("{}/v1/revocations", self.server))
            .bearer_auth(&self.node_token)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        Ok(r.revoked)
    }

    /// Push an audit segment (P13). Returns the centre's response so the caller can
    /// advance its cursor or resync from genesis.
    pub async fn push_audit(&self, req: &AuditPushRequest) -> anyhow::Result<AuditPushResponse> {
        let resp = self
            .http
            .post(format!("{}/v1/audit", self.server))
            .bearer_auth(&self.node_token)
            .json(req)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        Ok(resp)
    }
}

/// Sync control-plane-issued keys into the node's Marg storage, using only
/// marg-storage/marg-core public APIs (no raw SQL), so it works on any backend
/// (SQLite or Postgres). Installs new active keys and applies revocations (a revoked
/// key is marked revoked in the Marg store, so Marg rejects it at the gateway).
/// Idempotent; safe to call every refresh interval. Returns `(installed, revoked)`.
pub async fn sync_keys(store: &dyn Storage, keys: &[KeyRecord]) -> anyhow::Result<(usize, usize)> {
    let mut installed = 0usize;
    let mut revoked = 0usize;
    for k in keys {
        // A centrally-revoked key: mark it revoked in the Marg store if it is present.
        if k.revoked {
            let present = store
                .get_key_by_id(&k.id)
                .await
                .map_err(|e| anyhow::anyhow!("get_key_by_id: {e}"))?;
            if present.is_some() {
                store
                    .revoke_key(&k.id)
                    .await
                    .map_err(|e| anyhow::anyhow!("revoke_key: {e}"))?;
                revoked += 1;
            }
            continue;
        }
        let existing = store
            .get_key_by_hash(&k.token_hash)
            .await
            .map_err(|e| anyhow::anyhow!("get_key_by_hash: {e}"))?;
        if existing.is_some() {
            continue;
        }
        let new = NewKey {
            id: k.id.clone(),
            token_hash: k.token_hash.clone(),
            token_prefix: k.token_prefix.clone(),
            principal_id: k.principal_id.clone(),
            principal_kind: parse_kind(&k.principal_kind),
            team: k.team.clone(),
            created_at: chrono::Utc::now(),
        };
        store
            .create_key(new)
            .await
            .map_err(|e| anyhow::anyhow!("create_key: {e}"))?;
        let budget = match (k.daily_usd, k.rpm) {
            (Some(daily_usd), Some(rpm)) => BudgetSpec { key_id: k.id.clone(), daily_usd, rpm },
            _ => BudgetSpec::unlimited(k.id.clone()),
        };
        store
            .upsert_budget(budget)
            .await
            .map_err(|e| anyhow::anyhow!("upsert_budget: {e}"))?;
        installed += 1;
    }
    Ok((installed, revoked))
}

/// Apply the central Marg config (P12) to the node's Marg store: for every
/// per-principal budget in the Lipi Marg blocks, set that budget on each active
/// key belonging to that principal. Runs after [`sync_keys`], so the central
/// per-principal budget is authoritative over the per-key budget minted with the
/// key. Returns the number of key budgets set.
///
/// Note on semantics: Marg budgets are per key (there is no per-principal bucket
/// primitive), so a per-principal budget is enforced as a ceiling on every one of
/// that principal's keys, not as a single shared cross-key bucket. A dimension the
/// central budget leaves unset (`daily_usd` or `rpm`) stays unlimited for that key.
pub async fn apply_marg_config(
    store: &dyn Storage,
    keys: &[KeyRecord],
    marg_toml: &str,
) -> anyhow::Result<usize> {
    let blocks: lipi::MargBlocks = toml::from_str(marg_toml)
        .map_err(|e| anyhow::anyhow!("parsing central Marg config: {e}"))?;
    if blocks.budget.is_empty() {
        return Ok(0);
    }
    // principal -> (daily_usd, rpm). A later block for the same principal wins.
    let mut by_principal: std::collections::HashMap<&str, (Option<f64>, Option<u32>)> =
        std::collections::HashMap::new();
    for b in &blocks.budget {
        by_principal.insert(b.principal.as_str(), (b.daily_usd, b.rpm));
    }

    let mut applied = 0usize;
    for k in keys {
        if k.revoked {
            continue;
        }
        let Some((daily_usd, rpm)) = by_principal.get(k.principal_id.as_str()) else {
            continue;
        };
        // Start from an unlimited budget and override only the dimensions the
        // central config specifies, so an unset dimension stays unlimited.
        let mut spec = BudgetSpec::unlimited(k.id.clone());
        if let Some(d) = daily_usd {
            spec.daily_usd = *d;
        }
        if let Some(r) = rpm {
            spec.rpm = *r;
        }
        store
            .upsert_budget(spec)
            .await
            .map_err(|e| anyhow::anyhow!("upsert_budget for key {}: {e}", k.id))?;
        applied += 1;
    }
    Ok(applied)
}

fn parse_kind(s: &str) -> marg_core::principal::PrincipalKind {
    serde_json::from_value(serde_json::Value::String(s.to_string())).unwrap_or_else(|_| {
        serde_json::from_value(serde_json::Value::String("user".to_string()))
            .expect("default principal kind 'user' must deserialize")
    })
}
