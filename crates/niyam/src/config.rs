//! Niyam runtime configuration.
//!
//! One `niyam.toml` selects the mode and configures the planes. `data-plane` runs
//! the gateway/safety/gate node; `control-plane` runs the central brain (P02).

use std::path::Path;

use serde::Deserialize;

fn default_mode() -> String {
    "data-plane".to_string()
}
fn default_bind() -> String {
    "0.0.0.0:8080".to_string()
}
fn default_control_bind() -> String {
    "127.0.0.1:9090".to_string()
}
fn default_safety_server_bind() -> String {
    "0.0.0.0:8443".to_string()
}
fn default_metrics_bind() -> String {
    "127.0.0.1:9091".to_string()
}
fn default_true() -> bool {
    true
}
fn default_injection_threshold() -> f32 {
    0.5
}
fn default_connect_timeout() -> u64 {
    2
}
fn default_request_timeout() -> u64 {
    10
}
fn default_audit_export() -> String {
    "audit/niyam-chain.jsonl".to_string()
}
fn default_store_path() -> String {
    "control-state.db".to_string()
}
fn default_store_backend() -> String {
    "sqlite".to_string()
}
fn default_push_interval() -> u64 {
    30
}

/// A deployment profile: a known-good composition of planes for one role. Profiles
/// are selections over the ONE binary, never cut-down builds (ADR-004, ADR-015).
/// `gate` is not a binary profile - it is the embedded `niyam-sdk` (Python/Node).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    /// The central brain: policy, keys, issuer, audit aggregation, embedded console.
    Control,
    /// LLM traffic gateway (Marg) + Kavach gate (enforce) + PQ audit. No data safety.
    Gateway,
    /// Gateway + Drishti content safety (the data boundary). All-on enforcement.
    Safety,
    /// Everything Safety has, plus the Marg admin router mounted for full local ops.
    Full,
    /// A shared content-safety service: runs the SAME embedded Drishti engine but
    /// serves it over HTTP (`mode = "safety-server"`), so many CPU gateways in
    /// `[safety] mode = "remote"` offload safety to one box (ideally a GPU). No
    /// external server, no third-party image - just `niyam` on both ends.
    SafetyServer,
}

impl Profile {
    pub fn parse(s: &str) -> anyhow::Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "control" | "control-plane" => Ok(Self::Control),
            "gateway" => Ok(Self::Gateway),
            "safety" => Ok(Self::Safety),
            "full" => Ok(Self::Full),
            "safety-server" | "safety_server" => Ok(Self::SafetyServer),
            "gate" => anyhow::bail!(
                "the 'gate' profile is the embedded niyam-sdk (Python: `pip install niyam-sdk`, Node: `niyam-sdk`), not a binary run"
            ),
            other => anyhow::bail!(
                "unknown profile '{other}' (expected: control, gateway, safety, full, safety-server; gate = the SDK)"
            ),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Control => "control",
            Self::Gateway => "gateway",
            Self::Safety => "safety",
            Self::Full => "full",
            Self::SafetyServer => "safety-server",
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct NiyamConfig {
    #[serde(default = "default_mode")]
    pub mode: String,
    /// Optional declared profile (`profile = "gateway"`). A `--profile` flag overrides it.
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub gateway: Option<GatewayConfig>,
    #[serde(default)]
    pub safety: SafetyConfig,
    #[serde(default)]
    pub audit: AuditConfig,
    /// Present on a data-plane node that enrolls to a control plane.
    #[serde(default)]
    pub control_plane: Option<ControlPlaneClientConfig>,
    /// Present when mode = "control-plane".
    #[serde(default)]
    pub control: Option<ControlConfig>,
    /// Present when mode = "safety-server": Niyam runs as a shared safety service.
    #[serde(default)]
    pub safety_server: Option<SafetyServerConfig>,
    /// The ONE Postgres this Niyam shares (ADR-025). Configure it once; every
    /// component that needs Postgres (the control store, the node Marg store, ...)
    /// draws from here. Never a per-component Postgres.
    #[serde(default)]
    pub postgres: Option<PostgresConfig>,
    /// Prometheus metrics surface (P20, ADR-027). Off by default; when enabled it
    /// serves `GET /metrics` on its OWN bind, separate from the governed-traffic and
    /// admin ports. Honoured by both control-plane and data-plane modes.
    #[serde(default)]
    pub metrics: MetricsConfig,
}

/// The optional metrics endpoint (P20, ADR-027). Metrics are always instrumented in
/// memory; this only controls whether they are exposed for scraping, and on which
/// bind. The bind is deliberately separate from the AI-traffic and admin ports.
#[derive(Debug, Deserialize, Clone)]
pub struct MetricsConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_metrics_bind")]
    pub bind: String,
}
impl Default for MetricsConfig {
    fn default() -> Self {
        Self { enabled: false, bind: default_metrics_bind() }
    }
}

/// The single shared Postgres (ADR-025). Set once at the top level; components pick
/// the `postgres` backend and use this connection, never their own.
#[derive(Debug, Deserialize, Clone)]
pub struct PostgresConfig {
    /// Connection DSN. `env:VAR` reads it from the environment so no secret sits in
    /// the config file (e.g. `env:NIYAM_POSTGRES_URL`).
    pub url: String,
    #[serde(default = "default_pg_max")]
    pub max_connections: u32,
    #[serde(default = "default_pg_min")]
    pub min_connections: u32,
}
impl PostgresConfig {
    pub fn resolved_url(&self) -> anyhow::Result<String> {
        expand_env(&self.url)
    }
}

/// The resolved shared Postgres connection.
#[derive(Debug, Clone)]
pub struct ResolvedPostgres {
    pub url: String,
    pub max_connections: u32,
    pub min_connections: u32,
}

/// The resolved control-plane store: SQLite at a path, or the shared Postgres.
#[derive(Debug, Clone)]
pub enum ResolvedControlStore {
    Sqlite { path: String },
    Postgres { url: String, max_connections: u32, min_connections: u32 },
}

impl NiyamConfig {
    /// Resolve the shared Postgres, failing closed if a component asked for the
    /// "postgres" backend but no `[postgres]` block is configured (ADR-025).
    pub fn resolved_postgres(&self) -> anyhow::Result<ResolvedPostgres> {
        let p = self.postgres.as_ref().ok_or_else(|| {
            anyhow::anyhow!(
                "a component is set to the \"postgres\" backend but there is no [postgres] block; \
                 configure Postgres ONCE at the top level and every component shares it (ADR-025)"
            )
        })?;
        Ok(ResolvedPostgres {
            url: p.resolved_url()?,
            max_connections: p.max_connections,
            min_connections: p.min_connections,
        })
    }

    /// Resolve the control-plane store backend (ADR-025). SQLite (default) writes to
    /// a file; Postgres draws from the shared `[postgres]`.
    pub fn resolved_control_store(&self) -> anyhow::Result<ResolvedControlStore> {
        let c = self
            .control
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("mode = \"control-plane\" requires a [control] section"))?;
        match c.store_backend.trim().to_ascii_lowercase().as_str() {
            "sqlite" => Ok(ResolvedControlStore::Sqlite { path: c.store_path.clone() }),
            "postgres" | "postgresql" | "pg" => {
                let pg = self.resolved_postgres()?;
                Ok(ResolvedControlStore::Postgres {
                    url: pg.url,
                    max_connections: pg.max_connections,
                    min_connections: pg.min_connections,
                })
            }
            other => anyhow::bail!(
                "unknown control.store_backend '{other}' (expected \"sqlite\" or \"postgres\")"
            ),
        }
    }
}

/// Niyam-as-a-safety-service (`mode = "safety-server"`). Runs the embedded Drishti
/// engine and serves the same wire contract a remote-mode gateway's client speaks,
/// so a fleet of CPU gateways can offload safety to one box (GPU when built with
/// `--features gpu` + `execution_provider` set in the Drishti config).
#[derive(Debug, Deserialize, Clone)]
pub struct SafetyServerConfig {
    #[serde(default = "default_safety_server_bind")]
    pub bind: String,
    /// Path to the Drishti config TOML naming the models to load (same file a
    /// safety/full gateway uses). Its `execution_provider` picks CPU or GPU.
    pub drishti_config_path: String,
    /// Bearer token every check call must present. `env:VAR` reads it from the
    /// environment. Unset means no auth (dev / behind a trusted mesh only).
    #[serde(default)]
    pub auth_token: Option<String>,
    /// This server's model-set id. When set, a client that pins a different set
    /// gets 409 (which the client turns into a fail-closed `Unavailable`), so a
    /// server on a different model version can never silently change decisions.
    #[serde(default)]
    pub model_set: Option<String>,
}
impl SafetyServerConfig {
    /// Resolve the bearer token, expanding an `env:VAR` reference.
    pub fn resolved_auth_token(&self) -> anyhow::Result<Option<String>> {
        match &self.auth_token {
            Some(raw) => Ok(Some(expand_env(raw)?)),
            None => Ok(None),
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct ServerConfig {
    #[serde(default = "default_bind")]
    pub bind: String,
}
impl Default for ServerConfig {
    fn default() -> Self {
        Self { bind: default_bind() }
    }
}

#[derive(Debug, Deserialize)]
pub struct GatewayConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub marg_config_path: String,
    #[serde(default)]
    pub admin_mount: Option<String>,
}

/// Where the content-safety inference runs. `Embedded` loads the Drishti ONNX
/// models in-process (the shipped default, CPU unless the Drishti config selects
/// a GPU provider). `Remote` calls a shared `drishti-server` over authenticated
/// TLS JSON so the models live on a GPU box or a dedicated safety service. Both
/// enforce the same three decisions; only the location of inference differs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum SafetyMode {
    #[default]
    Embedded,
    Remote,
}

#[derive(Debug, Deserialize)]
pub struct SafetyConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Backend selection. Defaults to `embedded` (today's behaviour).
    #[serde(default)]
    pub mode: SafetyMode,
    /// Embedded mode: path to the Drishti config TOML naming the models to load.
    #[serde(default)]
    pub drishti_config_path: Option<String>,
    #[serde(default = "default_injection_threshold")]
    pub injection_threshold: f32,
    #[serde(default = "default_true")]
    pub redact_pii: bool,

    // ── Remote mode (mode = "remote") ────────────────────────────────────────
    /// Base URL of the `drishti-server`, e.g. `https://drishti.internal:8443`.
    #[serde(default)]
    pub service_url: Option<String>,
    /// Bearer token presented on every check. `env:VAR` reads it from the
    /// environment so a secret never sits in the config file.
    #[serde(default)]
    pub auth_token: Option<String>,
    /// The model-set id this node pins. When set, the server returns 409 (a
    /// fail-closed `Unavailable`) if it serves a different set, so a server on a
    /// different model version cannot silently change decisions.
    #[serde(default)]
    pub model_set: Option<String>,
    /// Fail CLOSED (block, 422) when the remote safety backend is unreachable,
    /// times out, answers non-2xx, or serves the wrong model set. Default true:
    /// an ungoverned call never passes because safety was unavailable. Set false
    /// only to deliberately fail open (traffic continues on a safety outage).
    #[serde(default = "default_true")]
    pub fail_closed: bool,
    /// TCP connect timeout to the safety service, seconds. Default 2.
    #[serde(default = "default_connect_timeout")]
    pub connect_timeout_secs: u64,
    /// Total per-request timeout to the safety service, seconds. Default 10.
    #[serde(default = "default_request_timeout")]
    pub request_timeout_secs: u64,
    /// Path to a PEM CA certificate to trust, for a service presenting a private
    /// or self-signed certificate inside the tenant. Unset uses the system roots.
    #[serde(default)]
    pub tls_ca_pem_path: Option<String>,
    /// Accept any server certificate. In-tenant convenience for self-signed
    /// setups only; prefer `tls_ca_pem_path` in production.
    #[serde(default)]
    pub danger_accept_invalid_certs: bool,
}
impl Default for SafetyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: SafetyMode::Embedded,
            drishti_config_path: None,
            injection_threshold: default_injection_threshold(),
            redact_pii: true,
            service_url: None,
            auth_token: None,
            model_set: None,
            fail_closed: true,
            connect_timeout_secs: default_connect_timeout(),
            request_timeout_secs: default_request_timeout(),
            tls_ca_pem_path: None,
            danger_accept_invalid_certs: false,
        }
    }
}
impl SafetyConfig {
    /// Resolve the remote bearer token, expanding an `env:VAR` reference.
    pub fn resolved_auth_token(&self) -> anyhow::Result<Option<String>> {
        match &self.auth_token {
            Some(raw) => Ok(Some(expand_env(raw)?)),
            None => Ok(None),
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct AuditConfig {
    #[serde(default = "default_true")]
    pub hybrid: bool,
    #[serde(default = "default_audit_export")]
    pub export_path: String,
    /// Path to the node's persistent audit signing keypair. When set, the key is
    /// loaded (or generated + saved) here, giving the node a stable signing
    /// identity across restarts. Distinct from Marg's `[kavach].keypair_path`
    /// (which is for permits). When unset, the key is ephemeral per run.
    #[serde(default)]
    pub keypair_path: Option<String>,
}
impl Default for AuditConfig {
    fn default() -> Self {
        Self { hybrid: true, export_path: default_audit_export(), keypair_path: None }
    }
}

/// Data-plane -> control-plane enrollment client config.
#[derive(Debug, Deserialize, Clone)]
pub struct ControlPlaneClientConfig {
    /// Base URL of the control plane, e.g. http://127.0.0.1:9090 .
    pub server: String,
    /// Shared bootstrap token the node presents to enroll.
    pub enrollment_token: String,
    /// A human name for this node in the registry.
    pub node_name: String,
    /// Where to write pulled policy. MUST equal marg.toml `[kavach].policy_path`.
    pub policy_write_path: String,
    /// The node's Marg store, where control-plane-minted keys are installed and
    /// central per-principal budgets are applied. It MUST point at the SAME store
    /// the gateway uses (marg.toml `[storage]`), or the gateway will not see the
    /// synced keys. Production nodes should use Postgres, not SQLite (a single-file
    /// SQLite store does not scale and has no shared-access story). See
    /// [`MargStorageConfig`]. Prefer `[control_plane.marg_storage]`; the legacy
    /// `marg_sqlite_path` string is still honored (it means a SQLite store at that path).
    #[serde(default)]
    pub marg_storage: Option<MargStorageConfig>,
    /// Marg store backend (ADR-025): `"sqlite"` (dev; needs `marg_sqlite_path`) or
    /// `"postgres"` (production; draws from the shared `[postgres]`, NOT a per-node
    /// connection). Preferred over `marg_storage`. Defaults to sqlite.
    #[serde(default)]
    pub marg_backend: Option<String>,
    /// Legacy shorthand for a SQLite store at this path. Superseded by `marg_storage`.
    #[serde(default)]
    pub marg_sqlite_path: Option<String>,
    /// Optional path to write the pulled central Marg config (budgets + sanctioned
    /// routes) for transparency/audit. Purely informational: the enforceable parts
    /// are applied to the Marg store (budgets) and the Kavach policy (model gating);
    /// this file is the human-readable record of what the centre distributed (P12).
    #[serde(default)]
    pub marg_config_write_path: Option<String>,
    #[serde(default = "default_push_interval")]
    pub push_interval_seconds: u64,
}

/// How the node opens its Marg store to install central keys and apply budgets. It
/// must match the backend the gateway itself uses (marg.toml `[storage]`).
#[derive(Debug, Deserialize, Clone)]
pub struct MargStorageConfig {
    /// `"postgres"` (production) or `"sqlite"` (dev / single node).
    pub backend: String,
    /// SQLite: the database file path (must equal marg.toml `[storage].path`).
    #[serde(default)]
    pub path: Option<String>,
    // Postgres connection details are NOT here (ADR-025): a `postgres` backend draws
    // from the shared top-level `[postgres]` block, so one Niyam configures Postgres
    // once. Any `url`/pool fields left in an old config are ignored.
}

fn default_pg_max() -> u32 {
    10
}
fn default_pg_min() -> u32 {
    1
}

/// The resolved store the node opens: a validated backend plus its resolved
/// connection (secrets expanded from the environment).
#[derive(Debug, Clone)]
pub enum ResolvedMargStore {
    /// A SQLite database at this file path.
    Sqlite { path: String },
    /// A Postgres database reached by this DSN, with pool bounds.
    Postgres { url: String, max_connections: u32, min_connections: u32 },
}

impl ControlPlaneClientConfig {
    /// Resolve the node's Marg store (ADR-025). The backend comes from `marg_backend`
    /// (preferred), else `marg_storage.backend`, else SQLite. A `postgres` backend
    /// draws from the SHARED `[postgres]` block (`shared_pg`), never a per-node URL,
    /// so one Niyam configures Postgres once. SQLite uses `marg_sqlite_path` (or
    /// `marg_storage.path`). Fails closed on an unknown backend or a missing detail.
    pub fn resolved_marg_store(
        &self,
        shared_pg: Option<&PostgresConfig>,
    ) -> anyhow::Result<ResolvedMargStore> {
        let backend = self
            .marg_backend
            .clone()
            .or_else(|| self.marg_storage.as_ref().map(|s| s.backend.clone()))
            .unwrap_or_else(|| "sqlite".to_string());
        match backend.trim().to_ascii_lowercase().as_str() {
            "postgres" | "postgresql" | "pg" => {
                let pg = shared_pg.ok_or_else(|| {
                    anyhow::anyhow!(
                        "Marg store backend is \"postgres\" but there is no [postgres] block; \
                         configure Postgres ONCE at the top level and every component shares it (ADR-025)"
                    )
                })?;
                Ok(ResolvedMargStore::Postgres {
                    url: pg.resolved_url()?,
                    max_connections: pg.max_connections,
                    min_connections: pg.min_connections,
                })
            }
            "sqlite" => {
                let path = self
                    .marg_storage
                    .as_ref()
                    .and_then(|s| s.path.clone())
                    .or_else(|| self.marg_sqlite_path.clone())
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "a sqlite Marg store needs marg_sqlite_path (or [control_plane.marg_storage].path)"
                        )
                    })?;
                Ok(ResolvedMargStore::Sqlite { path })
            }
            other => anyhow::bail!(
                "unknown Marg store backend '{other}' (expected \"postgres\" or \"sqlite\")"
            ),
        }
    }
}

/// Expand an `env:VAR` value from the environment; otherwise return the string as-is.
fn expand_env(value: &str) -> anyhow::Result<String> {
    match value.strip_prefix("env:") {
        Some(var) => std::env::var(var)
            .map_err(|_| anyhow::anyhow!("environment variable '{var}' (from an env: config value) is not set")),
        None => Ok(value.to_string()),
    }
}

/// Control-plane server config (mode = "control-plane").
#[derive(Debug, Deserialize, Clone)]
pub struct ControlConfig {
    #[serde(default = "default_control_bind")]
    pub bind: String,
    /// Store backend (ADR-025): `"sqlite"` (default, zero-dependency, single box) or
    /// `"postgres"` (concurrent writers, scale; draws from the shared `[postgres]`).
    #[serde(default = "default_store_backend")]
    pub store_backend: String,
    /// SQLite store file (when `store_backend = "sqlite"`).
    #[serde(default = "default_store_path")]
    pub store_path: String,
    /// Admin token for CLI/admin API. If unset, one is generated and printed on boot.
    #[serde(default)]
    pub admin_token: Option<String>,
    /// Bootstrap token nodes present to enroll. Required.
    pub enrollment_token: String,
    /// Path to the control plane's capability-token issuer keypair. Loaded, or
    /// generated and saved here on first run, so the issuer identity that signs
    /// agent capability tokens is stable across restarts (Mudra, P04).
    #[serde(default = "default_issuer_keypair_path")]
    pub issuer_keypair_path: String,
    /// The issuer DID stamped on minted capability tokens.
    #[serde(default = "default_issuer_did")]
    pub issuer_did: String,
    /// Seconds between reconciling the in-memory read cache from the store, for
    /// running MORE THAN ONE control-plane instance on a shared Postgres (HA, ADR-030).
    /// 0 (default) disables it: a single instance is authoritative for its own cache
    /// and needs no reconcile. Set it (e.g. 5-15) on a warm standby / any HA instance
    /// so a write on another instance becomes visible here within the interval.
    #[serde(default)]
    pub cache_refresh_seconds: u64,
}

fn default_issuer_keypair_path() -> String {
    "issuer-keypair.bin".to_string()
}
fn default_issuer_did() -> String {
    "did:web:niyam.control-plane".to_string()
}

impl NiyamConfig {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("reading niyam config {}: {e}", path.display()))?;
        let cfg: NiyamConfig =
            toml::from_str(&text).map_err(|e| anyhow::anyhow!("parsing niyam config: {e}"))?;
        Ok(cfg)
    }

    /// Apply a deployment profile over the loaded config: set the mode and compose the
    /// planes to the profile's known-good shape. The config still supplies the
    /// specifics (binds, tokens, marg/drishti paths, enrollment); the profile owns
    /// only the plane composition, so the same binary serves every profile.
    pub fn apply_profile(&mut self, p: Profile) -> anyhow::Result<()> {
        match p {
            Profile::Control => {
                self.mode = "control-plane".to_string();
                if self.control.is_none() {
                    anyhow::bail!("profile 'control' requires a [control] section (enrollment_token, ...)");
                }
            }
            Profile::SafetyServer => {
                self.mode = "safety-server".to_string();
                if self.safety_server.is_none() {
                    anyhow::bail!("profile 'safety-server' requires a [safety_server] section (drishti_config_path, ...)");
                }
            }
            Profile::Gateway | Profile::Safety | Profile::Full => {
                self.mode = "data-plane".to_string();
                let gw = self.gateway.as_mut().ok_or_else(|| {
                    anyhow::anyhow!(
                        "profile '{}' requires a [gateway] section with marg_config_path",
                        p.as_str()
                    )
                })?;
                gw.enabled = true;
                if p == Profile::Full && gw.admin_mount.is_none() {
                    gw.admin_mount = Some("/admin".to_string());
                }
                self.safety.enabled = matches!(p, Profile::Safety | Profile::Full);
                if self.safety.enabled {
                    match self.safety.mode {
                        SafetyMode::Embedded if self.safety.drishti_config_path.is_none() => {
                            anyhow::bail!(
                                "profile '{}' enables embedded safety but safety.drishti_config_path is not set",
                                p.as_str()
                            );
                        }
                        SafetyMode::Remote if self.safety.service_url.is_none() => {
                            anyhow::bail!(
                                "profile '{}' enables remote safety but safety.service_url is not set",
                                p.as_str()
                            );
                        }
                        _ => {}
                    }
                }
            }
        }
        Ok(())
    }
}
