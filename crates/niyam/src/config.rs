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
fn default_true() -> bool {
    true
}
fn default_injection_threshold() -> f32 {
    0.5
}
fn default_audit_export() -> String {
    "audit/niyam-chain.jsonl".to_string()
}
fn default_store_path() -> String {
    "control-state.json".to_string()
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
}

impl Profile {
    pub fn parse(s: &str) -> anyhow::Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "control" | "control-plane" => Ok(Self::Control),
            "gateway" => Ok(Self::Gateway),
            "safety" => Ok(Self::Safety),
            "full" => Ok(Self::Full),
            "gate" => anyhow::bail!(
                "the 'gate' profile is the embedded niyam-sdk (Python: `pip install niyam`, Node: `@niyam/sdk`), not a binary run"
            ),
            other => anyhow::bail!(
                "unknown profile '{other}' (expected: control, gateway, safety, full; gate = the SDK)"
            ),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Control => "control",
            Self::Gateway => "gateway",
            Self::Safety => "safety",
            Self::Full => "full",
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

#[derive(Debug, Deserialize)]
pub struct SafetyConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub drishti_config_path: Option<String>,
    #[serde(default = "default_injection_threshold")]
    pub injection_threshold: f32,
    #[serde(default = "default_true")]
    pub redact_pii: bool,
}
impl Default for SafetyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            drishti_config_path: None,
            injection_threshold: default_injection_threshold(),
            redact_pii: true,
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
    /// Postgres: the connection DSN. To keep secrets out of the config, an `env:VAR`
    /// value is read from that environment variable at startup (e.g. `env:DATABASE_URL`).
    #[serde(default)]
    pub url: Option<String>,
    /// Postgres pool bounds.
    #[serde(default = "default_pg_max")]
    pub max_connections: u32,
    #[serde(default = "default_pg_min")]
    pub min_connections: u32,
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
    /// Resolve the node's Marg store from `marg_storage` (preferred) or the legacy
    /// `marg_sqlite_path`, expanding an `env:VAR` Postgres DSN. Fails closed if the
    /// backend is unknown or its required connection detail is missing.
    pub fn resolved_marg_store(&self) -> anyhow::Result<ResolvedMargStore> {
        if let Some(s) = &self.marg_storage {
            return match s.backend.trim().to_ascii_lowercase().as_str() {
                "postgres" | "postgresql" | "pg" => {
                    let raw = s.url.as_deref().ok_or_else(|| {
                        anyhow::anyhow!("marg_storage.backend = \"postgres\" requires a `url`")
                    })?;
                    Ok(ResolvedMargStore::Postgres {
                        url: expand_env(raw)?,
                        max_connections: s.max_connections,
                        min_connections: s.min_connections,
                    })
                }
                "sqlite" => {
                    let path = s.path.clone().or_else(|| self.marg_sqlite_path.clone()).ok_or_else(
                        || anyhow::anyhow!("marg_storage.backend = \"sqlite\" requires a `path`"),
                    )?;
                    Ok(ResolvedMargStore::Sqlite { path })
                }
                other => anyhow::bail!(
                    "unknown marg_storage.backend '{other}' (expected \"postgres\" or \"sqlite\")"
                ),
            };
        }
        // Legacy: a bare marg_sqlite_path means a SQLite store there.
        match &self.marg_sqlite_path {
            Some(path) => Ok(ResolvedMargStore::Sqlite { path: path.clone() }),
            None => anyhow::bail!(
                "a data-plane node needs [control_plane.marg_storage] (backend + url/path) or the legacy marg_sqlite_path"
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
                if self.safety.enabled && self.safety.drishti_config_path.is_none() {
                    anyhow::bail!(
                        "profile '{}' enables the safety plane but safety.drishti_config_path is not set",
                        p.as_str()
                    );
                }
            }
        }
        Ok(())
    }
}
