//! `niyam ctl ...` - the admin CLI that drives the control-plane admin API.
//! Same surface the P03 UI will use.

use std::path::PathBuf;

use clap::Subcommand;
use kavach_pq::{KavachKeyPair, Signer};
use mudra::{CapabilityToken, PopBinding, ProofOfPossession};

use crate::protocol::*;

#[derive(Subcommand)]
pub enum CtlCommand {
    /// Central policy operations.
    Policy {
        #[command(subcommand)]
        cmd: PolicyCmd,
    },
    /// Client-auth key operations.
    Key {
        #[command(subcommand)]
        cmd: KeyCmd,
    },
    /// List enrolled data-plane nodes.
    Nodes,
    /// Aggregated audit operations.
    Audit {
        #[command(subcommand)]
        cmd: AuditCmd,
    },
    /// Agent identity operations (Mudra).
    Agent {
        #[command(subcommand)]
        cmd: AgentCmd,
    },
    /// Capability token operations (Mudra).
    Token {
        #[command(subcommand)]
        cmd: TokenCmd,
    },
    /// Pinned evaluation runner operations (Pariksha evidence, P14).
    Runner {
        #[command(subcommand)]
        cmd: RunnerCmd,
    },
}

#[derive(Subcommand)]
pub enum RunnerCmd {
    /// Register a pinned runner: pins its signing key and prints a scoped submit token.
    Create {
        #[arg(long)]
        name: String,
        /// Path to the runner's signing keypair (created if absent). Its public half
        /// is pinned centrally; evidence must be signed with this key.
        #[arg(long)]
        keypair: PathBuf,
    },
    /// List pinned runners.
    List,
    /// Revoke a pinned runner by id (its submit token stops working).
    Revoke {
        #[arg(long)]
        id: String,
    },
}

#[derive(Subcommand)]
pub enum AgentCmd {
    /// Create an agent identity (the secret keypair is printed once).
    Create {
        #[arg(long)]
        name: String,
        /// "key" (did:key, default) or "web" (did:web).
        #[arg(long, default_value = "key")]
        method: String,
        /// Domain, required for did:web.
        #[arg(long)]
        domain: Option<String>,
    },
    /// List registered agent identities.
    List,
}

#[derive(Subcommand)]
pub enum TokenCmd {
    /// Mint a capability token for an agent (the token is printed once).
    Mint {
        /// The subject agent's DID.
        #[arg(long)]
        subject: String,
        /// A granted scope, as `action` or `action=resource`. Repeatable.
        #[arg(long = "scope")]
        scopes: Vec<String>,
        /// Token lifetime in seconds.
        #[arg(long, default_value_t = 3600)]
        ttl_seconds: i64,
    },
    /// List minted capability tokens.
    List,
    /// Revoke a capability token by id.
    Revoke {
        #[arg(long)]
        id: String,
    },
    /// Create a holder-binding proof-of-possession for a gateway request (P11),
    /// signed with the agent's secret key. Prints the `X-Niyam-PoP` header value.
    /// Local: signs offline, makes no server call.
    Pop {
        /// The capability token JSON, or `@path` to a file holding it.
        #[arg(long)]
        token: String,
        /// The agent's secret keypair (hex, as printed by `agent create`), or `@path`.
        #[arg(long)]
        secret: String,
        /// The request method the proof binds.
        #[arg(long, default_value = "POST")]
        method: String,
        /// The request path the proof binds.
        #[arg(long, default_value = "/v1/chat/completions")]
        path: String,
        /// The request body the proof binds, or `@path` to a file holding it.
        #[arg(long, default_value = "")]
        body: String,
    },
}

#[derive(Subcommand)]
pub enum PolicyCmd {
    /// Set the central Kavach policy from a raw TOML file (legacy; prefer `apply`).
    Set { file: PathBuf },
    /// Show the current compiled central policy.
    Show,
    /// Compile and publish a Lipi policy source as the central source of truth.
    Apply { file: PathBuf },
    /// Show the current central Lipi source and its compiled artifact.
    Source,
    /// Diff a local Lipi source against the current central policy.
    Diff { file: PathBuf },
}

#[derive(Subcommand)]
pub enum KeyCmd {
    /// Mint a client-auth key (the token is printed once).
    Mint {
        #[arg(long)]
        principal: String,
        #[arg(long)]
        kind: Option<String>,
        #[arg(long)]
        team: Option<String>,
        #[arg(long)]
        daily_usd: Option<f64>,
        #[arg(long)]
        rpm: Option<u32>,
    },
    /// Revoke a client-auth key by id (propagates to nodes; the gateway rejects it).
    Revoke {
        #[arg(long)]
        id: String,
    },
}

#[derive(Subcommand)]
pub enum AuditCmd {
    /// Export the aggregated audit JSONL and print per-node summaries.
    Export {
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

pub async fn run(server: String, token: String, cmd: CtlCommand) -> anyhow::Result<()> {
    let http = reqwest::Client::new();
    let server = server.trim_end_matches('/').to_string();

    match cmd {
        CtlCommand::Policy { cmd } => match cmd {
            PolicyCmd::Set { file } => {
                let toml = std::fs::read_to_string(&file)
                    .map_err(|e| anyhow::anyhow!("reading {}: {e}", file.display()))?;
                let resp: PolicyResponse = http
                    .post(format!("{server}/v1/admin/policy"))
                    .bearer_auth(&token)
                    .json(&SetPolicyRequest { toml })
                    .send()
                    .await?
                    .error_for_status()?
                    .json()
                    .await?;
                println!("policy set, version {}", resp.version);
            }
            PolicyCmd::Show => {
                let resp: PolicyResponse = http
                    .get(format!("{server}/v1/admin/policy"))
                    .bearer_auth(&token)
                    .send()
                    .await?
                    .error_for_status()?
                    .json()
                    .await?;
                println!("version {}\n{}", resp.version, resp.toml);
            }
            PolicyCmd::Apply { file } => {
                let source = std::fs::read_to_string(&file)
                    .map_err(|e| anyhow::anyhow!("reading {}: {e}", file.display()))?;
                // Compile locally first so obvious errors are caught before the round-trip.
                let src = lipi::LipiSource::from_toml(&source).map_err(|e| anyhow::anyhow!("{e}"))?;
                lipi::compile(&src).map_err(|e| anyhow::anyhow!("{e}"))?;
                let resp = http
                    .post(format!("{server}/v1/admin/policy/source"))
                    .bearer_auth(&token)
                    .json(&SetPolicySourceRequest { source })
                    .send()
                    .await?;
                if !resp.status().is_success() {
                    anyhow::bail!("{}", resp.text().await.unwrap_or_default());
                }
                let resp: PolicySourceResponse = resp.json().await?;
                println!("published version {} ({} compiled rules)", resp.version, resp.rule_count);
                for w in &resp.warnings {
                    println!("  warning [{}] {}: {}", w.code, w.rule.as_deref().unwrap_or("-"), w.message);
                }
            }
            PolicyCmd::Source => {
                let resp: PolicySourceResponse = http
                    .get(format!("{server}/v1/admin/policy/source"))
                    .bearer_auth(&token)
                    .send()
                    .await?
                    .error_for_status()?
                    .json()
                    .await?;
                if resp.source.trim().is_empty() {
                    println!("no Lipi source set (policy version {})", resp.version);
                } else {
                    println!("version {} ({} rules)\n\n--- source ---\n{}", resp.version, resp.rule_count, resp.source);
                }
            }
            PolicyCmd::Diff { file } => {
                let local_src = std::fs::read_to_string(&file)
                    .map_err(|e| anyhow::anyhow!("reading {}: {e}", file.display()))?;
                let local = lipi::compile(
                    &lipi::LipiSource::from_toml(&local_src).map_err(|e| anyhow::anyhow!("{e}"))?,
                )
                .map_err(|e| anyhow::anyhow!("{e}"))?;
                let current: PolicySourceResponse = http
                    .get(format!("{server}/v1/admin/policy/source"))
                    .bearer_auth(&token)
                    .send()
                    .await?
                    .error_for_status()?
                    .json()
                    .await?;
                let current_set = niyam_types::policy::PolicySet::from_toml(&current.compiled_toml)
                    .map_err(|e| anyhow::anyhow!("parsing central policy: {e}"))?;
                let d = lipi::diff(&current_set, &local.kavach);
                if d.is_empty() {
                    println!("no changes vs central version {}", current.version);
                } else {
                    println!("vs central version {}:", current.version);
                    for n in &d.added {
                        println!("  + {n}");
                    }
                    for n in &d.removed {
                        println!("  - {n}");
                    }
                    for n in &d.changed {
                        println!("  ~ {n}");
                    }
                }
            }
        },
        CtlCommand::Key { cmd } => match cmd {
            KeyCmd::Mint { principal, kind, team, daily_usd, rpm } => {
                let resp: MintKeyResponse = http
                    .post(format!("{server}/v1/admin/keys"))
                    .bearer_auth(&token)
                    .json(&MintKeyRequest { principal_id: principal, kind, team, daily_usd, rpm })
                    .send()
                    .await?
                    .error_for_status()?
                    .json()
                    .await?;
                println!(
                    "minted key {}\n  token (shown once, store it now): {}\n  prefix: {}",
                    resp.key_id, resp.token, resp.token_prefix
                );
            }
            KeyCmd::Revoke { id } => {
                http.post(format!("{server}/v1/admin/keys/{id}/revoke"))
                    .bearer_auth(&token)
                    .send()
                    .await?
                    .error_for_status()?;
                println!("revoked key {id} (nodes reject it within the refresh interval)");
            }
        },
        CtlCommand::Nodes => {
            let resp: NodesResponse = http
                .get(format!("{server}/v1/admin/nodes"))
                .bearer_auth(&token)
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            if resp.nodes.is_empty() {
                println!("no nodes enrolled");
            }
            for n in resp.nodes {
                println!(
                    "{}  {}  enrolled={}  last_seen={}  audit_entries={} node_verified={} center_verified={}",
                    n.id,
                    n.name,
                    n.enrolled_at,
                    n.last_seen.unwrap_or_else(|| "-".to_string()),
                    n.audit_entries,
                    n.audit_verified,
                    n.center_verified
                );
            }
        }
        CtlCommand::Audit { cmd } => match cmd {
            AuditCmd::Export { out } => {
                let resp: AggregatedAuditResponse = http
                    .get(format!("{server}/v1/admin/audit"))
                    .bearer_auth(&token)
                    .send()
                    .await?
                    .error_for_status()?
                    .json()
                    .await?;
                println!(
                    "aggregated audit: {} entries across {} nodes",
                    resp.total_entries,
                    resp.nodes.len()
                );
                for s in &resp.nodes {
                    println!(
                        "  node {} ({}): {} entries, node_verified={} center_verified={}",
                        s.node_id, s.name, s.entries, s.verified, s.center_verified
                    );
                }
                if let Some(path) = out {
                    std::fs::write(&path, resp.jsonl)
                        .map_err(|e| anyhow::anyhow!("writing {}: {e}", path.display()))?;
                    println!("wrote aggregated JSONL to {}", path.display());
                }
            }
        },
        CtlCommand::Agent { cmd } => match cmd {
            AgentCmd::Create { name, method, domain } => {
                let resp: CreateAgentResponse = http
                    .post(format!("{server}/v1/admin/agents"))
                    .bearer_auth(&token)
                    .json(&CreateAgentRequest {
                        name,
                        method: Some(method),
                        domain,
                        path: Vec::new(),
                    })
                    .send()
                    .await?
                    .error_for_status()?
                    .json()
                    .await?;
                println!(
                    "created agent {}\n  DID: {}\n  secret keypair (hex, shown once, store it now):\n  {}",
                    resp.name, resp.did, resp.secret_key
                );
            }
            AgentCmd::List => {
                let resp: AgentsResponse = http
                    .get(format!("{server}/v1/admin/agents"))
                    .bearer_auth(&token)
                    .send()
                    .await?
                    .error_for_status()?
                    .json()
                    .await?;
                if resp.agents.is_empty() {
                    println!("no agents registered");
                }
                for a in resp.agents {
                    println!("{}  {}  {}  tokens={}", a.did, a.name, a.method, a.token_count);
                }
            }
        },
        CtlCommand::Token { cmd } => match cmd {
            TokenCmd::Mint { subject, scopes, ttl_seconds } => {
                if scopes.is_empty() {
                    anyhow::bail!("provide at least one --scope");
                }
                let scopes: Vec<ScopeDto> = scopes
                    .iter()
                    .map(|s| match s.split_once('=') {
                        Some((a, r)) => ScopeDto { action: a.to_string(), resource: Some(r.to_string()) },
                        None => ScopeDto { action: s.to_string(), resource: None },
                    })
                    .collect();
                let resp: MintTokenResponse = http
                    .post(format!("{server}/v1/admin/tokens"))
                    .bearer_auth(&token)
                    .json(&MintTokenRequest { subject_did: subject, scopes, ttl_seconds })
                    .send()
                    .await?
                    .error_for_status()?
                    .json()
                    .await?;
                println!(
                    "minted token {} for {}\n  expires: {}\n  token (shown once, store it now):\n  {}",
                    resp.token_id, resp.subject_did, resp.expires_at, resp.token
                );
            }
            TokenCmd::List => {
                let resp: TokensResponse = http
                    .get(format!("{server}/v1/admin/tokens"))
                    .bearer_auth(&token)
                    .send()
                    .await?
                    .error_for_status()?
                    .json()
                    .await?;
                if resp.tokens.is_empty() {
                    println!("no tokens minted");
                }
                for t in resp.tokens {
                    let scopes: Vec<String> = t
                        .scopes
                        .iter()
                        .map(|s| match &s.resource {
                            Some(r) => format!("{}={}", s.action, r),
                            None => s.action.clone(),
                        })
                        .collect();
                    println!(
                        "{}  subject={}  scopes=[{}]  expires={}  revoked={}",
                        t.token_id,
                        t.subject_did,
                        scopes.join(", "),
                        t.expires_at,
                        t.revoked
                    );
                }
            }
            TokenCmd::Revoke { id } => {
                http.post(format!("{server}/v1/admin/tokens/{id}/revoke"))
                    .bearer_auth(&token)
                    .send()
                    .await?
                    .error_for_status()?;
                println!("revoked token {id}");
            }
            TokenCmd::Pop { token: token_arg, secret, method, path, body } => {
                let token_json = read_arg(&token_arg)?;
                let secret_hex = read_arg(&secret)?;
                let body_bytes = read_arg(&body)?.into_bytes();
                let cap = CapabilityToken::from_json(&token_json)
                    .map_err(|e| anyhow::anyhow!("parsing token: {e}"))?;
                let kp = KavachKeyPair::from_secret_bytes(&hex_decode(&secret_hex)?)
                    .map_err(|e| anyhow::anyhow!("reconstructing the agent keypair: {e}"))?;
                let signer = Signer::from_keypair(&kp, true);
                let binding = PopBinding::for_request(
                    cap.token_id().to_string(),
                    method,
                    path,
                    &body_bytes,
                    chrono::Utc::now(),
                );
                let pop = ProofOfPossession::create(&signer, binding)
                    .map_err(|e| anyhow::anyhow!("signing the proof: {e}"))?;
                println!("{}", pop.to_json().map_err(|e| anyhow::anyhow!("{e}"))?);
            }
        },
        CtlCommand::Runner { cmd } => match cmd {
            RunnerCmd::Create { name, keypair } => {
                // Load or create the runner's signing key; pin its PUBLIC bundle.
                let kp_path = keypair.to_string_lossy().to_string();
                let kp = if keypair.exists() {
                    KavachKeyPair::load_from_file(&kp_path)
                        .map_err(|e| anyhow::anyhow!("loading runner keypair: {e}"))?
                } else {
                    let kp = KavachKeyPair::generate()
                        .map_err(|e| anyhow::anyhow!("generating runner keypair: {e}"))?;
                    kp.save_to_file(&kp_path)
                        .map_err(|e| anyhow::anyhow!("saving runner keypair: {e}"))?;
                    kp
                };
                let public_bundle = serde_json::to_string(&kp.public_keys())?;
                let resp = http
                    .post(format!("{server}/v1/admin/runners"))
                    .bearer_auth(&token)
                    .json(&CreateRunnerRequest { name: name.clone(), public_bundle })
                    .send()
                    .await?;
                if !resp.status().is_success() {
                    anyhow::bail!("{}", resp.text().await.unwrap_or_default());
                }
                let r: CreateRunnerResponse = resp.json().await?;
                println!("registered runner {} ({})", r.runner_id, r.name);
                println!("  signing key: {} (keep it; evidence must be signed with it)", keypair.display());
                println!("  submit token (shown once, store it now): {}", r.submit_token);
            }
            RunnerCmd::List => {
                let resp: RunnersResponse = http
                    .get(format!("{server}/v1/admin/runners"))
                    .bearer_auth(&token)
                    .send()
                    .await?
                    .error_for_status()?
                    .json()
                    .await?;
                if resp.runners.is_empty() {
                    println!("no runners registered");
                }
                for r in resp.runners {
                    println!("{}  {}  created {}{}", r.id, r.name, r.created_at, if r.revoked { "  [revoked]" } else { "" });
                }
            }
            RunnerCmd::Revoke { id } => {
                let resp = http
                    .post(format!("{server}/v1/admin/runners/{id}/revoke"))
                    .bearer_auth(&token)
                    .send()
                    .await?;
                if !resp.status().is_success() {
                    anyhow::bail!("{}", resp.text().await.unwrap_or_default());
                }
                println!("revoked runner {id}");
            }
        },
    }
    Ok(())
}

/// Read a CLI argument that is either a literal value or `@path` to read from a file.
fn read_arg(s: &str) -> anyhow::Result<String> {
    match s.strip_prefix('@') {
        Some(path) => std::fs::read_to_string(path)
            .map(|s| s.trim().to_string())
            .map_err(|e| anyhow::anyhow!("reading {path}: {e}")),
        None => Ok(s.to_string()),
    }
}

/// Decode a lowercase/uppercase hex string to bytes.
fn hex_decode(s: &str) -> anyhow::Result<Vec<u8>> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        anyhow::bail!("hex string has an odd length");
    }
    (0..s.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&s[i..i + 2], 16)
                .map_err(|e| anyhow::anyhow!("invalid hex: {e}"))
        })
        .collect()
}
