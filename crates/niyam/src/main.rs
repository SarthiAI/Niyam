//! Niyam: the self-hosted AI governance platform.
//!
//! Single mode-selected binary.
//!   niyam run --config niyam.toml     run a node (data-plane or control-plane per config.mode)
//!   niyam ctl <cmd> ...               admin CLI against a control plane

mod audit;
mod config;
mod control_backend;
mod control_server;
mod control_store;
mod ctl;
mod dataplane;
mod enroll;
mod lipicmd;
mod metrics;
mod parikshacmd;
mod pramanacmd;
mod protocol;
mod safety;
mod safety_server;
mod safetycmd;

use std::path::PathBuf;

use clap::{Parser, Subcommand};

use ctl::CtlCommand;
use lipicmd::LipiCommand;
use parikshacmd::ParikshaCommand;
use pramanacmd::PramanaCommand;
use safetycmd::SafetyCommand;

#[derive(Parser)]
#[command(name = "niyam", version, about = "Self-hosted AI governance platform")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run a niyam node. The mode/planes come from the config's `mode` and plane
    /// sections, or from a `--profile` (control / gateway / safety / full).
    Run {
        #[arg(short, long, default_value = "niyam.toml")]
        config: PathBuf,
        /// Deployment profile: control, gateway, safety, or full. Overrides the
        /// config's `profile`. The `gate` profile is the embedded niyam-sdk, not a
        /// binary run. A profile composes the planes; the same binary serves all.
        #[arg(long, env = "NIYAM_PROFILE")]
        profile: Option<String>,
    },
    /// Print this build's bill of materials (the pinned version train) and exit.
    Bom,
    /// Admin CLI against a running control plane.
    Ctl {
        #[arg(long, env = "NIYAM_SERVER", default_value = "http://127.0.0.1:9090")]
        server: String,
        #[arg(long, env = "NIYAM_ADMIN_TOKEN")]
        token: String,
        #[command(subcommand)]
        command: CtlCommand,
    },
    /// Local Lipi policy operations (compile / typecheck a source file).
    Lipi {
        #[command(subcommand)]
        command: LipiCommand,
    },
    /// Run eval suites and produce signed evidence (Pariksha; CI-callable).
    Pariksha {
        #[command(subcommand)]
        command: ParikshaCommand,
    },
    /// Compliance mapping: signed, auditor-ready regulation bundles (Pramana).
    Pramana {
        #[command(subcommand)]
        command: PramanaCommand,
    },
    /// Content-safety model operations (provision + verify the model cache).
    Safety {
        #[command(subcommand)]
        command: SafetyCommand,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    match cli.command {
        Command::Run { config, profile } => {
            let mut cfg = config::NiyamConfig::load(&config)?;
            // A `--profile` flag overrides a `profile =` in the config; either one
            // composes the planes to that role's known-good shape.
            if let Some(name) = profile.or_else(|| cfg.profile.clone()) {
                let p = config::Profile::parse(&name)?;
                cfg.apply_profile(p)?;
                tracing::info!(profile = p.as_str(), mode = %cfg.mode, "applied deployment profile");
            }
            match cfg.mode.as_str() {
                "data-plane" => dataplane::run(cfg).await,
                "control-plane" => control_server::run(cfg).await,
                "safety-server" => safety_server::run(cfg).await,
                other => anyhow::bail!(
                    "unknown mode '{other}' (expected data-plane, control-plane, or safety-server)"
                ),
            }
        }
        Command::Bom => {
            print!("{}", include_str!("../../../version-train.toml"));
            Ok(())
        }
        Command::Ctl { server, token, command } => ctl::run(server, token, command).await,
        Command::Lipi { command } => lipicmd::run(command),
        Command::Pariksha { command } => parikshacmd::run(command).await,
        Command::Pramana { command } => pramanacmd::run(command).await,
        Command::Safety { command } => safetycmd::run(command).await,
    }
}
