//! `niyam safety` CLI: pre-provision and verify the content-safety model cache.
//!
//! Provisioning reuses Drishti's own resolver (present-or-fetch, strict sha256),
//! so a success guarantees that a `safety`/`full` node will find every model in
//! the cache at startup (no first-request fetch) and that the ONNX runtime is
//! loadable. It fails loudly if a model is missing, tampered, or the runtime is
//! absent, which makes it the pre-flight check for a safety deployment.

use std::path::PathBuf;

use anyhow::Context;
use clap::Subcommand;

use crate::config::{NiyamConfig, SafetyMode};
use crate::safety::SafetyPlane;

#[derive(Subcommand)]
pub enum SafetyCommand {
    /// Fetch, checksum-verify, and load the Drishti safety models named in the
    /// config into the model cache, ahead of serving. Pre-warms the cache and is
    /// a fail-closed pre-flight: a non-zero exit means do not start the node.
    Provision {
        #[arg(short, long, default_value = "niyam.toml")]
        config: PathBuf,
    },
}

pub async fn run(command: SafetyCommand) -> anyhow::Result<()> {
    match command {
        SafetyCommand::Provision { config } => provision(config).await,
    }
}

async fn provision(config: PathBuf) -> anyhow::Result<()> {
    let cfg = NiyamConfig::load(&config)?;
    // Remote mode runs no local models: the drishti-server owns the cache, so
    // there is nothing on this node to provision.
    if cfg.safety.mode == SafetyMode::Remote {
        println!(
            "safety.mode = \"remote\": models live in the drishti-server, nothing to provision here"
        );
        return Ok(());
    }
    let path = cfg.safety.drishti_config_path.clone().context(
        "this config has no safety.drishti_config_path; there are no safety models to provision",
    )?;
    tracing::info!(drishti_config = %path, "provisioning the content-safety model cache");
    // Drishti's construction uses a blocking HTTP client that owns its own runtime;
    // build it on a blocking thread so that runtime is not dropped inside async.
    let path_for_task = path.clone();
    tokio::task::spawn_blocking(move || SafetyPlane::embedded(&path_for_task))
        .await
        .context("provision task panicked")?
        .with_context(|| format!("provisioning safety models from {path}"))?;
    tracing::info!("safety models fetched, checksum-verified, and loaded; the cache is warm");
    println!("safety model cache provisioned and verified ({path})");
    Ok(())
}
