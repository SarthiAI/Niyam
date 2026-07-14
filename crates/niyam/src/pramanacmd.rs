//! `niyam pramana ...` - the compliance mapper CLI.
//!
//! `frameworks` lists the built-in mappings. `bundle` asks the control plane to
//! generate + sign a compliance bundle from its aggregated evidence and saves it.
//! `verify` checks a bundle offline (top-level signature + every embedded chain).

use std::path::PathBuf;

use clap::Subcommand;

use crate::protocol::ComplianceBundleRequest;

#[derive(Subcommand)]
pub enum PramanaCommand {
    /// List the built-in compliance frameworks.
    Frameworks,
    /// Generate + sign a compliance bundle from a control plane, and save it.
    Bundle {
        /// Framework id (see `pramana frameworks`).
        #[arg(long, default_value = "iso-42001")]
        framework: String,
        /// Control-plane URL.
        #[arg(long, env = "NIYAM_SERVER", default_value = "http://127.0.0.1:9090")]
        server: String,
        /// Admin token.
        #[arg(long, env = "NIYAM_ADMIN_TOKEN", default_value = "")]
        token: String,
        /// Write the signed bundle here (JSON).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Verify a signed compliance bundle (top-level signature + embedded chains).
    Verify {
        /// The bundle file (JSON).
        file: PathBuf,
        /// Pin the expected issuer DID: verification fails if the bundle was not
        /// signed by this control plane (authenticity, not only integrity).
        #[arg(long)]
        issuer: Option<String>,
        /// Pin the expected issuer public bundle (JSON file, e.g. from
        /// `GET /v1/admin/issuer`): the bundle's embedded issuer key must equal it.
        #[arg(long)]
        issuer_bundle: Option<PathBuf>,
    },
    /// Register a custom compliance framework (TOML) with a control plane.
    FrameworkAdd {
        /// The framework TOML file.
        file: PathBuf,
        /// Control-plane URL.
        #[arg(long, env = "NIYAM_SERVER", default_value = "http://127.0.0.1:9090")]
        server: String,
        /// Admin token.
        #[arg(long, env = "NIYAM_ADMIN_TOKEN", default_value = "")]
        token: String,
    },
}

pub async fn run(cmd: PramanaCommand) -> anyhow::Result<()> {
    match cmd {
        PramanaCommand::Frameworks => {
            for f in pramana::frameworks() {
                println!("{:<13} {}  ({} controls)", f.id, f.name, f.controls.len());
                println!("              {}", f.description);
            }
            Ok(())
        }
        PramanaCommand::Bundle { framework, server, token, out } => {
            if token.trim().is_empty() {
                anyhow::bail!("bundle needs --token (or NIYAM_ADMIN_TOKEN)");
            }
            let http = reqwest::Client::new();
            let resp = http
                .post(format!("{}/v1/admin/compliance/bundle", server.trim_end_matches('/')))
                .bearer_auth(&token)
                .json(&ComplianceBundleRequest { framework: framework.clone() })
                .send()
                .await?;
            if !resp.status().is_success() {
                anyhow::bail!("{}", resp.text().await.unwrap_or_default());
            }
            let bundle: pramana::ComplianceBundle = resp.json().await?;
            print_summary(&bundle);
            // Verify what the control plane returned, right here.
            match pramana::verify_bundle(&bundle) {
                Ok(v) => println!(
                    "\nverified: signature OK, {}/{} embedded chains re-verified (issuer {})",
                    v.chains_verified, v.chains, v.issuer_did
                ),
                Err(e) => println!("\nWARNING: the returned bundle did not verify: {e}"),
            }
            if let Some(p) = out {
                std::fs::write(&p, serde_json::to_string_pretty(&bundle)?)
                    .map_err(|e| anyhow::anyhow!("writing {}: {e}", p.display()))?;
                println!("wrote signed bundle to {}", p.display());
            }
            Ok(())
        }
        PramanaCommand::Verify { file, issuer, issuer_bundle } => {
            let text = std::fs::read_to_string(&file)
                .map_err(|e| anyhow::anyhow!("reading {}: {e}", file.display()))?;
            let bundle: pramana::ComplianceBundle =
                serde_json::from_str(&text).map_err(|e| anyhow::anyhow!("parsing bundle: {e}"))?;
            let v = pramana::verify_bundle(&bundle)
                .map_err(|e| anyhow::anyhow!("verification failed: {e}"))?;
            print_summary(&bundle);
            println!(
                "\nverified: top-level signature OK, {}/{} embedded chains re-verified",
                v.chains_verified, v.chains
            );
            // Pinned-issuer authenticity: the signature above proves the bundle was
            // signed by whoever's key it embeds; pinning proves that key is YOUR
            // control plane's, not an attacker who signed a lookalike bundle.
            if let Some(expected) = &issuer {
                if &v.issuer_did != expected {
                    anyhow::bail!(
                        "issuer mismatch: bundle issued by '{}', expected pinned issuer '{}'",
                        v.issuer_did,
                        expected
                    );
                }
                println!("issuer PINNED and matched: {}", v.issuer_did);
            }
            if let Some(path) = &issuer_bundle {
                let pin_text = std::fs::read_to_string(path)
                    .map_err(|e| anyhow::anyhow!("reading issuer bundle {}: {e}", path.display()))?;
                let pinned: serde_json::Value = serde_json::from_str(&pin_text)
                    .map_err(|e| anyhow::anyhow!("parsing pinned issuer bundle: {e}"))?;
                // Accept either the raw bundle JSON or a `{ "bundle": ... }` wrapper
                // (the shape GET /v1/admin/issuer returns).
                let pinned = pinned.get("bundle").cloned().unwrap_or(pinned);
                let actual = serde_json::to_value(&bundle.issuer_bundle)
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                if pinned != actual {
                    anyhow::bail!("issuer key mismatch: the bundle was not signed by the pinned issuer key");
                }
                println!("issuer key PINNED and matched (public bundle equal)");
            }
            if issuer.is_none() && issuer_bundle.is_none() {
                println!("issuer: {} (pass --issuer/--issuer-bundle to pin authenticity)", v.issuer_did);
            }
            Ok(())
        }
        PramanaCommand::FrameworkAdd { file, server, token } => {
            if token.trim().is_empty() {
                anyhow::bail!("framework-add needs --token (or NIYAM_ADMIN_TOKEN)");
            }
            let toml_str = std::fs::read_to_string(&file)
                .map_err(|e| anyhow::anyhow!("reading {}: {e}", file.display()))?;
            // Validate locally before the round-trip.
            let fw = pramana::Framework::from_toml(&toml_str).map_err(|e| anyhow::anyhow!("{e}"))?;
            let http = reqwest::Client::new();
            let resp = http
                .post(format!("{}/v1/admin/compliance/frameworks", server.trim_end_matches('/')))
                .bearer_auth(&token)
                .json(&crate::protocol::AddFrameworkRequest { toml: toml_str })
                .send()
                .await?;
            if !resp.status().is_success() {
                anyhow::bail!("{}", resp.text().await.unwrap_or_default());
            }
            println!(
                "registered framework '{}' ({}) with {} controls",
                fw.id,
                fw.name,
                fw.controls.len()
            );
            Ok(())
        }
    }
}

fn print_summary(bundle: &pramana::ComplianceBundle) {
    let m = &bundle.manifest;
    let short = &m.bundle_id[..8.min(m.bundle_id.len())];
    println!("{} - bundle {}  (generated {})", m.framework_name, short, m.generated_at);
    for c in &bundle.controls {
        println!(
            "  [{:<9}] {:<8} {:<38} evidence={} rules={}",
            c.status,
            c.id,
            c.title,
            c.evidence.len(),
            c.policy_rules.len()
        );
    }
    let t = &m.totals;
    println!(
        "totals: {} satisfied, {} partial, {} at risk, {} gap (of {})",
        t.satisfied, t.partial, t.at_risk, t.gap, t.controls
    );
}
