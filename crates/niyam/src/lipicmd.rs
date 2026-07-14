//! `niyam lipi ...` - local policy-source operations (no control plane needed).
//! Compile or typecheck a Lipi source file on disk.

use std::path::PathBuf;

use clap::Subcommand;

#[derive(Subcommand)]
pub enum LipiCommand {
    /// Typecheck a policy source and report diagnostics.
    Check {
        /// The Lipi source file.
        file: PathBuf,
    },
    /// Compile a policy source to the Kavach artifact (and optionally Marg blocks).
    Compile {
        /// The Lipi source file.
        file: PathBuf,
        /// Write the Kavach artifact here instead of stdout.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Also write the Marg blocks here.
        #[arg(long)]
        marg_out: Option<PathBuf>,
        /// Also write the OPA Rego export here.
        #[arg(long)]
        rego_out: Option<PathBuf>,
        /// Also write the human-review Markdown document here.
        #[arg(long)]
        review_out: Option<PathBuf>,
    },
}

pub fn run(cmd: LipiCommand) -> anyhow::Result<()> {
    match cmd {
        LipiCommand::Check { file } => {
            let text = std::fs::read_to_string(&file)
                .map_err(|e| anyhow::anyhow!("reading {}: {e}", file.display()))?;
            let src = lipi::LipiSource::from_toml(&text).map_err(|e| anyhow::anyhow!("{e}"))?;
            let diags = lipi::check(&src);
            let mut errors = 0;
            for d in &diags {
                let sev = if d.is_error() {
                    errors += 1;
                    "error"
                } else {
                    "warning"
                };
                println!("{sev} [{}] {}: {}", d.code, d.rule.as_deref().unwrap_or("-"), d.message);
            }
            if errors > 0 {
                anyhow::bail!("{errors} error(s); source is not valid");
            }
            let compiled = lipi::compile(&src).map_err(|e| anyhow::anyhow!("{e}"))?;
            println!("OK: compiles to {} Kavach policies, version {}", compiled.rule_count, compiled.version);
            Ok(())
        }
        LipiCommand::Compile { file, out, marg_out, rego_out, review_out } => {
            let text = std::fs::read_to_string(&file)
                .map_err(|e| anyhow::anyhow!("reading {}: {e}", file.display()))?;
            let src = lipi::LipiSource::from_toml(&text).map_err(|e| anyhow::anyhow!("{e}"))?;
            let compiled = lipi::compile(&src).map_err(|e| anyhow::anyhow!("{e}"))?;
            match out {
                Some(p) => {
                    std::fs::write(&p, &compiled.kavach_toml)
                        .map_err(|e| anyhow::anyhow!("writing {}: {e}", p.display()))?;
                    println!("wrote Kavach artifact ({} rules) to {}", compiled.rule_count, p.display());
                }
                None => print!("{}", compiled.kavach_toml),
            }
            if let Some(p) = marg_out {
                std::fs::write(&p, &compiled.marg_toml)
                    .map_err(|e| anyhow::anyhow!("writing {}: {e}", p.display()))?;
                println!("wrote Marg blocks to {}", p.display());
            }
            if let Some(p) = rego_out {
                lipi::validate_rego(&compiled.rego).map_err(|e| anyhow::anyhow!("{e}"))?;
                std::fs::write(&p, &compiled.rego)
                    .map_err(|e| anyhow::anyhow!("writing {}: {e}", p.display()))?;
                println!("wrote OPA Rego export to {}", p.display());
            }
            if let Some(p) = review_out {
                std::fs::write(&p, &compiled.review_doc)
                    .map_err(|e| anyhow::anyhow!("writing {}: {e}", p.display()))?;
                println!("wrote review document to {}", p.display());
            }
            Ok(())
        }
    }
}
