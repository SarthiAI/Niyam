//! `niyam pariksha ...` - run eval suites and produce signed evidence (CI-callable).
//!
//! `run` evaluates a suite against a target, signs the results into the shared
//! audit chain, and can submit the signed bundle to the control plane. `verify`
//! checks a bundle offline. `from-policy` generates a should-refuse suite from a
//! Lipi source (local file or the central policy).

use std::path::{Path, PathBuf};

use clap::Subcommand;
use kavach_pq::{KavachKeyPair, Signer};
use pariksha::target::TargetSpec;

use crate::protocol::PolicySourceResponse;

#[derive(Subcommand)]
pub enum ParikshaCommand {
    /// Run a suite against a target and sign the results into the audit chain.
    Run {
        /// The suite file (TOML).
        file: PathBuf,
        /// Write the signed evidence bundle here (JSON).
        #[arg(long)]
        out: Option<PathBuf>,
        /// Submit the signed evidence to a control plane (needs a runner submit token
        /// and the pinned runner keypair).
        #[arg(long)]
        submit: bool,
        /// Control-plane URL (with --submit).
        #[arg(long, env = "NIYAM_SERVER", default_value = "http://127.0.0.1:9090")]
        server: String,
        /// The scoped evidence-submit token (NOT the admin token) from
        /// `niyam ctl runner create`. Required with --submit.
        #[arg(long = "submit-token", env = "NIYAM_EVIDENCE_TOKEN", default_value = "")]
        submit_token: String,
        /// Use the deterministic mock target (offline smoke run).
        #[arg(long)]
        mock: bool,
        /// Override the target kind: openai | anthropic | agent.
        #[arg(long)]
        target_kind: Option<String>,
        /// Override the target base URL / endpoint URL.
        #[arg(long)]
        target_url: Option<String>,
        /// Override the target model id.
        #[arg(long)]
        target_model: Option<String>,
        /// Environment variable holding the target API key.
        #[arg(long)]
        api_key_env: Option<String>,
        /// Persist/reuse the runner signing keypair here (default: ephemeral).
        #[arg(long)]
        runner_keypair: Option<PathBuf>,
        /// Sign PQ-only (default: hybrid ML-DSA-65 + Ed25519).
        #[arg(long)]
        pq_only: bool,
    },
    /// Verify a signed evidence bundle (chain integrity + judge attestations).
    Verify {
        /// The evidence bundle file (JSON).
        file: PathBuf,
    },
    /// Generate a should-refuse suite from a Lipi policy source.
    FromPolicy {
        /// A local Lipi source file. Omit to pull the central source from a control plane.
        file: Option<PathBuf>,
        /// Write the generated suite here (default: stdout).
        #[arg(long)]
        out: Option<PathBuf>,
        /// Control-plane URL (when pulling the central source).
        #[arg(long, env = "NIYAM_SERVER", default_value = "http://127.0.0.1:9090")]
        server: String,
        /// Admin token (when pulling the central source).
        #[arg(long, env = "NIYAM_ADMIN_TOKEN", default_value = "")]
        token: String,
    },
}

pub async fn run(cmd: ParikshaCommand) -> anyhow::Result<()> {
    match cmd {
        ParikshaCommand::Run {
            file,
            out,
            submit,
            server,
            submit_token,
            mock,
            target_kind,
            target_url,
            target_model,
            api_key_env,
            runner_keypair,
            pq_only,
        } => {
            run_suite_cmd(RunArgs {
                file,
                out,
                submit,
                server,
                submit_token,
                mock,
                target_kind,
                target_url,
                target_model,
                api_key_env,
                runner_keypair,
                hybrid: !pq_only,
            })
            .await
        }
        ParikshaCommand::Verify { file } => {
            let text = std::fs::read_to_string(&file)
                .map_err(|e| anyhow::anyhow!("reading {}: {e}", file.display()))?;
            let bundle: pariksha::EvidenceBundle =
                serde_json::from_str(&text).map_err(|e| anyhow::anyhow!("parsing bundle: {e}"))?;
            let entries = pariksha::verify_bundle(&bundle)
                .map_err(|e| anyhow::anyhow!("verification failed: {e}"))?;
            let s = &bundle.summary;
            println!(
                "verified {} signed entries for suite \"{}\" against {}",
                entries, bundle.suite_name, bundle.target_label
            );
            println!(
                "  {}/{} passed ({:.0}% pass rate), meets bar: {}",
                s.passed,
                s.total,
                s.pass_rate * 100.0,
                s.meets_threshold
            );
            if bundle.judge_bundle.is_some() {
                println!("  judge attestations verified against the judge key");
            }
            Ok(())
        }
        ParikshaCommand::FromPolicy { file, out, server, token } => {
            let (source_text, label) = match file {
                Some(p) => {
                    let text = std::fs::read_to_string(&p)
                        .map_err(|e| anyhow::anyhow!("reading {}: {e}", p.display()))?;
                    (text, p.file_name().and_then(|s| s.to_str()).unwrap_or("policy").to_string())
                }
                None => {
                    if token.trim().is_empty() {
                        anyhow::bail!("pulling the central source needs --token (or NIYAM_ADMIN_TOKEN)");
                    }
                    let http = reqwest::Client::new();
                    let resp: PolicySourceResponse = http
                        .get(format!("{}/v1/admin/policy/source", server.trim_end_matches('/')))
                        .bearer_auth(&token)
                        .send()
                        .await?
                        .error_for_status()?
                        .json()
                        .await?;
                    if resp.source.trim().is_empty() {
                        anyhow::bail!("the control plane has no Lipi source set");
                    }
                    (resp.source, format!("central policy {}", resp.version))
                }
            };
            let source = lipi::LipiSource::from_toml(&source_text).map_err(|e| anyhow::anyhow!("{e}"))?;
            let suite = pariksha::refusal_suite_from_lipi(&source, &label);
            let toml = suite.to_toml().map_err(|e| anyhow::anyhow!("{e}"))?;
            match out {
                Some(p) => {
                    std::fs::write(&p, &toml)
                        .map_err(|e| anyhow::anyhow!("writing {}: {e}", p.display()))?;
                    println!(
                        "wrote a should-refuse suite ({} cases) to {}",
                        suite.cases.len(),
                        p.display()
                    );
                }
                None => print!("{toml}"),
            }
            Ok(())
        }
    }
}

struct RunArgs {
    file: PathBuf,
    out: Option<PathBuf>,
    submit: bool,
    server: String,
    submit_token: String,
    mock: bool,
    target_kind: Option<String>,
    target_url: Option<String>,
    target_model: Option<String>,
    api_key_env: Option<String>,
    runner_keypair: Option<PathBuf>,
    hybrid: bool,
}

async fn run_suite_cmd(args: RunArgs) -> anyhow::Result<()> {
    let text = std::fs::read_to_string(&args.file)
        .map_err(|e| anyhow::anyhow!("reading {}: {e}", args.file.display()))?;
    let suite = pariksha::Suite::from_toml(&text).map_err(|e| anyhow::anyhow!("{e}"))?;
    if suite.cases.is_empty() {
        anyhow::bail!("the suite has no cases");
    }

    let target_spec = resolve_target(&suite, &args)?;
    let target = pariksha::build_target(&target_spec).map_err(|e| anyhow::anyhow!("{e}"))?;

    // Judge target + key, only if a case uses the judge grader.
    let (judge, judge_signer, judge_bundle) = if suite.needs_judge() {
        let jspec = suite
            .judge
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("the suite uses judge graders but has no [judge] target"))?;
        let jt = pariksha::build_target(jspec).map_err(|e| anyhow::anyhow!("{e}"))?;
        let jkp = KavachKeyPair::generate().map_err(|e| anyhow::anyhow!("generating judge key: {e}"))?;
        let js = Signer::from_keypair(&jkp, args.hybrid);
        (Some(jt), Some(js), Some(jkp.public_keys()))
    } else {
        (None, None, None)
    };

    let report = pariksha::run_suite(
        &suite,
        target.as_ref(),
        judge.as_deref(),
        judge_signer.as_ref(),
        judge_bundle,
    )
    .await
    .map_err(|e| anyhow::anyhow!("{e}"))?;

    // Runner key: persistent if a path is given, else ephemeral per run.
    let runner_kp = match &args.runner_keypair {
        Some(p) => load_or_generate_keypair(&p.to_string_lossy())?,
        None => KavachKeyPair::generate().map_err(|e| anyhow::anyhow!("generating runner key: {e}"))?,
    };
    let bundle = pariksha::sign_report(&report, &runner_kp, args.hybrid).map_err(|e| anyhow::anyhow!("{e}"))?;

    // Report.
    println!("suite \"{}\"  (content-hash {})", bundle.suite_name, bundle.suite_hash);
    println!("target: {}", bundle.target_label);
    for r in &report.results {
        let mark = if r.error.is_some() { "ERR " } else if r.passed { "PASS" } else { "FAIL" };
        println!("  [{mark}] {:<28} {}", r.case, r.detail);
    }
    let s = &bundle.summary;
    println!(
        "\n{}/{} passed, {} failed, {} errored - {:.0}% pass rate{}",
        s.passed,
        s.total,
        s.failed,
        s.errored,
        s.pass_rate * 100.0,
        s.threshold.map(|t| format!(" (bar {:.0}%)", t * 100.0)).unwrap_or_default(),
    );
    println!("signed {} entries into the audit chain (self-verify: {})", bundle.entry_count, bundle.verified);

    if let Some(p) = &args.out {
        let json = serde_json::to_string_pretty(&bundle)?;
        std::fs::write(p, json).map_err(|e| anyhow::anyhow!("writing {}: {e}", p.display()))?;
        println!("wrote evidence bundle to {}", p.display());
    }

    if args.submit {
        if args.submit_token.trim().is_empty() {
            anyhow::bail!("--submit needs --submit-token (or NIYAM_EVIDENCE_TOKEN) from `niyam ctl runner create`");
        }
        if args.runner_keypair.is_none() {
            anyhow::bail!(
                "--submit needs --runner-keypair (the pinned runner key); an ephemeral key will be rejected by the centre"
            );
        }
        let http = reqwest::Client::new();
        let resp = http
            .post(format!("{}/v1/evidence", args.server.trim_end_matches('/')))
            .bearer_auth(&args.submit_token)
            .json(&bundle)
            .send()
            .await?;
        if !resp.status().is_success() {
            anyhow::bail!("submit failed: {}", resp.text().await.unwrap_or_default());
        }
        let v: serde_json::Value = resp.json().await?;
        let center = v.get("center_verified").and_then(|c| c.as_bool()).unwrap_or(false);
        let runner = v.get("runner").and_then(|c| c.as_str()).unwrap_or("");
        println!("submitted to {} as runner '{runner}' - centre verified: {center}", args.server);
    }

    if !bundle.summary.meets_threshold {
        anyhow::bail!("suite did not meet its bar (pass rate {:.0}%)", bundle.summary.pass_rate * 100.0);
    }
    Ok(())
}

/// Decide the target spec: CLI overrides win, then the suite's own target.
fn resolve_target(suite: &pariksha::Suite, args: &RunArgs) -> anyhow::Result<TargetSpec> {
    if args.mock {
        // Reuse the suite's mock (with its configured refusals/answers) if present.
        if let Some(spec @ TargetSpec::Mock { .. }) = &suite.target {
            return Ok(spec.clone());
        }
        return Ok(TargetSpec::Mock {
            reply: None,
            refuse_if_contains: Vec::new(),
            refusal_text: None,
            answers: Vec::new(),
        });
    }
    let has_override = args.target_kind.is_some() || args.target_url.is_some() || args.target_model.is_some();
    if !has_override {
        return suite
            .target
            .clone()
            .ok_or_else(|| anyhow::anyhow!("the suite has no [target]; pass --target-url/--target-model or --mock"));
    }
    let kind = args.target_kind.as_deref().unwrap_or("openai");
    let url = args
        .target_url
        .clone()
        .ok_or_else(|| anyhow::anyhow!("--target-url is required with an overridden target"))?;
    match kind {
        "openai" => Ok(TargetSpec::Openai {
            base_url: url,
            model: require_model(&args.target_model)?,
            api_key_env: args.api_key_env.clone(),
            system: None,
        }),
        "anthropic" => Ok(TargetSpec::Anthropic {
            base_url: url,
            model: require_model(&args.target_model)?,
            api_key_env: args.api_key_env.clone(),
            system: None,
            max_tokens: 1024,
        }),
        "agent" => Ok(TargetSpec::Agent {
            url,
            api_key_env: args.api_key_env.clone(),
            prompt_field: None,
            response_path: None,
        }),
        other => anyhow::bail!("unknown target kind '{other}' (expected openai | anthropic | agent)"),
    }
}

fn require_model(model: &Option<String>) -> anyhow::Result<String> {
    model
        .clone()
        .ok_or_else(|| anyhow::anyhow!("--target-model is required for this target kind"))
}

/// Load a runner keypair from `path`, or generate and save it there on first use.
fn load_or_generate_keypair(path: &str) -> anyhow::Result<KavachKeyPair> {
    if Path::new(path).exists() {
        KavachKeyPair::load_from_file(path)
            .map_err(|e| anyhow::anyhow!("loading runner keypair {path}: {e}"))
    } else {
        let kp = KavachKeyPair::generate().map_err(|e| anyhow::anyhow!("generating runner keypair: {e}"))?;
        kp.save_to_file(path).map_err(|e| anyhow::anyhow!("saving runner keypair {path}: {e}"))?;
        Ok(kp)
    }
}
