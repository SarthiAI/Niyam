//! End-to-end demo of the Lipi policy compiler.
//!
//! Run with: `cargo run -p lipi --example compile_demo`
//!
//! Compiles a real source (with a deliberately-unreachable rule to show a
//! warning), prints the compiled Kavach artifact + Marg blocks + regulation map,
//! then shows a typecheck failure and a before/after diff.

use lipi::{compile, diff, LipiError, LipiSource};

const GOOD: &str = r#"
[meta]
name = "meridian-baseline"

[groups]
chat = ["marg.chat.*"]

roles = ["support_agent", "admin"]

[[rule]]
name = "allow_chat"
effect = "permit"
actions = ["@chat"]
regulation = ["EU-AI-Act:Art.14"]

[[rule]]
name = "agent_refunds"
effect = "permit"
priority = 10
actions = ["issue_refund"]
principal = { kind = "agent" }
when = [
  { param_max = { field = "amount", max = 5000 } },
  { rate_limit = { max = 100, window = "24h" } },
]
regulation = ["SOX:302"]
budget = { daily_usd = 200, rpm = 60 }

[[rule]]
name = "block_transfers"
effect = "refuse"
priority = 5
actions = ["transfer_funds"]

# Unreachable: block_transfers (priority 5, unconditional) already decides transfer_funds.
[[rule]]
name = "admin_transfers"
effect = "permit"
priority = 50
actions = ["transfer_funds"]
principal = { role = "admin" }

[[marg.route]]
name = "default"
provider = "anthropic"
models = ["claude-*"]
"#;

const BAD: &str = r#"
[[rule]]
name = "typo"
effect = "permit"
actions = ["@unknowngroup"]
principal = { role = "supprot_agent" }
when = [ { rate_limit = { max = 10, window = "3 hours" } } ]

[[rule]]
name = "typo"
effect = "refuse"
actions = ["x"]
"#;

fn main() -> anyhow::Result<()> {
    // ── compile a good source ───────────────────────────────────────────────
    let source = LipiSource::from_toml(GOOD)?;
    let compiled = compile(&source)?;
    println!("== compiled {} Kavach policies, version {} ==", compiled.rule_count, compiled.version);
    println!("\n-- Kavach artifact (what nodes enforce) --\n{}", compiled.kavach_toml);
    println!("-- Marg blocks --\n{}", compiled.marg_toml);
    println!("-- Regulation sidecar (for Pramana) --");
    for r in &compiled.regulation {
        println!("  {} -> {}", r.rule, r.refs.join(", "));
    }
    println!("\n-- Warnings --");
    for w in &compiled.warnings {
        println!("  [{}] {}: {}", w.code, w.rule.as_deref().unwrap_or("-"), w.message);
    }

    // ── a source that does not typecheck ────────────────────────────────────
    println!("\n== typecheck a broken source ==");
    match LipiSource::from_toml(BAD).and_then(|s| compile(&s)) {
        Ok(_) => println!("  (unexpectedly compiled)"),
        Err(LipiError::Check(errors)) => {
            for e in errors {
                println!("  ERROR [{}] {}: {}", e.code, e.rule.as_deref().unwrap_or("-"), e.message);
            }
        }
        Err(e) => println!("  {e}"),
    }

    // ── diff two versions ───────────────────────────────────────────────────
    println!("\n== diff after tightening the agent refund cap ==");
    let tightened = GOOD.replace("max = 5000", "max = 2000");
    let new_compiled = compile(&LipiSource::from_toml(&tightened)?)?;
    let d = diff(&compiled.kavach, &new_compiled.kavach);
    println!("  added:   {:?}", d.added);
    println!("  removed: {:?}", d.removed);
    println!("  changed: {:?}", d.changed);

    Ok(())
}
