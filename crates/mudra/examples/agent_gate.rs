//! End-to-end demo of the Mudra action pillar.
//!
//! Run with: `cargo run -p mudra --example agent_gate`
//!
//! It creates an issuer and an agent, mints a scoped capability token, exercises
//! an allowed action, an out-of-scope action, and an attenuated token, then
//! exports and independently verifies the shared audit chain every decision was
//! written into.

use std::sync::Arc;

use chrono::{Duration, Utc};
use kavach_pq::{KavachKeyPair, SignedAuditChain, Signer, Verifier};
use mudra::{AgentIdentity, CapabilityToken, DispatchGuard, RevocationSet, Scope, ToolRequest};

// A tiny central policy: agents may use tools and read calendars; everything else
// is default-denied by the gate.
const POLICY: &str = r#"
[[policy]]
name = "allow_agent_tools"
description = "Permit governed agent tool calls"
effect = "permit"
priority = 10
conditions = [
    { action = "tools.*" },
]
"#;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // ── Issuer (the control plane) ──────────────────────────────────────────
    let issuer_kp = KavachKeyPair::generate()?;
    let issuer_signer = Signer::from_keypair(&issuer_kp, true);
    let issuer_bundle = issuer_kp.public_keys();
    let issuer_did = "did:web:niyam.example.com";

    // ── Agent identity ──────────────────────────────────────────────────────
    let agent = AgentIdentity::generate_key()?;
    println!("agent DID: {}", agent.did());
    println!(
        "DID document:\n{}\n",
        serde_json::to_string_pretty(&agent.did_document())?
    );

    // ── Mint a scoped capability token ──────────────────────────────────────
    let now = Utc::now();
    let token = CapabilityToken::issue(
        &issuer_signer,
        issuer_did,
        &agent.record(),
        vec![
            Scope::action("tools.email.*"),
            Scope::action("tools.calendar.read"),
        ],
        now,
        now + Duration::hours(1),
    )?;
    println!("minted token {} scoped to tools.email.* and tools.calendar.read", token.token_id());

    // ── The shared audit chain + the guard ──────────────────────────────────
    let node_kp = KavachKeyPair::generate()?;
    let node_bundle = node_kp.public_keys();
    let chain = Arc::new(SignedAuditChain::new(Signer::from_keypair(&node_kp, true)));
    let guard = DispatchGuard::new(POLICY, chain.clone(), issuer_bundle.clone(), RevocationSet::new())?;

    // ── 1. Allowed: in scope and permitted by policy ────────────────────────
    let d = guard.dispatch(&token, &ToolRequest::on("tools.email.send", "mailbox/support")).await?;
    println!("\n[1] tools.email.send  -> allowed={} verdict={} ({})", d.allowed, d.verdict, d.reason);

    // ── 2. Out of scope: the token does not grant this action ───────────────
    let d = guard.dispatch(&token, &ToolRequest::on("tools.payments.refund", "orders/ORD-1001")).await?;
    println!("[2] tools.payments.refund -> allowed={} verdict={} ({})", d.allowed, d.verdict, d.reason);

    // ── 3. Attenuate: narrow the token to email send only ───────────────────
    let attenuated = token.attenuate(
        &agent.signer(true),
        vec![Scope::action("tools.email.send")],
        now + Duration::minutes(30),
    )?;
    // calendar read was in the original scope but is narrowed away.
    let d = guard.dispatch(&attenuated, &ToolRequest::new("tools.calendar.read")).await?;
    println!("[3] tools.calendar.read (attenuated token) -> allowed={} verdict={} ({})", d.allowed, d.verdict, d.reason);
    // email send still works on the attenuated token.
    let d = guard.dispatch(&attenuated, &ToolRequest::on("tools.email.send", "mailbox/support")).await?;
    println!("[4] tools.email.send (attenuated token) -> allowed={} verdict={} ({})", d.allowed, d.verdict, d.reason);

    // ── Independently verify the audit chain ────────────────────────────────
    let entries = chain.entries();
    let verifier = Verifier::from_bundle(&node_bundle, true);
    kavach_pq::audit::verify_chain(&entries, &verifier)?;
    println!("\naudit chain: {} entries, independently verified OK", chain.len());

    Ok(())
}
