//! The conformance suite: the mechanism that keeps `niyam-types` in lockstep
//! with shipped Kavach 0.1.2. Every test runs against real Kavach-produced
//! fixtures under `conformance/fixtures/` (see that dir's README for provenance).
//!
//! Covers spec §7.2 (audit + permit), §7.3 (principal adapter), §7.4 (policy).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use niyam_types::audit::{
    detect_mode, export_jsonl, parse_jsonl, verify_chain, ChainMode, PermitToken, SignedAuditEntry,
};
use niyam_types::crypto::{PublicKeyBundle, Verifier};
use niyam_types::policy::{Condition, Effect, PolicySet};
use niyam_types::principal::{
    DeviceFingerprint, GeoLocation, Principal, PrincipalKind, TrustContext, CLAIMS_METADATA_KEY,
};

// ── fixture loading ─────────────────────────────────────────────────────────

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance/fixtures")
}

fn read_bytes(rel: &str) -> Vec<u8> {
    let p = fixtures().join(rel);
    std::fs::read(&p).unwrap_or_else(|e| panic!("missing fixture {}: {e}", p.display()))
}

fn read_string(rel: &str) -> String {
    let p = fixtures().join(rel);
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("missing fixture {}: {e}", p.display()))
}

fn load_bundle() -> PublicKeyBundle {
    serde_json::from_slice(&read_bytes("bundle.json")).expect("parse bundle.json")
}

const CHAINS: &[(&str, bool)] = &[
    ("audit/chain_hybrid.jsonl", true),
    ("audit/chain_pqonly.jsonl", false),
];

const POLICIES: &[&str] = &["kavach_example", "e2e_kavach_policies", "e2e_hard_policies"];

// ── §7.2 audit chain conformance ────────────────────────────────────────────

#[test]
fn audit_lossless_roundtrip_whole_file_and_per_line() {
    for (path, _) in CHAINS {
        let bytes = read_bytes(path);
        let entries = parse_jsonl(&bytes).expect("parse jsonl");
        assert!(!entries.is_empty(), "{path} parsed empty");

        // Whole-file round trip is byte-identical.
        let reser = export_jsonl(&entries).expect("export jsonl");
        assert_eq!(reser, bytes, "{path}: whole-file round trip not byte-identical");

        // Each line round-trips byte-identically too.
        for (i, line) in bytes.split(|b| *b == b'\n').enumerate() {
            if line.is_empty() {
                continue;
            }
            let entry: SignedAuditEntry =
                serde_json::from_slice(line).unwrap_or_else(|e| panic!("{path} line {i}: {e}"));
            let out = serde_json::to_vec(&entry).expect("reserialize entry");
            assert_eq!(out, line, "{path}: line {i} not byte-identical");
        }
    }
}

#[test]
fn audit_signature_verification_succeeds() {
    let bundle = load_bundle();
    for (path, hybrid) in CHAINS {
        let entries = parse_jsonl(&read_bytes(path)).expect("parse");
        let verifier = Verifier::from_bundle(&bundle, *hybrid);
        verify_chain(&entries, &verifier)
            .unwrap_or_else(|e| panic!("{path}: honest chain must verify, got {e}"));

        // Sanity: detected mode matches the expected one.
        let expected = ChainMode::from_hybrid(*hybrid);
        assert_eq!(detect_mode(&entries).unwrap(), Some(expected), "{path} mode");
    }
}

#[test]
fn audit_tamper_payload_is_rejected() {
    let bundle = load_bundle();
    for (path, hybrid) in CHAINS {
        let mut entries = parse_jsonl(&read_bytes(path)).expect("parse");
        let verifier = Verifier::from_bundle(&bundle, *hybrid);
        // Flip one byte of entry 1's signed data.
        entries[1].signed_payload.data[0] ^= 0xff;
        assert!(
            verify_chain(&entries, &verifier).is_err(),
            "{path}: tampered payload must fail"
        );
    }
}

#[test]
fn audit_tamper_signature_is_rejected() {
    let bundle = load_bundle();
    for (path, hybrid) in CHAINS {
        let mut entries = parse_jsonl(&read_bytes(path)).expect("parse");
        let verifier = Verifier::from_bundle(&bundle, *hybrid);
        // Flip one byte of entry 0's ML-DSA signature.
        entries[0].signed_payload.ml_dsa_signature[10] ^= 0x01;
        assert!(
            verify_chain(&entries, &verifier).is_err(),
            "{path}: tampered signature must fail"
        );
    }
}

#[test]
fn audit_downgrade_guard_both_directions() {
    let bundle = load_bundle();

    // Hybrid chain under a PQ-only verifier → reject.
    let hybrid_entries = parse_jsonl(&read_bytes("audit/chain_hybrid.jsonl")).unwrap();
    let pq_verifier = Verifier::from_bundle(&bundle, false);
    let err = verify_chain(&hybrid_entries, &pq_verifier)
        .expect_err("PQ-only verifier must reject a hybrid chain");
    let msg = err.to_string();
    assert!(
        msg.contains("mode mismatch") || msg.contains("verifier/chain"),
        "expected mode-mismatch error, got: {msg}"
    );

    // PQ-only chain under a hybrid verifier → reject.
    let pq_entries = parse_jsonl(&read_bytes("audit/chain_pqonly.jsonl")).unwrap();
    let hybrid_verifier = Verifier::from_bundle(&bundle, true);
    assert!(
        verify_chain(&pq_entries, &hybrid_verifier).is_err(),
        "hybrid verifier must reject a PQ-only chain"
    );

    // A spliced mixed-mode chain is rejected up front by detect_mode.
    let mut spliced = hybrid_entries.clone();
    spliced[1].signed_payload.ed25519_signature = None;
    let err = detect_mode(&spliced).expect_err("mixed-mode chain must be rejected");
    assert!(
        err.to_string().contains("chain mode inconsistent"),
        "expected mixed-mode rejection, got: {err}"
    );
}

#[test]
fn audit_chain_continuity_validates_and_detects_breaks() {
    let bundle = load_bundle();
    for (path, hybrid) in CHAINS {
        let verifier = Verifier::from_bundle(&bundle, *hybrid);

        // Broken back-link.
        let mut entries = parse_jsonl(&read_bytes(path)).expect("parse");
        entries[2].previous_hash = "deadbeef".into();
        let err = verify_chain(&entries, &verifier).expect_err("broken link must fail");
        assert!(
            err.to_string().contains("hash chain broken"),
            "{path}: expected hash-chain error, got {err}"
        );

        // Broken index sequence.
        let mut entries = parse_jsonl(&read_bytes(path)).expect("parse");
        entries[1].index = 99;
        assert!(
            verify_chain(&entries, &verifier).is_err(),
            "{path}: bad index must fail"
        );

        // Broken entry hash.
        let mut entries = parse_jsonl(&read_bytes(path)).expect("parse");
        entries[0].entry_hash = "0".repeat(64);
        assert!(
            verify_chain(&entries, &verifier).is_err(),
            "{path}: bad entry hash must fail"
        );
    }
}

#[test]
fn audit_parse_jsonl_skips_blanks_and_reports_entry_index() {
    let blob = read_bytes("audit/chain_hybrid.jsonl");
    let n = parse_jsonl(&blob).unwrap().len();

    // Leading/trailing blank lines are skipped.
    let mut with_blanks = Vec::new();
    with_blanks.extend_from_slice(b"\n");
    with_blanks.extend_from_slice(&blob);
    with_blanks.extend_from_slice(b"\n\n");
    assert_eq!(parse_jsonl(&with_blanks).unwrap().len(), n);

    // A corrupted second line reports entry #1.
    let mut garbled = blob.clone();
    let first_nl = garbled.iter().position(|b| *b == b'\n').unwrap();
    garbled[first_nl + 5] = b'@';
    let err = parse_jsonl(&garbled).expect_err("garbled line must error");
    assert!(
        err.to_string().contains("entry #1"),
        "error should name the entry index, got: {err}"
    );
}

// ── §7.2 permit conformance ─────────────────────────────────────────────────

fn load_permit(rel: &str) -> PermitToken {
    serde_json::from_slice(&read_bytes(rel)).expect("parse permit")
}

#[test]
fn permit_lossless_roundtrip() {
    for rel in ["permit/permit_hybrid.json", "permit/permit_pqonly.json"] {
        let bytes = read_bytes(rel);
        let token: PermitToken = serde_json::from_slice(&bytes).expect("parse");
        let out = serde_json::to_vec(&token).expect("reserialize");
        assert_eq!(out, bytes, "{rel}: permit round trip not byte-identical");
    }
}

#[test]
fn permit_signature_verifies() {
    let bundle = load_bundle();

    let hybrid = load_permit("permit/permit_hybrid.json");
    hybrid
        .verify(
            &bundle.ml_dsa_verifying_key,
            Some(&bundle.ed25519_verifying_key),
            true,
        )
        .expect("hybrid permit must verify");

    let pqonly = load_permit("permit/permit_pqonly.json");
    pqonly
        .verify(&bundle.ml_dsa_verifying_key, None, false)
        .expect("pq-only permit must verify");
}

#[test]
fn permit_tamper_is_rejected() {
    let bundle = load_bundle();

    // Tamper the action_name → canonical bytes change → ML-DSA fails.
    let mut t = load_permit("permit/permit_pqonly.json");
    t.action_name = "delete_all_users".into();
    assert!(
        t.verify(&bundle.ml_dsa_verifying_key, None, false).is_err(),
        "action_name tamper must fail"
    );

    // Tamper a byte of the signature envelope.
    let mut t = load_permit("permit/permit_pqonly.json");
    if let Some(sig) = t.signature.as_mut() {
        let mid = sig.len() / 2;
        sig[mid] ^= 0x01;
    }
    assert!(
        t.verify(&bundle.ml_dsa_verifying_key, None, false).is_err(),
        "envelope tamper must fail"
    );
}

#[test]
fn permit_downgrade_guard_both_directions() {
    let bundle = load_bundle();

    // Hybrid permit checked as PQ-only → algorithm mismatch.
    let hybrid = load_permit("permit/permit_hybrid.json");
    assert!(
        hybrid
            .verify(&bundle.ml_dsa_verifying_key, None, false)
            .is_err(),
        "PQ-only verification must reject a hybrid permit"
    );

    // PQ-only permit checked as hybrid → algorithm mismatch.
    let pqonly = load_permit("permit/permit_pqonly.json");
    assert!(
        pqonly
            .verify(
                &bundle.ml_dsa_verifying_key,
                Some(&bundle.ed25519_verifying_key),
                true
            )
            .is_err(),
        "hybrid verification must reject a PQ-only permit"
    );
}

// ── §7.3 principal adapter conformance ──────────────────────────────────────

fn sample_principal() -> Principal {
    let mut claims = BTreeMap::new();
    claims.insert("department".to_string(), serde_json::json!("payments"));
    claims.insert("tier".to_string(), serde_json::json!(3));
    Principal {
        id: "agent-alice".into(),
        kind: PrincipalKind::Agent,
        roles: vec!["support_agent".into(), "refund_issuer".into()],
        claims,
        credentials_issued_at: chrono::DateTime::from_timestamp(1_700_000_000, 0).unwrap(),
        display_name: Some("Alice (agent)".into()),
        trust: TrustContext {
            session_id: "67e55044-10b1-426f-9247-bb680e5fe0c8".into(),
            session_started_at: chrono::DateTime::from_timestamp(1_700_000_500, 0).unwrap(),
            action_count: 12,
            origin_ip: Some("198.51.100.10".into()),
            current_ip: Some("203.0.113.55".into()), // differs → would trip geo_drift
            origin_device: Some(DeviceFingerprint {
                hash: "device-origin-abc".into(),
                description: Some("laptop".into()),
            }),
            current_device: Some(DeviceFingerprint {
                hash: "device-current-xyz".into(), // differs → would trip device_drift
                description: None,
            }),
            origin_geo: Some(GeoLocation {
                country_code: "IN".into(),
                region: Some("KA".into()),
                city: Some("Bengaluru".into()),
                latitude: Some(12.97),
                longitude: Some(77.59),
            }),
            current_geo: Some(GeoLocation {
                country_code: "US".into(),
                region: None,
                city: Some("New York".into()),
                latitude: Some(40.71),
                longitude: Some(-74.0),
            }),
        },
    }
}

#[test]
fn principal_adapter_is_lossless_roundtrip() {
    let original = sample_principal();
    let identity = original.to_kavach_identity();
    let recovered = Principal::from_kavach_identity(&identity);
    assert_eq!(original, recovered, "principal adapter must be lossless");
}

#[test]
fn principal_drift_signals_land_where_kavach_reads_them() {
    let p = sample_principal();
    let id = p.to_kavach_identity();

    // GeoLocationDrift reads session.origin_ip vs environment.ip; they must
    // arrive split (origin in session, current in environment) and differ.
    assert_eq!(id.session.origin_ip.as_deref(), Some("198.51.100.10"));
    assert_eq!(id.environment.ip.as_deref(), Some("203.0.113.55"));
    assert_ne!(id.session.origin_ip, id.environment.ip);

    // DeviceDrift reads session.origin_device vs environment.device.
    assert_eq!(id.session.origin_device.as_ref().unwrap().hash, "device-origin-abc");
    assert_eq!(id.environment.device.as_ref().unwrap().hash, "device-current-xyz");

    // GeoLocationDrift tolerant path reads session.origin_geo + environment.geo.
    assert_eq!(id.session.origin_geo.as_ref().unwrap().country_code, "IN");
    assert_eq!(id.environment.geo.as_ref().unwrap().country_code, "US");

    // SessionAgeDrift / BehaviorDrift read session.started_at + session.action_count.
    assert_eq!(id.session.action_count, 12);
    assert_eq!(id.session.started_at, p.trust.session_started_at);

    // Claims are parked in metadata (no Kavach principal-claims field in 0.1.2).
    assert!(id.metadata.contains_key(CLAIMS_METADATA_KEY));
}

#[test]
fn principal_kavach_identity_serializes_with_kavach_field_names() {
    let id = sample_principal().to_kavach_identity();
    let v: serde_json::Value = serde_json::to_value(&id).unwrap();
    // The shapes Kavach's ActionContext deserializes.
    assert!(v["principal"]["id"].is_string());
    assert_eq!(v["principal"]["kind"], "agent"); // snake_case
    assert!(v["session"]["session_id"].is_string());
    assert!(v["session"]["origin_ip"].is_string());
    assert!(v["environment"]["ip"].is_string());
}

#[test]
fn principal_kind_serializes_snake_case() {
    for (kind, wire) in [
        (PrincipalKind::User, "\"user\""),
        (PrincipalKind::Agent, "\"agent\""),
        (PrincipalKind::Service, "\"service\""),
        (PrincipalKind::Scheduler, "\"scheduler\""),
        (PrincipalKind::External, "\"external\""),
    ] {
        assert_eq!(serde_json::to_string(&kind).unwrap(), wire);
    }
}

// ── §7.4 policy conformance ─────────────────────────────────────────────────

#[test]
fn policy_parses_and_matches_kavach_canonical_json() {
    for name in POLICIES {
        let toml = read_string(&format!("policy/{name}.toml"));
        let kavach_json = read_string(&format!("policy/{name}.kavach.json"));

        // 1. Parse must succeed (completeness: deny_unknown_fields would error
        //    on any construct the model can't represent).
        let set = PolicySet::from_toml(&toml)
            .unwrap_or_else(|e| panic!("{name}: niyam-types failed to parse: {e}"));
        assert!(!set.policies.is_empty(), "{name}: parsed empty");

        // 2. Byte-for-byte equivalence with what REAL Kavach emits from the same
        //    TOML. This is the cross-model anchor.
        let our_json = set.to_json().expect("emit json");
        assert_eq!(
            our_json,
            kavach_json.trim_end(),
            "{name}: niyam-types JSON diverges from Kavach's canonical JSON"
        );

        // 3. Idempotent re-parse (JSON and TOML round trips are semantically stable).
        let from_json = PolicySet::from_json(&our_json).expect("reparse json");
        assert_eq!(from_json, set, "{name}: json re-parse changed the model");
        let from_toml = PolicySet::from_toml(&set.to_toml().expect("emit toml")).expect("reparse toml");
        assert_eq!(from_toml, set, "{name}: toml round trip changed the model");
    }
}

#[test]
fn policy_completeness_rejects_unknown_constructs_loudly() {
    // Unknown top-level key.
    assert!(PolicySet::from_toml("policiez = []").is_err());

    // Unknown policy field.
    let bad_field = r#"
[[policy]]
name = "x"
effect = "permit"
conditions = []
bogus_field = true
"#;
    assert!(
        PolicySet::from_toml(bad_field).is_err(),
        "unknown policy field must be rejected (no silent drop)"
    );

    // Unknown condition variant.
    let bad_cond = r#"
[[policy]]
name = "x"
effect = "permit"
conditions = [{ idnetity_kind = "agent" }]
"#;
    assert!(
        PolicySet::from_toml(bad_cond).is_err(),
        "misspelled condition must be rejected (no silent drop)"
    );

    // Unknown effect value.
    let bad_effect = r#"
[[policy]]
name = "x"
effect = "maybe"
conditions = []
"#;
    assert!(PolicySet::from_toml(bad_effect).is_err());
}

#[test]
fn policy_model_covers_every_condition_variant() {
    // A kitchen-sink policy that exercises all 11 condition variants parses,
    // and each maps to the expected typed variant.
    let toml = r#"
[[policy]]
name = "kitchen_sink"
effect = "permit"
priority = 7
description = "every variant"
conditions = [
    { identity_role = "support_agent" },
    { identity_kind = "agent" },
    { identity_id = "payment-service" },
    { action = "issue_refund" },
    { resource = "production/*" },
    { param_max = { field = "amount", max = 5000.0 } },
    { param_min = { field = "amount", min = 1.0 } },
    { param_in = { field = "currency", values = ["INR", "USD"] } },
    { rate_limit = { max = 50, window = "24h" } },
    { session_age_max = "4h" },
    { time_window = "09:00-18:00 Asia/Kolkata" },
]
"#;
    let set = PolicySet::from_toml(toml).expect("kitchen sink parses");
    let conds = &set.policies[0].conditions;
    assert_eq!(conds.len(), 11);
    assert!(matches!(conds[0], Condition::IdentityRole(_)));
    assert!(matches!(conds[1], Condition::IdentityKind(PrincipalKind::Agent)));
    assert!(matches!(conds[5], Condition::ParamMax { .. }));
    assert!(matches!(conds[7], Condition::ParamIn { .. }));
    assert!(matches!(conds[9], Condition::SessionAgeMax(_)));
    assert!(matches!(conds[10], Condition::TimeWindow(_)));
    assert_eq!(set.policies[0].effect, Effect::Permit);
    assert_eq!(set.policies[0].priority, 7);
}
