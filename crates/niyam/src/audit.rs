//! The one shared post-quantum audit chain, bounded in memory.
//!
//! Niyam builds the chain from its keypair and injects it into Marg. The chain owns
//! the signer, so every append (Marg's gate verdicts included) is signed under
//! Niyam's key. It is a Kavach [`ManagedAuditChain`]: it keeps a recent window in
//! memory and durably evicts older entries to a disk sink under a retention policy,
//! so a long-running gateway grows disk, not resident memory. Because a managed
//! chain's sink is opaque to Marg (Marg only ever sees the resident tail), the host
//! owns full-chain export: `export_jsonl` drains the resident window to the sink and
//! reads the whole chain (sink prefix plus tail) back from genesis.

use std::path::PathBuf;
use std::sync::Arc;

use kavach_pq::audit::{parse_jsonl, verify_chain, verify_chain_from};
use kavach_pq::{KavachKeyPair, ManagedAuditChain, RetentionPolicy, Signer, Verifier};

/// An incremental slice of the audit chain to push to the control plane: the
/// entries after `from_index`, the hash they chain from, and the node's own
/// verification of just this slice (P13).
pub struct AuditSegment {
    /// Index of the first entry in this segment (== entries already pushed).
    pub from_index: u64,
    /// The `entry_hash` this segment chains from (empty when `from_index == 0`).
    pub previous_hash: String,
    /// The segment as JSONL (the exact stored lines, unchanged).
    pub jsonl: String,
    /// Number of entries in this segment.
    pub segment_len: u64,
    /// The node's total chain length.
    pub total: u64,
    /// The node's own verification of this segment.
    pub verified: bool,
}

pub struct AuditPlane {
    chain: Arc<ManagedAuditChain>,
    keypair: KavachKeyPair,
    hybrid: bool,
    /// The on-disk JSONL the chain evicts old entries to. Draining then reading this
    /// file yields the full chain from genesis for export and verification.
    sink_path: PathBuf,
}

impl AuditPlane {
    /// Load the node's signing keypair from `keypair_path` (or generate + save it
    /// there on first run), then build the shared bounded-memory chain from its
    /// signer, evicting old entries to `sink_path`. The sink starts fresh so it
    /// matches this run's genesis. When `keypair_path` is None the key is ephemeral.
    pub fn new(hybrid: bool, keypair_path: Option<&str>, sink_path: PathBuf) -> anyhow::Result<Self> {
        let keypair = match keypair_path {
            Some(path) if std::path::Path::new(path).exists() => KavachKeyPair::load_from_file(path)
                .map_err(|e| anyhow::anyhow!("loading audit keypair {path}: {e}"))?,
            Some(path) => {
                let kp = KavachKeyPair::generate()
                    .map_err(|e| anyhow::anyhow!("generating audit keypair: {e}"))?;
                kp.save_to_file(path)
                    .map_err(|e| anyhow::anyhow!("saving audit keypair {path}: {e}"))?;
                kp
            }
            None => KavachKeyPair::generate()
                .map_err(|e| anyhow::anyhow!("generating audit keypair: {e}"))?,
        };
        if let Some(parent) = sink_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::remove_file(&sink_path);
        let signer = Signer::from_keypair(&keypair, hybrid);
        let chain = Arc::new(ManagedAuditChain::with_file_sink(
            signer,
            &sink_path,
            RetentionPolicy::default(),
        ));
        Ok(Self { chain, keypair, hybrid, sink_path })
    }

    /// The managed chain to inject into Marg via `with_managed_audit_chain`.
    pub fn chain(&self) -> Arc<ManagedAuditChain> {
        self.chain.clone()
    }

    /// The public verification bundle as JSON, to hand to the control plane at
    /// enrollment so the centre can independently re-verify pushed chains. Public
    /// key material only.
    pub fn public_bundle_json(&self) -> anyhow::Result<String> {
        serde_json::to_string(&self.keypair.public_keys())
            .map_err(|e| anyhow::anyhow!("serializing public bundle: {e}"))
    }

    pub fn hybrid(&self) -> bool {
        self.hybrid
    }

    /// The full chain as JSONL, from genesis. Drains the resident window to the disk
    /// sink first (a race-free snapshot), then reads the whole sink file back.
    pub fn export_jsonl(&self) -> anyhow::Result<Vec<u8>> {
        self.chain
            .drain()
            .map_err(|e| anyhow::anyhow!("draining audit chain to sink: {e}"))?;
        match std::fs::read(&self.sink_path) {
            Ok(bytes) => Ok(bytes),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(anyhow::anyhow!(
                "reading audit sink {}: {e}",
                self.sink_path.display()
            )),
        }
    }

    /// Verify the full chain (sink prefix plus tail) against the node's identity.
    pub fn verify(&self) -> anyhow::Result<()> {
        let bytes = self.export_jsonl()?;
        if bytes.is_empty() {
            return Ok(());
        }
        let entries =
            parse_jsonl(&bytes).map_err(|e| anyhow::anyhow!("parsing audit chain: {e}"))?;
        let verifier = Verifier::from_bundle(&self.keypair.public_keys(), self.hybrid);
        verify_chain(&entries, &verifier)
            .map_err(|e| anyhow::anyhow!("verifying audit chain: {e}"))?;
        Ok(())
    }

    /// The slice of the chain after `from_index`, for an incremental push, capped at
    /// `max_entries` so a single push body stays bounded even when the backlog is huge
    /// (P15: an uncapped initial sync of a busy gateway overflowed the control-plane
    /// body limit and 413'd, and the node could never catch up). Reads the full chain
    /// from the sink (local I/O) but serializes, verifies, and returns only the capped
    /// slice, so the network body and the signature verification are O(chunk). The
    /// returned `total` is the full chain length, so the caller knows how far behind it
    /// still is and keeps draining chunk by chunk. Verification uses `verify_chain` for
    /// a genesis-anchored chunk and `verify_chain_from` for a mid-chain segment.
    pub fn export_segment(&self, from_index: u64, max_entries: usize) -> anyhow::Result<AuditSegment> {
        let bytes = self.export_jsonl()?;
        let text = String::from_utf8(bytes.clone())
            .map_err(|e| anyhow::anyhow!("audit jsonl not utf8: {e}"))?;
        let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
        let total = lines.len() as u64;
        let entries = parse_jsonl(&bytes).map_err(|e| anyhow::anyhow!("parsing audit chain: {e}"))?;
        // A cursor past the end (e.g. after a fresh-genesis restart) means "start over".
        let start = if from_index > total { 0 } else { from_index } as usize;
        if start as u64 >= total {
            return Ok(AuditSegment {
                from_index: start as u64,
                previous_hash: String::new(),
                jsonl: String::new(),
                segment_len: 0,
                total,
                verified: true,
            });
        }
        let end = (start + max_entries.max(1)).min(total as usize);
        let previous_hash = if start == 0 {
            String::new()
        } else {
            entries[start - 1].entry_hash.clone()
        };
        let seg_jsonl = {
            let mut s = lines[start..end].join("\n");
            s.push('\n');
            s
        };
        let verifier = Verifier::from_bundle(&self.keypair.public_keys(), self.hybrid);
        let verified = if start == 0 {
            verify_chain(&entries[..end], &verifier).is_ok()
        } else {
            verify_chain_from(&entries[start..end], &verifier, &previous_hash).is_ok()
        };
        Ok(AuditSegment {
            from_index: start as u64,
            previous_hash,
            jsonl: seg_jsonl,
            segment_len: (end - start) as u64,
            total,
            verified,
        })
    }

    pub fn len(&self) -> u64 {
        self.chain.len()
    }

    /// A snapshot of the bounded chain's counters (resident window, evictions, sink
    /// health), for observability into whether memory is staying bounded.
    pub fn stats(&self) -> kavach_pq::ManagedStats {
        self.chain.stats()
    }
}
