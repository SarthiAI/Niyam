//! The Niyam audit chain format: hash-linked, post-quantum-signed records.
//!
//! A faithful mirror of `kavach_pq::audit` and `kavach_pq::sign`. The byte layout
//! (field order, `Vec<u8>`-as-number-array, the `signed_at` RFC3339 form, the
//! trailing newline on export) reproduces what shipped Kavach writes, so a
//! Kavach-produced `.jsonl` round-trips losslessly and its signatures verify.
//!
//! See `conformance/SCHEMA-NOTES.md` §1 for the documented schema.

mod permit;
pub use permit::{PermitToken, SignedTokenEnvelope};

use crate::crypto::Verifier;
use crate::{hex_encode, Error, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// The cryptographic mode a chain was signed under.
///
/// Inferred per entry from whether the signed payload carries an Ed25519
/// signature; a chain must be uniformly one mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChainMode {
    /// ML-DSA-65 only.
    PqOnly,
    /// ML-DSA-65 + Ed25519.
    Hybrid,
}

impl ChainMode {
    /// Whether this is the hybrid mode.
    pub fn is_hybrid(self) -> bool {
        matches!(self, ChainMode::Hybrid)
    }

    /// Construct from the `hybrid: bool` flag used throughout the SDK surface.
    pub fn from_hybrid(hybrid: bool) -> Self {
        if hybrid {
            ChainMode::Hybrid
        } else {
            ChainMode::PqOnly
        }
    }
}

impl std::fmt::Display for ChainMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ChainMode::PqOnly => f.write_str("pq-only"),
            ChainMode::Hybrid => f.write_str("hybrid"),
        }
    }
}

/// A signed payload: the original data plus its cryptographic signature(s).
///
/// Field order mirrors `kavach_pq::sign::SignedPayload` exactly - it is part of
/// the byte contract.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedPayload {
    /// The original data that was signed (for audit entries, the JSON-encoded
    /// [`AuditEntry`] bytes). Serialized as a JSON array of byte integers.
    pub data: Vec<u8>,
    /// ML-DSA-65 signature over the composed message.
    pub ml_dsa_signature: Vec<u8>,
    /// Ed25519 signature over the composed message (present in hybrid mode).
    pub ed25519_signature: Option<Vec<u8>>,
    /// ID of the key used to sign.
    pub key_id: String,
    /// When the signature was created.
    pub signed_at: chrono::DateTime<chrono::Utc>,
    /// Replay-guard nonce (a UUID v4 string).
    pub nonce: String,
}

impl SignedPayload {
    /// The exact bytes the signatures are computed over.
    ///
    /// `data ++ nonce ++ signed_at.to_rfc3339()`, mirroring
    /// `kavach_pq::sign::compose_message`. Note `to_rfc3339()` is used here
    /// (emitting a `+00:00` offset), distinct from the `Z`-suffixed JSON form.
    pub fn signed_message(&self) -> Vec<u8> {
        let ts = self.signed_at.to_rfc3339();
        let mut message = Vec::with_capacity(self.data.len() + self.nonce.len() + ts.len());
        message.extend_from_slice(&self.data);
        message.extend_from_slice(self.nonce.as_bytes());
        message.extend_from_slice(ts.as_bytes());
        message
    }

    /// Verify this payload's signature(s) with the given verifier.
    pub fn verify(&self, verifier: &Verifier) -> Result<()> {
        let message = self.signed_message();
        verifier.verify_message(
            &message,
            &self.ml_dsa_signature,
            self.ed25519_signature.as_deref(),
        )
    }

    /// The mode inferred from this payload (hybrid iff an Ed25519 signature is present).
    pub fn mode(&self) -> ChainMode {
        ChainMode::from_hybrid(self.ed25519_signature.is_some())
    }
}

/// A single entry in the signed audit chain.
///
/// Field order mirrors `kavach_pq::audit::SignedAuditEntry`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedAuditEntry {
    /// Index in the chain (0-based).
    pub index: u64,
    /// Hash of the previous entry (`"genesis"` for index 0).
    pub previous_hash: String,
    /// The signed audit data.
    pub signed_payload: SignedPayload,
    /// Hash of this entry.
    pub entry_hash: String,
}

impl SignedAuditEntry {
    /// The cryptographic mode this entry was signed under.
    pub fn mode(&self) -> ChainMode {
        self.signed_payload.mode()
    }

    /// Recompute this entry's chain hash from its contents.
    pub fn recompute_entry_hash(&self) -> String {
        compute_chain_hash(self.index, &self.previous_hash, &self.signed_payload)
    }

    /// Decode the typed [`AuditEntry`] carried in `signed_payload.data`.
    ///
    /// Convenience for the read side; the chain round-trip itself treats `data`
    /// as opaque bytes.
    pub fn decode_entry(&self) -> Result<AuditEntry> {
        serde_json::from_slice(&self.signed_payload.data)
            .map_err(|e| Error::Serialization(format!("decode audit entry: {e}")))
    }
}

/// A single audit log entry recording a gate evaluation (the typed view of
/// `signed_payload.data`). Mirrors `kavach_core::audit::AuditEntry`.
///
/// UUID fields are modeled as `String` (their canonical serialized form), so the
/// type round-trips byte-for-byte without pulling the `uuid` crate.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    /// Unique entry ID (UUID).
    pub id: String,
    /// The evaluation this entry records (UUID).
    pub evaluation_id: String,
    /// When the evaluation occurred.
    pub timestamp: chrono::DateTime<chrono::Utc>,
    /// Who attempted the action.
    pub principal_id: String,
    /// What action was attempted.
    pub action_name: String,
    /// What resource was targeted.
    pub resource: Option<String>,
    /// The verdict: `"permit"`, `"refuse"`, or `"invalidate"`.
    pub verdict: String,
    /// Details of the verdict.
    pub verdict_detail: String,
    /// The evaluator that determined the verdict.
    pub decided_by: Option<String>,
    /// Session ID (UUID).
    pub session_id: String,
    /// IP address of the caller.
    pub ip: Option<String>,
    /// Full context snapshot (optional, for forensics).
    pub context_snapshot: Option<serde_json::Value>,
}

/// Compute the SHA-256 chain hash for an entry, mirroring
/// `kavach_pq::audit::compute_chain_hash`.
pub(crate) fn compute_chain_hash(
    index: u64,
    previous_hash: &str,
    payload: &SignedPayload,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(index.to_le_bytes());
    hasher.update(previous_hash.as_bytes());
    hasher.update(&payload.data);
    hasher.update(&payload.ml_dsa_signature);
    if let Some(ed_sig) = &payload.ed25519_signature {
        hasher.update(ed_sig);
    }
    hasher.update(payload.nonce.as_bytes());
    hasher.update(payload.signed_at.to_rfc3339().as_bytes());
    hex_encode(&hasher.finalize())
}

/// Inspect a sequence of entries and return the chain's uniform mode.
///
/// `Ok(None)` for an empty slice. Any mode mix is an [`Error::ChainBroken`]
/// naming the first inconsistent index, mirroring `kavach_pq::audit::detect_mode`.
pub fn detect_mode(entries: &[SignedAuditEntry]) -> Result<Option<ChainMode>> {
    let mut mode: Option<ChainMode> = None;
    for entry in entries {
        let entry_mode = entry.mode();
        match mode {
            None => mode = Some(entry_mode),
            Some(m) if m != entry_mode => {
                return Err(Error::ChainBroken {
                    index: entry.index,
                    reason: format!(
                        "chain mode inconsistent: started as {m}, entry is {entry_mode} (possible splice)"
                    ),
                });
            }
            Some(_) => {}
        }
    }
    Ok(mode)
}

/// Serialize entries as newline-delimited JSON (one entry per line, trailing
/// newline included), mirroring `kavach_pq::audit::export_jsonl`.
pub fn export_jsonl(entries: &[SignedAuditEntry]) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(entries.len() * 256);
    for e in entries {
        let line = serde_json::to_string(e)
            .map_err(|err| Error::Serialization(format!("export: {err}")))?;
        buf.extend_from_slice(line.as_bytes());
        buf.push(b'\n');
    }
    Ok(buf)
}

/// Parse newline-delimited JSON into entries. Blank lines are skipped; parse
/// errors report the 0-based entry index, mirroring `kavach_pq::audit::parse_jsonl`.
pub fn parse_jsonl(data: &[u8]) -> Result<Vec<SignedAuditEntry>> {
    let mut entries: Vec<SignedAuditEntry> = Vec::new();
    for line in data.split(|b| *b == b'\n') {
        if line.is_empty() || line.iter().all(|b| b.is_ascii_whitespace()) {
            continue;
        }
        let entry: SignedAuditEntry = serde_json::from_slice(line).map_err(|e| {
            Error::Serialization(format!("parse failed at entry #{}: {e}", entries.len()))
        })?;
        entries.push(entry);
    }
    Ok(entries)
}

/// Verify the integrity of an audit chain, mirroring `kavach_pq::audit::verify_chain`.
///
/// Checks, in order: mode consistency; verifier/chain mode parity (downgrade
/// guard); per entry the index, the back-link, the signature, and the entry hash.
pub fn verify_chain(entries: &[SignedAuditEntry], verifier: &Verifier) -> Result<()> {
    let chain_mode = detect_mode(entries)?;
    let verifier_mode = ChainMode::from_hybrid(verifier.is_hybrid());
    if let Some(cm) = chain_mode {
        if cm != verifier_mode {
            return Err(Error::ChainBroken {
                index: 0,
                reason: format!(
                    "verifier/chain mode mismatch: chain is {cm}, verifier is {verifier_mode}"
                ),
            });
        }
    }

    let mut expected_hash = "genesis".to_string();

    for (i, entry) in entries.iter().enumerate() {
        if entry.index != i as u64 {
            return Err(Error::ChainBroken {
                index: i as u64,
                reason: format!("expected index {}, got {}", i, entry.index),
            });
        }

        if entry.previous_hash != expected_hash {
            return Err(Error::ChainBroken {
                index: entry.index,
                reason: format!(
                    "hash chain broken: expected '{}', got '{}'",
                    expected_hash, entry.previous_hash
                ),
            });
        }

        entry
            .signed_payload
            .verify(verifier)
            .map_err(|e| Error::ChainBroken {
                index: entry.index,
                reason: format!("signature verification failed: {e}"),
            })?;

        let computed = entry.recompute_entry_hash();
        if computed != entry.entry_hash {
            return Err(Error::ChainBroken {
                index: entry.index,
                reason: "entry hash mismatch".into(),
            });
        }

        expected_hash = entry.entry_hash.clone();
    }

    Ok(())
}
