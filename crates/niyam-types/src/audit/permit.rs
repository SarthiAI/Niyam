//! The signed permit token (the "permission slip") and its envelope.
//!
//! Mirrors `kavach_core::verdict::PermitToken` and
//! `kavach_pq::token::{SignedTokenEnvelope, PqTokenSigner}`. The permit signs
//! [`PermitToken::canonical_bytes`] - a layout distinct from the audit chain's
//! `compose_message` (no nonce, no RFC3339; raw UUID bytes and unix seconds).
//!
//! See `conformance/SCHEMA-NOTES.md` §2.

use crate::crypto::{ed25519_verify, ml_dsa_verify};
use crate::{uuid_str_to_bytes, Error, Result};
use serde::{Deserialize, Serialize};

const ALG_PQ_ONLY: &str = "ml-dsa-65";
const ALG_HYBRID: &str = "ml-dsa-65+ed25519";

/// Proof that the gate issued a Permit. Field order mirrors Kavach.
///
/// UUID fields are modeled as `String` (canonical serialized form); the raw 16
/// bytes are recovered on demand for [`Self::canonical_bytes`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PermitToken {
    /// Unique token ID (UUID).
    pub token_id: String,
    /// Which evaluation produced this permit (UUID).
    pub evaluation_id: String,
    /// When the permit was issued.
    pub issued_at: chrono::DateTime<chrono::Utc>,
    /// When the permit expires.
    pub expires_at: chrono::DateTime<chrono::Utc>,
    /// The action this permit is for.
    pub action_name: String,
    /// The signature envelope bytes (a JSON [`SignedTokenEnvelope`]), if signed.
    pub signature: Option<Vec<u8>>,
}

impl PermitToken {
    /// The canonical signable bytes, mirroring `PermitToken::canonical_bytes`:
    ///
    /// `token_id(16) ++ evaluation_id(16) ++ issued_at.timestamp() le i64(8) ++
    /// expires_at.timestamp() le i64(8) ++ action_name`.
    ///
    /// Excludes `signature`. Errors only if a UUID field is malformed.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        let token_id = uuid_str_to_bytes(&self.token_id)?;
        let evaluation_id = uuid_str_to_bytes(&self.evaluation_id)?;
        let mut buf = Vec::with_capacity(16 + 16 + 8 + 8 + self.action_name.len());
        buf.extend_from_slice(&token_id);
        buf.extend_from_slice(&evaluation_id);
        buf.extend_from_slice(&self.issued_at.timestamp().to_le_bytes());
        buf.extend_from_slice(&self.expires_at.timestamp().to_le_bytes());
        buf.extend_from_slice(self.action_name.as_bytes());
        Ok(buf)
    }

    /// Parse the embedded signature envelope, if present.
    pub fn envelope(&self) -> Result<Option<SignedTokenEnvelope>> {
        match &self.signature {
            None => Ok(None),
            Some(bytes) => {
                let env = serde_json::from_slice(bytes)
                    .map_err(|e| Error::Serialization(format!("token envelope parse: {e}")))?;
                Ok(Some(env))
            }
        }
    }

    /// Verify this token's signature against the given verifying keys.
    ///
    /// `hybrid` selects the expected mode and enforces the same algorithm
    /// downgrade guard as `PqTokenSigner::verify`: a hybrid verifier rejects a
    /// PQ-only envelope and vice versa. `ed25519_verifying_key` is required in
    /// hybrid mode.
    pub fn verify(
        &self,
        ml_dsa_verifying_key: &[u8],
        ed25519_verifying_key: Option<&[u8]>,
        hybrid: bool,
    ) -> Result<()> {
        let envelope = self
            .envelope()?
            .ok_or_else(|| Error::Verification("permit token has no signature".into()))?;

        let envelope_is_hybrid = envelope.algorithm == ALG_HYBRID;
        if hybrid && !envelope_is_hybrid {
            return Err(Error::Verification(format!(
                "hybrid verifier rejects non-hybrid algorithm '{}'",
                envelope.algorithm
            )));
        }
        if !hybrid && envelope.algorithm != ALG_PQ_ONLY {
            return Err(Error::Verification(format!(
                "PQ-only verifier expected '{ALG_PQ_ONLY}', got '{}'",
                envelope.algorithm
            )));
        }

        let message = self.canonical_bytes()?;
        ml_dsa_verify(ml_dsa_verifying_key, &message, &envelope.ml_dsa_signature)?;

        if hybrid {
            let ed_key = ed25519_verifying_key.ok_or_else(|| {
                Error::Verification("hybrid verification requires an Ed25519 key".into())
            })?;
            let ed_sig = envelope.ed25519_signature.as_ref().ok_or_else(|| {
                Error::Verification("hybrid envelope missing Ed25519 signature".into())
            })?;
            ed25519_verify(ed_key, &message, ed_sig)?;
        }

        Ok(())
    }
}

/// The JSON envelope stored in `PermitToken::signature`. Mirrors
/// `kavach_pq::token::SignedTokenEnvelope` (including the `skip_serializing_if`
/// on the Ed25519 field, so PQ-only envelopes omit it entirely).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedTokenEnvelope {
    /// ID of the keypair that produced the signature.
    pub key_id: String,
    /// `"ml-dsa-65"` or `"ml-dsa-65+ed25519"`.
    pub algorithm: String,
    /// Raw ML-DSA-65 signature over `PermitToken::canonical_bytes`.
    pub ml_dsa_signature: Vec<u8>,
    /// Raw 64-byte Ed25519 signature (hybrid mode only).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub ed25519_signature: Option<Vec<u8>>,
}

impl SignedTokenEnvelope {
    /// Whether this envelope is hybrid (carries an Ed25519 signature by algorithm tag).
    pub fn is_hybrid(&self) -> bool {
        self.algorithm == ALG_HYBRID
    }
}
