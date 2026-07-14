//! Verify-only hybrid post-quantum signature primitives.
//!
//! Mirrors the verification side of `kavach-pq` (`sign.rs`, `keys.rs`): ML-DSA-65
//! (FIPS 204) optionally in parallel with Ed25519. This crate never signs and
//! never generates keys (see the crate-level docs); it only confirms signatures
//! Kavach already produced.

use crate::{Error, Result};
use ed25519_dalek::{
    Signature as Ed25519Signature, Verifier as Ed25519Verifier, VerifyingKey as Ed25519VerifyingKey,
};
use hybrid_array::Array;
use ml_dsa::signature::Verifier as MlDsaVerifierTrait;
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature as MlDsaSignature,
    VerifyingKey as MlDsaVerifyingKey,
};
use serde::{Deserialize, Serialize};

/// Public key material a verifier needs, mirroring `kavach_pq::keys::PublicKeyBundle`.
///
/// Field order matches Kavach so a checked-in bundle round-trips byte-for-byte.
/// Only [`Self::ml_dsa_verifying_key`] and [`Self::ed25519_verifying_key`] are
/// used for verification; the remaining fields are mirrored for fidelity.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicKeyBundle {
    /// Identifier of the keypair.
    pub id: String,
    /// ML-DSA-65 verifying key, encoded form.
    pub ml_dsa_verifying_key: Vec<u8>,
    /// ML-KEM-768 encapsulation key, encoded form (not used for signatures).
    pub ml_kem_encapsulation_key: Vec<u8>,
    /// Ed25519 verifying key, 32-byte compressed point.
    pub ed25519_verifying_key: Vec<u8>,
    /// X25519 public key (not used for signatures).
    pub x25519_public_key: Vec<u8>,
    /// When the keypair was created.
    pub created_at: chrono::DateTime<chrono::Utc>,
    /// When the keypair expires, if ever.
    pub expires_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// Verify a raw ML-DSA-65 signature over `message` with an encoded verifying key.
///
/// Mirrors `kavach_pq::sign::Verifier::ml_dsa_verify`.
pub fn ml_dsa_verify(verifying_key: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
    let encoded_vk: EncodedVerifyingKey<MlDsa65> = Array::try_from(verifying_key)
        .map_err(|e| Error::Verification(format!("invalid ML-DSA verifying key bytes: {e}")))?;
    let vk = MlDsaVerifyingKey::<MlDsa65>::decode(&encoded_vk);

    let encoded_sig: EncodedSignature<MlDsa65> = Array::try_from(signature)
        .map_err(|e| Error::Verification(format!("invalid ML-DSA signature encoding: {e}")))?;
    let sig = MlDsaSignature::<MlDsa65>::decode(&encoded_sig)
        .ok_or_else(|| Error::Verification("ML-DSA signature decode failed".into()))?;

    vk.verify(message, &sig)
        .map_err(|e| Error::Verification(format!("ML-DSA-65: {e}")))
}

/// Verify a raw Ed25519 signature over `message` with a 32-byte verifying key.
///
/// Mirrors `kavach_pq::sign::Verifier::ed25519_verify`.
pub fn ed25519_verify(verifying_key: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
    if verifying_key.len() != 32 {
        return Err(Error::Verification(format!(
            "Ed25519 verifying key must be 32 bytes, got {}",
            verifying_key.len()
        )));
    }
    let mut vk_arr = [0u8; 32];
    vk_arr.copy_from_slice(verifying_key);
    let vk = Ed25519VerifyingKey::from_bytes(&vk_arr)
        .map_err(|e| Error::Verification(format!("Ed25519 verifying key: {e}")))?;

    if signature.len() != 64 {
        return Err(Error::Verification(format!(
            "Ed25519 signature must be 64 bytes, got {}",
            signature.len()
        )));
    }
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(signature);
    let sig = Ed25519Signature::from_bytes(&sig_arr);

    vk.verify(message, &sig)
        .map_err(|e| Error::Verification(format!("Ed25519: {e}")))
}

/// A hybrid-aware verifier, mirroring `kavach_pq::sign::Verifier`.
///
/// In hybrid mode, **both** ML-DSA-65 and Ed25519 must verify. The `hybrid`
/// flag is load-bearing for the downgrade guard: a hybrid verifier rejects a
/// payload that carries no Ed25519 signature, and a PQ-only verifier ignores
/// (and is paired against) PQ-only payloads only.
#[derive(Debug, Clone)]
pub struct Verifier {
    ml_dsa_key: Vec<u8>,
    ed25519_key: Option<Vec<u8>>,
    hybrid: bool,
}

impl Verifier {
    /// Build a PQ-only verifier (ML-DSA-65 only).
    pub fn pq_only(ml_dsa_key: Vec<u8>) -> Self {
        Self {
            ml_dsa_key,
            ed25519_key: None,
            hybrid: false,
        }
    }

    /// Build a hybrid verifier (ML-DSA-65 + Ed25519).
    pub fn hybrid(ml_dsa_key: Vec<u8>, ed25519_key: Vec<u8>) -> Self {
        Self {
            ml_dsa_key,
            ed25519_key: Some(ed25519_key),
            hybrid: true,
        }
    }

    /// Build a verifier from a [`PublicKeyBundle`]; `hybrid` selects the mode.
    pub fn from_bundle(bundle: &PublicKeyBundle, hybrid: bool) -> Self {
        if hybrid {
            Self::hybrid(
                bundle.ml_dsa_verifying_key.clone(),
                bundle.ed25519_verifying_key.clone(),
            )
        } else {
            Self::pq_only(bundle.ml_dsa_verifying_key.clone())
        }
    }

    /// Whether this verifier requires a hybrid (ML-DSA-65 + Ed25519) signature.
    pub fn is_hybrid(&self) -> bool {
        self.hybrid
    }

    /// Verify `message` against the supplied signatures.
    ///
    /// `ed25519_signature` is the optional Ed25519 signature carried by the
    /// payload. In hybrid mode it must be present and valid; in PQ-only mode it
    /// is ignored. Mirrors `kavach_pq::sign::Verifier::verify`.
    pub fn verify_message(
        &self,
        message: &[u8],
        ml_dsa_signature: &[u8],
        ed25519_signature: Option<&[u8]>,
    ) -> Result<()> {
        ml_dsa_verify(&self.ml_dsa_key, message, ml_dsa_signature)?;

        if self.hybrid {
            let ed_key = self.ed25519_key.as_ref().ok_or_else(|| {
                Error::Verification("hybrid verifier missing Ed25519 key".into())
            })?;
            let ed_sig = ed25519_signature.ok_or_else(|| {
                Error::Verification("hybrid mode requires Ed25519 signature".into())
            })?;
            ed25519_verify(ed_key, message, ed_sig)?;
        }

        Ok(())
    }
}
