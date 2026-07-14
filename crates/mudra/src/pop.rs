//! Holder-binding: a signed, request-bound proof-of-possession (ADR-018).
//!
//! A capability token presented over the network is a bearer credential unless the
//! presenter also proves it holds the subject agent's secret key. The holder does
//! that per request by signing a small [`PopBinding`] (which request, when, once)
//! with the same PQ-hybrid key it uses for attenuation. The verifier (a gateway
//! node) checks the signature against the token's embedded `subject_bundle`, that
//! the binding matches the actual request, that it is fresh, and that its `jti` has
//! not been seen. A captured token is then useless without the secret key, and a
//! captured proof can only replay the identical request inside a short window, which
//! the replay cache stops.

use std::collections::HashMap;
use std::sync::Mutex;

use chrono::{DateTime, Duration, Utc};
use kavach_pq::sign::SignedPayload;
use kavach_pq::{PublicKeyBundle, Signer, Verifier};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{MudraError, Result};

/// The request-bound facts a holder signs. Binding to method + path (+ optional
/// body hash) means a captured proof cannot be moved to a different request; the
/// `jti` + `issued_at` bound its reuse in time.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PopBinding {
    /// The token this proof is for (must equal the presented token's id).
    pub token_id: String,
    /// The HTTP method of the bound request (e.g. `POST`).
    pub method: String,
    /// The request path of the bound request (e.g. `/v1/chat/completions`).
    pub path: String,
    /// Hex SHA-256 of the request body the proof is bound to, when body binding is on.
    #[serde(default)]
    pub body_sha256: Option<String>,
    /// When the holder created the proof.
    pub issued_at: DateTime<Utc>,
    /// A unique nonce for this proof, so a replay of the exact proof is detectable.
    pub jti: String,
}

impl PopBinding {
    /// A binding for `token_id` over `method` `path` with the SHA-256 of `body`, a
    /// fresh `jti`, issued at `issued_at`.
    pub fn for_request(
        token_id: impl Into<String>,
        method: impl Into<String>,
        path: impl Into<String>,
        body: &[u8],
        issued_at: DateTime<Utc>,
    ) -> Self {
        Self {
            token_id: token_id.into(),
            method: method.into(),
            path: path.into(),
            body_sha256: Some(sha256_hex(body)),
            issued_at,
            jti: uuid::Uuid::new_v4().to_string(),
        }
    }
}

/// A proof-of-possession: the binding plus the holder's hybrid signature over it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProofOfPossession {
    /// The request binding.
    pub binding: PopBinding,
    /// The subject's hybrid signature over the canonical binding bytes.
    pub sig: SignedPayload,
}

impl ProofOfPossession {
    /// Create a proof: the holder signs the request binding with its subject secret
    /// key. `holder_signer` must be built from the subject's keypair.
    pub fn create(holder_signer: &Signer, binding: PopBinding) -> Result<Self> {
        let sig = holder_signer
            .sign(&canonical(&binding)?)
            .map_err(|e| MudraError::Signing(e.to_string()))?;
        Ok(Self { binding, sig })
    }

    /// Serialize for transport (the `X-Niyam-PoP` header value).
    pub fn to_json(&self) -> Result<String> {
        serde_json::to_string(self).map_err(|e| MudraError::Serialization(e.to_string()))
    }

    /// Parse from transport form.
    pub fn from_json(s: &str) -> Result<Self> {
        serde_json::from_str(s).map_err(|e| MudraError::Serialization(e.to_string()))
    }

    /// Verify the proof against the token's subject bundle and the actual request.
    /// Checks, in order: the signature is over exactly this binding; the subject key
    /// signed it (possession); the binding matches the request (token id, method,
    /// path, and body when required); freshness; and no replay of the `jti`.
    pub fn verify(
        &self,
        subject_bundle: &PublicKeyBundle,
        hybrid: bool,
        facts: &RequestFacts<'_>,
        policy: &PopPolicy,
        now: DateTime<Utc>,
        replay: &dyn ReplayCache,
    ) -> Result<()> {
        // 1. The signature is bound to exactly these binding bytes.
        if canonical(&self.binding)? != self.sig.data {
            return Err(MudraError::Verification(
                "proof binding does not match its signature".to_string(),
            ));
        }
        // 2. The subject key signed it: the presenter holds the subject secret.
        Verifier::from_bundle(subject_bundle, hybrid)
            .verify(&self.sig)
            .map_err(|e| MudraError::Verification(format!("proof signature: {e}")))?;
        // 3. The proof is for this token and this request.
        if self.binding.token_id != facts.token_id {
            return Err(MudraError::Verification(
                "proof is bound to a different token".to_string(),
            ));
        }
        if self.binding.method != facts.method || self.binding.path != facts.path {
            return Err(MudraError::Verification(
                "proof is bound to a different request".to_string(),
            ));
        }
        if policy.require_body_binding {
            let want = sha256_hex(facts.body);
            if self.binding.body_sha256.as_deref() != Some(want.as_str()) {
                return Err(MudraError::Verification(
                    "proof body binding does not match the request body".to_string(),
                ));
            }
        }
        // 4. Freshness: not from the future, not older than the window.
        if self.binding.issued_at > now + policy.skew {
            return Err(MudraError::Verification("proof issued in the future".to_string()));
        }
        if self.binding.issued_at < now - policy.freshness {
            return Err(MudraError::Verification("proof has expired".to_string()));
        }
        // 5. No replay of this proof.
        let ttl = policy.freshness + policy.skew;
        if !replay.check_and_record(&self.binding.jti, now, ttl) {
            return Err(MudraError::Verification("proof replay detected".to_string()));
        }
        Ok(())
    }
}

/// The actual request facts a proof is checked against.
pub struct RequestFacts<'a> {
    /// The presented token's id.
    pub token_id: &'a str,
    /// The request method.
    pub method: &'a str,
    /// The request path.
    pub path: &'a str,
    /// The request body (hashed and compared when body binding is on).
    pub body: &'a [u8],
}

/// How strict proof-of-possession verification is.
#[derive(Debug, Clone)]
pub struct PopPolicy {
    /// How long after `issued_at` a proof stays valid.
    pub freshness: Duration,
    /// How far into the future an `issued_at` may be (clock skew tolerance).
    pub skew: Duration,
    /// Whether the proof must bind the request body's hash.
    pub require_body_binding: bool,
}

impl Default for PopPolicy {
    fn default() -> Self {
        Self {
            freshness: Duration::seconds(60),
            skew: Duration::seconds(5),
            require_body_binding: true,
        }
    }
}

/// A store of recently-seen proof nonces, so a replayed proof is rejected. The
/// default is a bounded, per-node in-memory cache; a shared (for example
/// `kavach-redis`) implementation can slot in behind this trait for strict
/// fleet-wide single-use (ADR-018).
pub trait ReplayCache: Send + Sync {
    /// Record `jti` as seen (expiring after `ttl`). Returns `true` if it was new
    /// (accept) or `false` if it was already present and still valid (reject).
    fn check_and_record(&self, jti: &str, now: DateTime<Utc>, ttl: Duration) -> bool;
}

/// A bounded in-memory replay cache. Entries expire after their TTL; when the cache
/// is full it prunes expired entries and, if still full, evicts the soonest-to-expire
/// (which is nearest to being forgotten anyway), so resident memory stays bounded.
pub struct InMemoryReplayCache {
    inner: Mutex<HashMap<String, DateTime<Utc>>>,
    max: usize,
}

impl InMemoryReplayCache {
    /// A cache holding at most `max` unexpired nonces.
    pub fn new(max: usize) -> Self {
        Self { inner: Mutex::new(HashMap::new()), max: max.max(1) }
    }
}

impl Default for InMemoryReplayCache {
    fn default() -> Self {
        Self::new(100_000)
    }
}

impl ReplayCache for InMemoryReplayCache {
    fn check_and_record(&self, jti: &str, now: DateTime<Utc>, ttl: Duration) -> bool {
        let mut seen = self.inner.lock().expect("replay cache lock poisoned");
        if let Some(exp) = seen.get(jti) {
            if *exp > now {
                return false; // a still-valid nonce presented again = replay
            }
        }
        if seen.len() >= self.max {
            seen.retain(|_, exp| *exp > now);
            if seen.len() >= self.max {
                if let Some(k) = seen.iter().min_by_key(|(_, e)| **e).map(|(k, _)| k.clone()) {
                    seen.remove(&k);
                }
            }
        }
        seen.insert(jti.to_string(), now + ttl);
        true
    }
}

/// Hex SHA-256 of `bytes`.
fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex_lower(&h.finalize())
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Deterministic canonical bytes for signing (stable field order, no maps), the same
/// convention `token` uses.
fn canonical<T: Serialize>(v: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(v).map_err(|e| MudraError::Serialization(e.to_string()))
}
