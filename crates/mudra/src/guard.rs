//! The tool-dispatch guard: the transport-agnostic enforcement primitive.
//!
//! Given an agent's capability token and the tool call it wants to make, the
//! guard, in order: verifies the token against the issuer (signatures, window,
//! revocation), checks the requested action is within the token's granted scope,
//! and then runs the deterministic Kavach policy gate. The tool may run only if
//! all of these pass. Every decision, allow or deny, is written to the one shared
//! post-quantum audit chain. This is the same primitive the unified SDK will wrap
//! at the tool boundary (P08).

use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use kavach_core::audit::AuditEntry;
use kavach_core::evaluator::Evaluator;
use kavach_core::gate::{Gate, GateConfig};
use kavach_core::policy::{PolicyEngine, PolicySet};
use kavach_pq::{ManagedAuditChain, PublicKeyBundle, SignedAuditChain};

use crate::error::{MudraError, Result};
use crate::pop::{PopPolicy, ProofOfPossession, ReplayCache, RequestFacts};
use crate::principal::{agent_principal, to_action_context};
use crate::token::{CapabilityToken, EffectiveCapability, RevocationSet};

/// A durable destination the guard records every decision into. Implemented by the
/// plain in-memory [`SignedAuditChain`] and by Kavach's [`ManagedAuditChain`], which
/// keeps resident memory bounded by spilling old entries to disk under a retention
/// policy. The guard is agnostic to which one it writes to, so an embedded gate that
/// runs for a long time can pick the bounded-memory chain without any change here.
pub trait AuditLog: Send + Sync {
    /// Append one decision entry.
    fn append_entry(&self, entry: &AuditEntry) -> Result<()>;
    /// The total number of entries recorded (including any evicted to disk).
    fn entry_count(&self) -> u64;
}

impl AuditLog for SignedAuditChain {
    fn append_entry(&self, entry: &AuditEntry) -> Result<()> {
        self.append(entry)
            .map(|_| ())
            .map_err(|e| MudraError::Gate(format!("audit append failed: {e}")))
    }
    fn entry_count(&self) -> u64 {
        self.len()
    }
}

impl AuditLog for ManagedAuditChain {
    fn append_entry(&self, entry: &AuditEntry) -> Result<()> {
        self.append(entry)
            .map(|_| ())
            .map_err(|e| MudraError::Gate(format!("audit append failed: {e}")))
    }
    fn entry_count(&self) -> u64 {
        self.len()
    }
}

/// A tool call an agent is attempting.
#[derive(Debug, Clone)]
pub struct ToolRequest {
    /// The action name (e.g. `tools.email.send`).
    pub action: String,
    /// The resource acted upon, if any (e.g. `mailbox/support`).
    pub resource: Option<String>,
}

impl ToolRequest {
    /// A request for `action` with no specific resource.
    pub fn new(action: impl Into<String>) -> Self {
        Self { action: action.into(), resource: None }
    }

    /// A request for `action` on `resource`.
    pub fn on(action: impl Into<String>, resource: impl Into<String>) -> Self {
        Self { action: action.into(), resource: Some(resource.into()) }
    }
}

/// The outcome of a guarded dispatch.
#[derive(Debug, Clone)]
pub struct Decision {
    /// Whether the tool call is allowed to proceed.
    pub allowed: bool,
    /// The verdict string recorded (`permit` / `refuse`).
    pub verdict: String,
    /// The human-readable reason.
    pub reason: String,
    /// The token id involved.
    pub token_id: String,
    /// The subject DID.
    pub subject: String,
    /// The audit chain length after recording this decision.
    pub audit_index: u64,
}

/// The most verified capabilities held in the guard's verify cache before it is
/// cleared. Bounds the cache's memory; a real deployment cycles far fewer distinct
/// live tokens than this at once.
const VERIFY_CACHE_CAP: usize = 8192;

/// A capability whose signatures were already verified, cached by the exact token
/// bytes. The validity window is re-checked cheaply on every hit; only the
/// post-quantum signature verification is skipped.
#[derive(Clone)]
struct CachedCapability {
    cap: EffectiveCapability,
}

/// The dispatch guard: a policy gate plus the shared audit chain and the issuer
/// trust anchor tokens are verified against.
pub struct DispatchGuard {
    gate: Gate,
    chain: Arc<dyn AuditLog>,
    issuer_bundle: PublicKeyBundle,
    revoked: RevocationSet,
    /// Verified-capability cache keyed by a hash of the exact token bytes, so a
    /// repeated dispatch of the same token skips the expensive ML-DSA + Ed25519
    /// verification and pays only for the window re-check, revocation, scope,
    /// policy, and audit (P13). Keyed on the full token bytes (grant AND every
    /// signature), so a forged token can never collide with a cached legitimate
    /// one. Rebuilt-empty on every policy/revocation refresh (the guard is
    /// replaced), which is its invalidation.
    verify_cache: Mutex<HashMap<u64, CachedCapability>>,
}

impl DispatchGuard {
    /// Build a guard from the central policy (TOML), the shared audit chain, the
    /// issuer's public bundle (to verify tokens), and the current revocation set.
    /// The chain may be a plain [`SignedAuditChain`] or a bounded-memory
    /// [`ManagedAuditChain`]; both implement [`AuditLog`], and an `Arc<ConcreteChain>`
    /// coerces to `Arc<dyn AuditLog>` at the call site.
    pub fn new(
        policy_toml: &str,
        chain: Arc<dyn AuditLog>,
        issuer_bundle: PublicKeyBundle,
        revoked: RevocationSet,
    ) -> Result<Self> {
        let policy_set = PolicySet::from_toml(policy_toml)
            .map_err(|e| MudraError::Gate(format!("invalid policy: {e}")))?;
        let engine: Arc<dyn Evaluator> = Arc::new(PolicyEngine::new(policy_set));
        let gate = Gate::new(vec![engine], GateConfig::default());
        Ok(Self {
            gate,
            chain,
            issuer_bundle,
            revoked,
            verify_cache: Mutex::new(HashMap::new()),
        })
    }

    /// Verify a token, consulting the verify cache. On a hit, the post-quantum
    /// signatures are trusted (they were verified when cached) but the validity
    /// window is re-checked against `now`; an expired cached entry is dropped and
    /// rejected. On a miss, the full [`CapabilityToken::verify`] runs and its result
    /// is cached under the token's exact bytes.
    fn verify_cached(
        &self,
        token: &CapabilityToken,
        now: DateTime<Utc>,
    ) -> Result<EffectiveCapability> {
        let key = token_key(token);
        if let Some(hit) = self.verify_cache.lock().expect("verify cache poisoned").get(&key).cloned() {
            if now < hit.cap.not_before {
                return Err(MudraError::Expiry("token is not yet valid".to_string()));
            }
            if now > hit.cap.expires_at {
                self.verify_cache.lock().expect("verify cache poisoned").remove(&key);
                return Err(MudraError::Expiry("token has expired".to_string()));
            }
            return Ok(hit.cap);
        }
        let cap = token.verify(&self.issuer_bundle, now)?;
        {
            let mut cache = self.verify_cache.lock().expect("verify cache poisoned");
            // Simple bound: a full clear when capacity is reached. Live tokens are
            // re-verified and re-cached on their next dispatch.
            if cache.len() >= VERIFY_CACHE_CAP {
                cache.clear();
            }
            cache.insert(key, CachedCapability { cap: cap.clone() });
        }
        Ok(cap)
    }

    /// Guard a tool call. Returns the recorded decision. Never lets a call through
    /// unless the token is valid and in scope AND the policy permits it.
    pub async fn dispatch(&self, token: &CapabilityToken, req: &ToolRequest) -> Result<Decision> {
        let now = Utc::now();

        // 1. Verify the token against the issuer (signatures, window), via the
        //    verify cache so a repeated token skips the post-quantum verification.
        let cap = match self.verify_cached(token, now) {
            Ok(cap) => cap,
            Err(e) => {
                return self.record_deny(
                    token.token_id(),
                    &token.grant.subject,
                    req,
                    &format!("token invalid: {e}"),
                );
            }
        };

        // 2. Revocation.
        if self.revoked.is_revoked(&cap.token_id) {
            return self.record_deny(&cap.token_id, &cap.subject, req, "token has been revoked");
        }

        // 3. Capability scope: does the token grant this action?
        if !cap.authorizes(&req.action, req.resource.as_deref()) {
            return self.record_deny(
                &cap.token_id,
                &cap.subject,
                req,
                &format!("action '{}' is outside the token's granted scope", req.action),
            );
        }

        // 4. Central policy gate (the authoritative allow/deny).
        let principal = agent_principal(&cap, None);
        let ctx = to_action_context(&principal, &req.action, req.resource.as_deref())?;
        let verdict = self.gate.evaluate(&ctx).await;
        let entry = AuditEntry::from_verdict(&ctx, &verdict);
        let allowed = entry.verdict == "permit";
        let audit_index = self.append(&entry)?;

        Ok(Decision {
            allowed,
            verdict: entry.verdict.clone(),
            reason: entry.verdict_detail.clone(),
            token_id: cap.token_id,
            subject: cap.subject,
            audit_index,
        })
    }

    /// Holder-bound dispatch for a token presented over the network (the gateway).
    /// Verifies the proof-of-possession first (the presenter holds the subject secret
    /// and bound the proof to THIS request, fresh and not replayed), then runs the
    /// standard token verify + revocation + scope + policy. A missing or invalid proof
    /// is a denial, recorded in the audit chain like any other. The in-process SDK
    /// gate uses [`DispatchGuard::dispatch`] instead, since its token is never
    /// transported and needs no proof-of-possession (ADR-018).
    pub async fn dispatch_bound(
        &self,
        token: &CapabilityToken,
        req: &ToolRequest,
        pop: &ProofOfPossession,
        facts: &RequestFacts<'_>,
        pop_policy: &PopPolicy,
        replay: &dyn ReplayCache,
    ) -> Result<Decision> {
        if let Err(e) =
            pop.verify(&token.grant.subject_bundle, true, facts, pop_policy, Utc::now(), replay)
        {
            return self.record_deny(
                token.token_id(),
                &token.grant.subject,
                req,
                &format!("holder-binding failed: {e}"),
            );
        }
        self.dispatch(token, req).await
    }

    /// Record a capability-level denial (before the policy gate) directly into the
    /// audit chain and return the decision.
    fn record_deny(
        &self,
        token_id: &str,
        subject: &str,
        req: &ToolRequest,
        reason: &str,
    ) -> Result<Decision> {
        let detail = format!("mudra: {reason}");
        let entry = AuditEntry {
            id: uuid::Uuid::new_v4(),
            evaluation_id: uuid::Uuid::new_v4(),
            timestamp: Utc::now(),
            principal_id: subject.to_string(),
            action_name: req.action.clone(),
            resource: req.resource.clone(),
            verdict: "refuse".to_string(),
            verdict_detail: detail.clone(),
            decided_by: Some("mudra.capability".to_string()),
            session_id: uuid::Uuid::new_v4(),
            ip: None,
            context_snapshot: None,
        };
        let audit_index = self.append(&entry)?;
        Ok(Decision {
            allowed: false,
            verdict: "refuse".to_string(),
            reason: detail,
            token_id: token_id.to_string(),
            subject: subject.to_string(),
            audit_index,
        })
    }

    /// Append one entry to the shared chain and return the new chain length.
    fn append(&self, entry: &AuditEntry) -> Result<u64> {
        self.chain.append_entry(entry)?;
        Ok(self.chain.entry_count())
    }
}

/// A cache key over the exact token bytes (grant plus every signature and layer),
/// so a cache hit means these precise bytes were verified once. A forged token,
/// differing in any byte, hashes elsewhere and misses the cache, forcing a full
/// verify that then fails.
fn token_key(token: &CapabilityToken) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    match serde_json::to_vec(token) {
        Ok(bytes) => bytes.hash(&mut h),
        // If the token cannot serialize it will not verify either; hash the id so
        // the miss path runs the real verify (which will surface the error).
        Err(_) => token.grant.token_id.hash(&mut h),
    }
    h.finish()
}
