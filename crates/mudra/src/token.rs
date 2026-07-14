//! Post-quantum capability tokens (ADR-011).
//!
//! A capability token is a signed grant: the issuer (the control plane) signs a
//! [`CapabilityGrant`] naming the subject agent and the action scopes it may use,
//! with a validity window. The grant is the security ceiling. A holder may
//! *attenuate* its own token by appending a signed narrowing layer; a layer may
//! only reduce the granted scopes and shorten the window, never widen. The
//! effective capability is the grant intersected with every presented layer.
//!
//! Everything is signed with the same hybrid ML-DSA-65 + Ed25519 primitive as the
//! audit chain (via `kavach-pq`), so nothing here is non-post-quantum. Because
//! `Signer::sign` binds its own nonce and timestamp into the signature, the token
//! carries the resulting [`SignedPayload`] and verification goes back through
//! `kavach_pq::Verifier::verify`.

use chrono::{DateTime, Utc};
use kavach_pq::sign::SignedPayload;
use kavach_pq::{PublicKeyBundle, Signer, Verifier};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

use crate::error::{MudraError, Result};
use crate::identity::AgentRecord;

/// A single granted capability: an action pattern and an optional resource
/// pattern. Patterns use `*` as a wildcard (e.g. `tools.email.*`, `orders/*`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scope {
    /// The action pattern this scope grants (glob, `*` = any run of characters).
    pub action: String,
    /// The resource pattern, or `None` to grant the action on any resource.
    #[serde(default)]
    pub resource: Option<String>,
}

impl Scope {
    /// A scope granting `action` on any resource.
    pub fn action(action: impl Into<String>) -> Self {
        Self { action: action.into(), resource: None }
    }

    /// A scope granting `action` on resources matching `resource`.
    pub fn on(action: impl Into<String>, resource: impl Into<String>) -> Self {
        Self { action: action.into(), resource: Some(resource.into()) }
    }

    /// Whether this scope authorizes a concrete `action` on `resource`.
    pub fn matches(&self, action: &str, resource: Option<&str>) -> bool {
        if !glob_match(&self.action, action) {
            return false;
        }
        match (&self.resource, resource) {
            (None, _) => true,
            (Some(pat), Some(res)) => glob_match(pat, res),
            (Some(_), None) => false,
        }
    }

    /// Whether this scope *covers* (is at least as broad as) `other`. Used to
    /// enforce that attenuation only narrows.
    pub fn covers(&self, other: &Scope) -> bool {
        if !glob_match(&self.action, &other.action) {
            return false;
        }
        match (&self.resource, &other.resource) {
            (None, _) => true,
            (Some(_), None) => false,
            (Some(pat), Some(other_pat)) => glob_match(pat, other_pat),
        }
    }
}

/// The issuer-signed core of a capability token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityGrant {
    /// Unique token id (used for revocation and audit correlation).
    pub token_id: String,
    /// The issuer's identifier (the control plane).
    pub issuer: String,
    /// The subject agent's DID.
    pub subject: String,
    /// The subject agent's public bundle, so attenuation layers the subject signs
    /// can be verified without resolving the DID.
    pub subject_bundle: PublicKeyBundle,
    /// The granted scopes (the ceiling).
    pub scopes: Vec<Scope>,
    /// Not valid before this instant.
    pub not_before: DateTime<Utc>,
    /// Expires at this instant.
    pub expires_at: DateTime<Utc>,
}

/// A holder-signed narrowing of a token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttenuationLayer {
    /// The narrowed scopes (each must be covered by the current effective set).
    pub scopes: Vec<Scope>,
    /// An optional shortened expiry (never later than the current expiry).
    pub expires_at: DateTime<Utc>,
}

/// A layer plus the subject's signature over it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedLayer {
    /// The narrowing layer.
    pub layer: AttenuationLayer,
    /// The subject's hybrid signature over the canonical layer bytes.
    pub sig: SignedPayload,
}

/// A complete capability token: the signed grant plus zero or more signed
/// attenuation layers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityToken {
    /// The issuer-signed grant.
    pub grant: CapabilityGrant,
    /// The issuer's hybrid signature over the canonical grant bytes.
    pub grant_sig: SignedPayload,
    /// Holder-appended narrowing layers, in order.
    #[serde(default)]
    pub layers: Vec<SignedLayer>,
}

/// The verified, in-force capability of a token at a point in time.
#[derive(Debug, Clone)]
pub struct EffectiveCapability {
    /// The token id.
    pub token_id: String,
    /// The subject DID.
    pub subject: String,
    /// The in-force scopes (grant narrowed by every layer).
    pub scopes: Vec<Scope>,
    /// The effective start of validity.
    pub not_before: DateTime<Utc>,
    /// The effective expiry.
    pub expires_at: DateTime<Utc>,
}

impl EffectiveCapability {
    /// Whether this capability authorizes a concrete `action` on `resource`.
    pub fn authorizes(&self, action: &str, resource: Option<&str>) -> bool {
        self.scopes.iter().any(|s| s.matches(action, resource))
    }
}

/// A set of revoked token ids the guard consults.
#[derive(Debug, Clone, Default)]
pub struct RevocationSet(HashSet<String>);

impl RevocationSet {
    /// An empty revocation set.
    pub fn new() -> Self {
        Self(HashSet::new())
    }

    /// Build from an iterator of revoked token ids.
    pub fn from_ids(ids: impl IntoIterator<Item = String>) -> Self {
        Self(ids.into_iter().collect())
    }

    /// Mark a token id revoked.
    pub fn revoke(&mut self, token_id: impl Into<String>) {
        self.0.insert(token_id.into());
    }

    /// Whether a token id is revoked.
    pub fn is_revoked(&self, token_id: &str) -> bool {
        self.0.contains(token_id)
    }
}

impl CapabilityToken {
    /// Issue a token: the issuer signs a grant for `subject` with `scopes`,
    /// valid from `not_before` until `expires_at`.
    pub fn issue(
        issuer_signer: &Signer,
        issuer: impl Into<String>,
        subject: &AgentRecord,
        scopes: Vec<Scope>,
        not_before: DateTime<Utc>,
        expires_at: DateTime<Utc>,
    ) -> Result<Self> {
        let grant = CapabilityGrant {
            token_id: uuid::Uuid::new_v4().to_string(),
            issuer: issuer.into(),
            subject: subject.did.clone(),
            subject_bundle: subject.bundle.clone(),
            scopes,
            not_before,
            expires_at,
        };
        let grant_sig = issuer_signer
            .sign(&canonical(&grant)?)
            .map_err(|e| MudraError::Signing(e.to_string()))?;
        Ok(Self { grant, grant_sig, layers: Vec::new() })
    }

    /// The token id.
    pub fn token_id(&self) -> &str {
        &self.grant.token_id
    }

    /// Attenuate: append a holder-signed narrowing layer. `scopes` must each be
    /// covered by the current effective scopes, and `expires_at` may not be later
    /// than the current effective expiry.
    pub fn attenuate(
        &self,
        holder_signer: &Signer,
        scopes: Vec<Scope>,
        expires_at: DateTime<Utc>,
    ) -> Result<Self> {
        // Compute what is currently in force (unchecked against time), so we can
        // reject a widening layer up front.
        let current = self.effective_scopes()?;
        for s in &scopes {
            if !current.0.iter().any(|c| c.covers(s)) {
                return Err(MudraError::Attenuation(format!(
                    "scope {:?} is not covered by the current capability",
                    s
                )));
            }
        }
        if expires_at > current.2 {
            return Err(MudraError::Attenuation(
                "a layer may not extend the expiry".to_string(),
            ));
        }
        let layer = AttenuationLayer { scopes, expires_at };
        let sig = holder_signer
            .sign(&canonical(&layer)?)
            .map_err(|e| MudraError::Signing(e.to_string()))?;
        let mut layers = self.layers.clone();
        layers.push(SignedLayer { layer, sig });
        Ok(Self { grant: self.grant.clone(), grant_sig: self.grant_sig.clone(), layers })
    }

    /// Fully verify the token against the issuer's bundle and return the in-force
    /// capability. Checks: the grant signature (issuer), every layer signature
    /// (subject), that layers only narrow, and the validity window at `now`.
    pub fn verify(
        &self,
        issuer_bundle: &PublicKeyBundle,
        now: DateTime<Utc>,
    ) -> Result<EffectiveCapability> {
        // 1. Grant signature, bound to the exact grant bytes.
        let grant_bytes = canonical(&self.grant)?;
        if grant_bytes != self.grant_sig.data {
            return Err(MudraError::Verification(
                "grant does not match its signature".to_string(),
            ));
        }
        Verifier::from_bundle(issuer_bundle, true)
            .verify(&self.grant_sig)
            .map_err(|e| MudraError::Verification(format!("grant signature: {e}")))?;

        // 2. Each layer is signed by the subject and only narrows.
        let subject_verifier = Verifier::from_bundle(&self.grant.subject_bundle, true);
        let (scopes, not_before, expires_at) = self.effective_scopes()?;
        for signed in &self.layers {
            let layer_bytes = canonical(&signed.layer)?;
            if layer_bytes != signed.sig.data {
                return Err(MudraError::Verification(
                    "attenuation layer does not match its signature".to_string(),
                ));
            }
            subject_verifier
                .verify(&signed.sig)
                .map_err(|e| MudraError::Verification(format!("layer signature: {e}")))?;
        }

        // 3. Validity window.
        if now < not_before {
            return Err(MudraError::Expiry("token is not yet valid".to_string()));
        }
        if now > expires_at {
            return Err(MudraError::Expiry("token has expired".to_string()));
        }

        Ok(EffectiveCapability {
            token_id: self.grant.token_id.clone(),
            subject: self.grant.subject.clone(),
            scopes,
            not_before,
            expires_at,
        })
    }

    /// Compute the narrowed scope set and validity window without verifying
    /// signatures or time. Enforces that each layer only narrows.
    fn effective_scopes(&self) -> Result<(Vec<Scope>, DateTime<Utc>, DateTime<Utc>)> {
        let mut scopes = self.grant.scopes.clone();
        let not_before = self.grant.not_before;
        let mut expires_at = self.grant.expires_at;
        for signed in &self.layers {
            for s in &signed.layer.scopes {
                if !scopes.iter().any(|c| c.covers(s)) {
                    return Err(MudraError::Attenuation(format!(
                        "layer scope {:?} widens the capability",
                        s
                    )));
                }
            }
            scopes = signed.layer.scopes.clone();
            if signed.layer.expires_at < expires_at {
                expires_at = signed.layer.expires_at;
            }
        }
        Ok((scopes, not_before, expires_at))
    }

    /// Serialize the token for transport.
    pub fn to_json(&self) -> Result<String> {
        serde_json::to_string(self).map_err(|e| MudraError::Serialization(e.to_string()))
    }

    /// Parse a token from transport form.
    pub fn from_json(s: &str) -> Result<Self> {
        serde_json::from_str(s).map_err(|e| MudraError::Serialization(e.to_string()))
    }
}

/// Deterministic canonical bytes for signing: struct field order is stable and
/// there are no maps in these types, so `to_vec` is a canonical encoding.
fn canonical<T: Serialize>(v: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(v).map_err(|e| MudraError::Serialization(e.to_string()))
}

/// Match `text` against a `*`-wildcard `pattern`. `*` matches any run of
/// characters (including empty); every other character matches literally.
fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    // Iterative wildcard match with backtracking on the last '*'.
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut mark) = (None::<usize>, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}
