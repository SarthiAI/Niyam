//! The Niyam Principal identity contract and its Kavach adapter.
//!
//! Kavach has no single "Principal contract" type: it consumes an
//! `ActionContext`, and the drift detectors read a specific subset of its fields
//! ([`SCHEMA-NOTES.md` §3]). [`Principal`] is the canonical identity-shaped
//! subset plus the trust/session signals, with a documented, lossless adapter
//! into the Kavach-shaped context ([`KavachIdentity`]).
//!
//! Because Principal is an *input* contract (not bytes Kavach emits), its
//! conformance test is an adapter round-trip, not a golden-bytes comparison.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Metadata key under which the adapter parks Niyam principal claims, since
/// Kavach 0.1.2 has no principal-claims field of its own.
pub const CLAIMS_METADATA_KEY: &str = "niyam.claims";

/// The kind of entity performing an action. Mirrors `kavach_core::PrincipalKind`
/// (snake_case wire form).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalKind {
    /// A human user.
    User,
    /// An AI agent (LLM, autonomous system).
    Agent,
    /// A backend service or microservice.
    Service,
    /// A scheduled job or cron task.
    Scheduler,
    /// A webhook or external caller.
    External,
}

/// A device fingerprint. Mirrors `kavach_core::context::DeviceFingerprint`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceFingerprint {
    /// Opaque fingerprint hash.
    pub hash: String,
    /// Optional human description.
    pub description: Option<String>,
}

/// A geographic location. Mirrors `kavach_core::context::GeoLocation`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GeoLocation {
    /// ISO country code.
    pub country_code: String,
    /// Optional region/state.
    pub region: Option<String>,
    /// Optional city.
    pub city: Option<String>,
    /// Optional latitude.
    pub latitude: Option<f64>,
    /// Optional longitude.
    pub longitude: Option<f64>,
}

/// The trust/session signals every Niyam piece shares - exactly the fields
/// Kavach's drift detectors read, split into origin (session start) vs current
/// (environment now) so the wiring that makes drift fire is preserved.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TrustContext {
    /// Session identifier (UUID string).
    pub session_id: String,
    /// When the session started (read by `SessionAgeDrift` / `BehaviorDrift`).
    pub session_started_at: chrono::DateTime<chrono::Utc>,
    /// Actions performed so far this session (read by `BehaviorDrift`).
    pub action_count: u64,
    /// IP at session start (read by `GeoLocationDrift` as `session.origin_ip`).
    pub origin_ip: Option<String>,
    /// Current IP (read by `GeoLocationDrift` as `environment.ip`).
    pub current_ip: Option<String>,
    /// Device at session start (read by `DeviceDrift` as `session.origin_device`).
    pub origin_device: Option<DeviceFingerprint>,
    /// Current device (read by `DeviceDrift` as `environment.device`).
    pub current_device: Option<DeviceFingerprint>,
    /// Geo at session start (read by `GeoLocationDrift` tolerant path).
    pub origin_geo: Option<GeoLocation>,
    /// Current geo (read by `GeoLocationDrift` tolerant path).
    pub current_geo: Option<GeoLocation>,
}

impl Default for TrustContext {
    fn default() -> Self {
        Self {
            session_id: String::new(),
            session_started_at: chrono::DateTime::<chrono::Utc>::from_timestamp(0, 0)
                .expect("unix epoch is a valid timestamp"),
            action_count: 0,
            origin_ip: None,
            current_ip: None,
            origin_device: None,
            current_device: None,
            origin_geo: None,
            current_geo: None,
        }
    }
}

/// The canonical Niyam principal: identity fields shared by every piece, plus
/// the trust/session signals drift detection reads.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Principal {
    /// Unique identifier for this principal.
    pub id: String,
    /// What kind of entity this is.
    pub kind: PrincipalKind,
    /// Roles assigned to this principal.
    pub roles: Vec<String>,
    /// Free-form claims. A Niyam addition with no Kavach 0.1.2 field; the
    /// adapter parks it under [`CLAIMS_METADATA_KEY`] in the context metadata.
    #[serde(default)]
    pub claims: BTreeMap<String, serde_json::Value>,
    /// When this principal's credentials were issued.
    pub credentials_issued_at: chrono::DateTime<chrono::Utc>,
    /// Optional display name.
    pub display_name: Option<String>,
    /// Trust/session signals.
    #[serde(default)]
    pub trust: TrustContext,
}

// ── Kavach-shaped mirror (the fields Kavach's ActionContext consumes) ────────

/// Mirror of `kavach_core::context::Principal` (field names/order match, so this
/// serializes into the shape Kavach's `ActionContext.principal` deserializes).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KavachPrincipal {
    /// Principal id.
    pub id: String,
    /// Principal kind.
    pub kind: PrincipalKind,
    /// Roles.
    pub roles: Vec<String>,
    /// Credential issue time.
    pub credentials_issued_at: chrono::DateTime<chrono::Utc>,
    /// Display name.
    pub display_name: Option<String>,
}

/// Mirror of the identity-relevant fields of `kavach_core::context::SessionState`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KavachSessionState {
    /// Session id (UUID string).
    pub session_id: String,
    /// Session start time.
    pub started_at: chrono::DateTime<chrono::Utc>,
    /// Action count.
    pub action_count: u64,
    /// Action history (origin-side; empty by default).
    #[serde(default)]
    pub action_history: Vec<String>,
    /// Whether the session is invalidated.
    #[serde(default)]
    pub invalidated: bool,
    /// IP at session start (drift origin side).
    pub origin_ip: Option<String>,
    /// Device at session start.
    pub origin_device: Option<DeviceFingerprint>,
    /// Geo at session start.
    #[serde(default)]
    pub origin_geo: Option<GeoLocation>,
}

/// Mirror of `kavach_core::context::EnvContext` (drift current side).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct KavachEnvContext {
    /// Current IP.
    pub ip: Option<String>,
    /// Current device.
    pub device: Option<DeviceFingerprint>,
    /// Current geo.
    pub geo: Option<GeoLocation>,
    /// User agent / client id.
    pub user_agent: Option<String>,
}

/// The principal-shaped subset of a Kavach `ActionContext`, produced by the
/// adapter. A caller (Marg, future pieces) holds one [`Principal`], calls
/// [`Principal::to_kavach_identity`], and slots these three fields into the
/// `ActionContext` it feeds Kavach. `metadata` carries the principal claims.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KavachIdentity {
    /// The `ActionContext.principal` field.
    pub principal: KavachPrincipal,
    /// The `ActionContext.session` field (identity-relevant subset).
    pub session: KavachSessionState,
    /// The `ActionContext.environment` field.
    pub environment: KavachEnvContext,
    /// The `ActionContext.metadata` carryover (holds `niyam.claims`).
    pub metadata: BTreeMap<String, serde_json::Value>,
}

impl Principal {
    /// Map this principal into the principal-shaped fields of a Kavach
    /// `ActionContext`. Lossless: every field lands where Kavach reads it
    /// (drift origin vs current split preserved), and claims are parked under
    /// [`CLAIMS_METADATA_KEY`].
    pub fn to_kavach_identity(&self) -> KavachIdentity {
        let mut metadata = BTreeMap::new();
        if !self.claims.is_empty() {
            metadata.insert(
                CLAIMS_METADATA_KEY.to_string(),
                serde_json::to_value(&self.claims).unwrap_or(serde_json::Value::Null),
            );
        }
        KavachIdentity {
            principal: KavachPrincipal {
                id: self.id.clone(),
                kind: self.kind,
                roles: self.roles.clone(),
                credentials_issued_at: self.credentials_issued_at,
                display_name: self.display_name.clone(),
            },
            session: KavachSessionState {
                session_id: self.trust.session_id.clone(),
                started_at: self.trust.session_started_at,
                action_count: self.trust.action_count,
                action_history: Vec::new(),
                invalidated: false,
                origin_ip: self.trust.origin_ip.clone(),
                origin_device: self.trust.origin_device.clone(),
                origin_geo: self.trust.origin_geo.clone(),
            },
            environment: KavachEnvContext {
                ip: self.trust.current_ip.clone(),
                device: self.trust.current_device.clone(),
                geo: self.trust.current_geo.clone(),
                user_agent: None,
            },
            metadata,
        }
    }

    /// The reverse mapping: reconstruct a [`Principal`] from a [`KavachIdentity`].
    /// Used to prove the adapter is lossless (§7.3 round-trip).
    pub fn from_kavach_identity(identity: &KavachIdentity) -> Self {
        let claims = identity
            .metadata
            .get(CLAIMS_METADATA_KEY)
            .and_then(|v| serde_json::from_value::<BTreeMap<String, serde_json::Value>>(v.clone()).ok())
            .unwrap_or_default();
        Self {
            id: identity.principal.id.clone(),
            kind: identity.principal.kind,
            roles: identity.principal.roles.clone(),
            claims,
            credentials_issued_at: identity.principal.credentials_issued_at,
            display_name: identity.principal.display_name.clone(),
            trust: TrustContext {
                session_id: identity.session.session_id.clone(),
                session_started_at: identity.session.started_at,
                action_count: identity.session.action_count,
                origin_ip: identity.session.origin_ip.clone(),
                current_ip: identity.environment.ip.clone(),
                origin_device: identity.session.origin_device.clone(),
                current_device: identity.environment.device.clone(),
                origin_geo: identity.session.origin_geo.clone(),
                current_geo: identity.environment.geo.clone(),
            },
        }
    }
}
