//! Turning a verified capability into a governed identity.
//!
//! From an [`EffectiveCapability`] we build the shared niyam-types [`Principal`]
//! for the agent (kind = agent, id = its DID, its held capabilities parked in
//! claims), then map that into a Kavach `ActionContext` the deterministic gate
//! evaluates. The mapping goes through niyam-types' documented, conformance-
//! guarded adapter, so it stays byte-shaped exactly the way Kavach reads it.

use std::collections::BTreeMap;

use kavach_core::context::{ActionContext, ActionDescriptor};
use niyam_types::principal::{Principal, PrincipalKind, TrustContext};

use crate::error::{MudraError, Result};
use crate::token::EffectiveCapability;

/// Build the shared niyam-types `Principal` for an agent from its in-force
/// capability. The held scopes are parked in claims so a policy may reference
/// them; the id is the agent's DID and the kind is `agent`.
pub fn agent_principal(cap: &EffectiveCapability, display_name: Option<String>) -> Principal {
    let mut claims: BTreeMap<String, serde_json::Value> = BTreeMap::new();
    claims.insert(
        "niyam.capabilities".to_string(),
        serde_json::to_value(&cap.scopes).unwrap_or(serde_json::Value::Null),
    );
    claims.insert(
        "niyam.token_id".to_string(),
        serde_json::Value::String(cap.token_id.clone()),
    );
    Principal {
        id: cap.subject.clone(),
        kind: PrincipalKind::Agent,
        roles: Vec::new(),
        claims,
        credentials_issued_at: cap.not_before,
        display_name,
        trust: TrustContext {
            session_id: uuid::Uuid::new_v4().to_string(),
            session_started_at: cap.not_before,
            action_count: 0,
            ..TrustContext::default()
        },
    }
}

/// Map a niyam-types `Principal` plus a requested action into the Kavach
/// `ActionContext` the gate evaluates. Uses the niyam-types adapter (which
/// serialises into exactly the shape Kavach's context deserialises).
pub fn to_action_context(
    principal: &Principal,
    action: &str,
    resource: Option<&str>,
) -> Result<ActionContext> {
    let identity = principal.to_kavach_identity();

    let kprincipal: kavach_core::context::Principal = adapt(&identity.principal)?;
    let ksession: kavach_core::context::SessionState = adapt(&identity.session)?;
    let kenv: kavach_core::context::EnvContext = adapt(&identity.environment)?;

    let mut descriptor = ActionDescriptor::new(action);
    if let Some(res) = resource {
        descriptor = descriptor.with_resource(res);
    }

    let mut ctx = ActionContext::new(kprincipal, descriptor, ksession, kenv);
    for (key, value) in identity.metadata {
        ctx = ctx.with_metadata(key, value);
    }
    Ok(ctx)
}

/// Re-shape a niyam-types mirror value into its Kavach counterpart via serde.
/// Lossless by construction (the mirror serialises into the Kavach shape).
fn adapt<S, D>(value: &S) -> Result<D>
where
    S: serde::Serialize,
    D: serde::de::DeserializeOwned,
{
    let json = serde_json::to_value(value)
        .map_err(|e| MudraError::Gate(format!("serialising identity: {e}")))?;
    serde_json::from_value(json)
        .map_err(|e| MudraError::Gate(format!("mapping identity into Kavach context: {e}")))
}
