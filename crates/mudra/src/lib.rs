//! # Mudra
//!
//! Agent identity and post-quantum capability tokens, enforced at the point where
//! an agent's tool call is dispatched.
//!
//! - [`identity`]: an agent's cryptographic identity (`did:key` / `did:web`) over
//!   a hybrid ML-DSA-65 + Ed25519 keypair.
//! - [`token`]: native PQ-hybrid capability tokens (ADR-011): a signed grant, with
//!   holder-signed attenuation that may only narrow. The issuer grant is the
//!   ceiling; authorization policy stays central in Kavach.
//! - [`principal`]: builds the shared niyam-types `Principal` for an agent and
//!   maps it into the Kavach gate's context.
//! - [`guard`]: the transport-agnostic dispatch guard - verify token, check scope,
//!   run the deterministic policy gate, record every decision in the one audit
//!   chain. The same primitive the unified SDK wraps at the tool boundary (P08).

pub mod error;
pub mod guard;
pub mod identity;
pub mod pop;
pub mod principal;
pub mod token;

pub use error::{MudraError, Result};
pub use guard::{AuditLog, Decision, DispatchGuard, ToolRequest};
pub use identity::{AgentIdentity, AgentRecord, DidMethod};
pub use pop::{InMemoryReplayCache, PopBinding, PopPolicy, ProofOfPossession, ReplayCache, RequestFacts};
pub use principal::{agent_principal, to_action_context};
pub use token::{
    AttenuationLayer, CapabilityGrant, CapabilityToken, EffectiveCapability, RevocationSet, Scope,
    SignedLayer,
};
