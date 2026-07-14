//! # Niyam SDK core
//!
//! The binding-agnostic heart of the one unified Niyam SDK (ADR-008). Every
//! language binding (Python via PyO3, Node via napi, more later) is a thin wrapper
//! over the types here; the governance logic lives in exactly one place.
//!
//! What a team gets:
//! - [`GovernedGate`] - the single integration point. Enroll to the control plane,
//!   then wrap [`GovernedGate::dispatch`] around your tool-dispatch layer once. The
//!   gate runs the deterministic Kavach policy locally over its own post-quantum
//!   audit chain, verifies the presented capability token against the central
//!   issuer, honors revocations, and pushes the signed audit up for independent
//!   re-verification. Policy is pulled, never authored here: an embedded gate is
//!   centrally governed and cannot weaken the rules.
//! - [`Gateway`] - route model calls through a governed Niyam gateway so model
//!   traffic, content safety and budgets are enforced centrally (not re-implemented
//!   per app).
//! - [`inspect_token`] - read a capability token's scope at the edge.

mod client;
mod dto;
mod error;
mod gate;
mod gateway;

pub use error::{Result, SdkError};
pub use gate::{inspect_token, Decision, EnrollConfig, GovernedGate, TokenView};
pub use gateway::Gateway;
