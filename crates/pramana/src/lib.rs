//! # Pramana
//!
//! The regulatory mapper: turn the shared audit chain plus Lipi's regulation
//! references into signed, auditor-ready compliance bundles, so an audit is
//! generated from the record rather than hand-assembled. This is pillar 5.
//!
//! ## Shape
//!
//! - [`framework`]: a [`Framework`] is a set of [`Control`]s; each control maps its
//!   id/title to the regulation-ref tokens (as authored in Lipi rules and Pariksha
//!   eval cases) that provide evidence for it. Built in: an **ISO 42001** starter,
//!   plus compact **EU AI Act** and **NIST AI RMF** mappings with cross-references.
//! - [`evidence`]: load a Kavach-format chain (a Pariksha eval run or a node's
//!   audit), end-to-end verify it, and pull out the regulation-linked
//!   [`EvidenceItem`]s - a Pariksha case's explicit refs, or a node gate verdict
//!   linked to a policy rule through the Lipi regulation sidecar.
//! - [`bundle`]: assess every control (satisfied / partial / at_risk / gap) from the
//!   linked evidence and policy coverage, assemble a [`ComplianceBundle`] (manifest
//!   + per-control sections + embedded chain proofs), sign it with the control
//!   plane's issuer key, and [`verify_bundle`] it back - tamper-evident like a
//!   capability token, and self-contained so it re-verifies independently.
//!
//! Pramana verifies chains and signs the bundle; it never edits the record. Control
//! status is derived from signed evidence, never asserted.

#![forbid(unsafe_code)]

pub mod bundle;
pub mod error;
pub mod evidence;
pub mod framework;

pub use bundle::{
    build_report, sign_bundle, verify_bundle, BundleManifest, ComplianceBundle, ComplianceReport,
    ControlAssessment, SourceSummary, Totals, VerifyReport,
};
pub use error::{PramanaError, Result};
pub use evidence::{ChainProof, EvidenceItem, SourceChain};
pub use framework::{
    framework_by_id, frameworks, known_namespaces, validate_regulation_token, Control, Framework,
};
