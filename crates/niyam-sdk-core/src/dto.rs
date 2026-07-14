//! Wire DTOs for talking to the control plane. These mirror the `/v1` node-facing
//! contract in the `niyam` binary's `protocol` module. The SDK core is a standalone
//! crate (a binding can be built without the whole binary), so the small set of
//! shapes it needs is declared here rather than depended on.

use serde::{Deserialize, Serialize};

#[derive(Serialize)]
pub struct EnrollRequest {
    pub name: String,
    pub public_bundle: String,
    pub hybrid: bool,
}

#[derive(Deserialize)]
pub struct EnrollResponse {
    pub node_id: String,
    pub node_token: String,
}

#[derive(Deserialize)]
pub struct PolicyResponse {
    pub version: String,
    pub toml: String,
}

#[derive(Deserialize)]
pub struct IssuerResponse {
    pub issuer_did: String,
    pub bundle: serde_json::Value,
}

#[derive(Deserialize)]
pub struct RevocationsResponse {
    pub revoked: Vec<String>,
}

#[derive(Serialize)]
pub struct AuditPushRequest {
    pub jsonl: String,
    pub entry_count: u64,
    pub total_entries: u64,
    pub from_index: u64,
    pub previous_hash: String,
    pub verified: bool,
}

/// The SDK reads only what it needs to advance its push cursor; other fields the
/// centre returns (`ok`, `center_verified`) are ignored.
#[derive(Deserialize)]
pub struct AuditPushResponse {
    #[serde(default)]
    pub next_index: u64,
    #[serde(default)]
    pub resync: bool,
}
