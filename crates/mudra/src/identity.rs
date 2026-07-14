//! Agent identity: a cryptographic identity for an autonomous agent.
//!
//! An agent holds a hybrid `KavachKeyPair` (ML-DSA-65 + Ed25519, matching the
//! trust root). Its DID is either `did:key` (self-contained: the Ed25519 half is
//! encoded into the identifier, the interoperable multicodec form) or `did:web`
//! (anchored at a domain). Either way the full hybrid public bundle is the
//! resolvable key material carried in the DID document, so the post-quantum half
//! travels with the identity. The keypair also signs attenuation layers.

use kavach_pq::{KavachKeyPair, PublicKeyBundle, Signer};
use serde::{Deserialize, Serialize};

use crate::error::{MudraError, Result};

/// Multicodec prefix for an Ed25519 public key (0xed), varint-encoded.
const ED25519_MULTICODEC: [u8; 2] = [0xed, 0x01];

/// How an agent's DID is anchored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "kebab-case")]
pub enum DidMethod {
    /// `did:key` - the identifier itself encodes the Ed25519 public key.
    Key,
    /// `did:web` - anchored at a domain, resolved over HTTPS.
    Web {
        /// The domain (e.g. `niyam.example.com`).
        domain: String,
        /// Optional path segments after the domain.
        #[serde(default)]
        path: Vec<String>,
    },
}

/// An agent identity: its DID, how it is anchored, and its hybrid keypair.
pub struct AgentIdentity {
    did: String,
    method: DidMethod,
    keypair: KavachKeyPair,
}

/// The public, storable view of an agent identity (no secret key material).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentRecord {
    /// The agent's DID.
    pub did: String,
    /// How the DID is anchored.
    pub method: DidMethod,
    /// The agent's hybrid public verification bundle (resolvable key material).
    pub bundle: PublicKeyBundle,
}

impl AgentIdentity {
    /// Generate a fresh agent identity anchored as `did:key`.
    pub fn generate_key() -> Result<Self> {
        let keypair =
            KavachKeyPair::generate().map_err(|e| MudraError::Identity(e.to_string()))?;
        let did = did_key(&keypair.public_keys().ed25519_verifying_key)?;
        Ok(Self { did, method: DidMethod::Key, keypair })
    }

    /// Generate a fresh agent identity anchored as `did:web` at `domain` with an
    /// optional path (e.g. `["agents", "billing-bot"]`).
    pub fn generate_web(domain: impl Into<String>, path: Vec<String>) -> Result<Self> {
        let keypair =
            KavachKeyPair::generate().map_err(|e| MudraError::Identity(e.to_string()))?;
        let domain = domain.into();
        let did = did_web(&domain, &path);
        Ok(Self { did, method: DidMethod::Web { domain, path }, keypair })
    }

    /// Adopt an existing keypair under a chosen method (used when the control
    /// plane holds the keypair it issued).
    pub fn from_keypair(keypair: KavachKeyPair, method: DidMethod) -> Result<Self> {
        let did = match &method {
            DidMethod::Key => did_key(&keypair.public_keys().ed25519_verifying_key)?,
            DidMethod::Web { domain, path } => did_web(domain, path),
        };
        Ok(Self { did, method, keypair })
    }

    /// The agent's DID.
    pub fn did(&self) -> &str {
        &self.did
    }

    /// How the DID is anchored.
    pub fn method(&self) -> &DidMethod {
        &self.method
    }

    /// The agent's keypair.
    pub fn keypair(&self) -> &KavachKeyPair {
        &self.keypair
    }

    /// The agent's hybrid public verification bundle.
    pub fn public_bundle(&self) -> PublicKeyBundle {
        self.keypair.public_keys()
    }

    /// A signer bound to this agent's keypair, used to sign attenuation layers.
    pub fn signer(&self, hybrid: bool) -> Signer {
        Signer::from_keypair(&self.keypair, hybrid)
    }

    /// The public, storable record for this identity.
    pub fn record(&self) -> AgentRecord {
        AgentRecord {
            did: self.did.clone(),
            method: self.method.clone(),
            bundle: self.public_bundle(),
        }
    }

    /// A W3C-shaped DID document. The classical Ed25519 half is exposed as a
    /// standard verification method; the full hybrid bundle (including the
    /// ML-DSA-65 post-quantum key) is carried under a Niyam-namespaced field so
    /// the post-quantum material resolves with the identity.
    pub fn did_document(&self) -> serde_json::Value {
        let bundle = self.public_bundle();
        let multibase = format!(
            "z{}",
            bs58::encode(
                ED25519_MULTICODEC
                    .iter()
                    .copied()
                    .chain(bundle.ed25519_verifying_key.iter().copied())
                    .collect::<Vec<u8>>()
            )
            .into_string()
        );
        serde_json::json!({
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": self.did,
            "verificationMethod": [{
                "id": format!("{}#keys-1", self.did),
                "type": "Ed25519VerificationKey2020",
                "controller": self.did,
                "publicKeyMultibase": multibase,
            }],
            "niyam:hybridPublicKeyBundle": bundle,
        })
    }
}

/// Encode an Ed25519 public key as a `did:key` identifier.
fn did_key(ed25519_vk: &[u8]) -> Result<String> {
    if ed25519_vk.len() != 32 {
        return Err(MudraError::Identity(format!(
            "Ed25519 key must be 32 bytes for did:key, got {}",
            ed25519_vk.len()
        )));
    }
    let mut buf = Vec::with_capacity(2 + ed25519_vk.len());
    buf.extend_from_slice(&ED25519_MULTICODEC);
    buf.extend_from_slice(ed25519_vk);
    Ok(format!("did:key:z{}", bs58::encode(buf).into_string()))
}

/// Format a `did:web` identifier from a domain and optional path segments.
fn did_web(domain: &str, path: &[String]) -> String {
    let mut did = format!("did:web:{}", domain);
    for seg in path {
        did.push(':');
        did.push_str(seg);
    }
    did
}
