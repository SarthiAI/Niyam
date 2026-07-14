//! The enrollment client: how an embedded SDK talks to the control plane, exactly
//! like a data-plane node. It enrolls, pulls the compiled policy, the capability
//! issuer bundle and the revocation set, and pushes its signed audit chain. It can
//! never author or override policy: it only pulls and enforces.

use kavach_pq::PublicKeyBundle;

use crate::dto::*;
use crate::error::{Result, SdkError};

/// An enrolled SDK's client to the control plane. Holds the node token minted at
/// enrollment; every subsequent call is node-authenticated.
#[derive(Clone)]
pub struct Client {
    http: reqwest::Client,
    server: String,
    node_token: String,
    node_id: String,
}

impl Client {
    /// Enroll to the control plane and receive a node token. `public_bundle` is the
    /// SDK's audit-chain public verification material, pinned by the control plane so
    /// it can independently re-verify every audit chain the SDK pushes.
    pub async fn enroll(
        server: &str,
        enrollment_token: &str,
        node_name: &str,
        public_bundle: String,
        hybrid: bool,
    ) -> Result<Self> {
        let http = reqwest::Client::new();
        let server = server.trim_end_matches('/').to_string();
        let resp = http
            .post(format!("{server}/v1/enroll"))
            .bearer_auth(enrollment_token)
            .json(&EnrollRequest { name: node_name.to_string(), public_bundle, hybrid })
            .send()
            .await
            .map_err(|e| SdkError::Enroll(e.to_string()))?;
        let resp = error_for_status(resp).await.map_err(|e| SdkError::Enroll(e.to_string()))?;
        let er: EnrollResponse =
            resp.json().await.map_err(|e| SdkError::Enroll(e.to_string()))?;
        Ok(Self { http, server, node_token: er.node_token, node_id: er.node_id })
    }

    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    pub fn server(&self) -> &str {
        &self.server
    }

    /// Pull the compiled Kavach policy the SDK's gate enforces (version, toml).
    pub async fn pull_policy(&self) -> Result<(String, String)> {
        let p: PolicyResponse = self.get_json("/v1/policy").await?;
        Ok((p.version, p.toml))
    }

    /// Pull the capability-token issuer identity (did, public bundle) used to verify
    /// the tokens the SDK is presented.
    pub async fn pull_issuer(&self) -> Result<(String, PublicKeyBundle)> {
        let ir: IssuerResponse = self.get_json("/v1/issuer").await?;
        let bundle: PublicKeyBundle =
            serde_json::from_value(ir.bundle).map_err(|e| SdkError::Serde(e.to_string()))?;
        Ok((ir.issuer_did, bundle))
    }

    /// Pull the current set of revoked capability-token ids.
    pub async fn pull_revocations(&self) -> Result<Vec<String>> {
        let r: RevocationsResponse = self.get_json("/v1/revocations").await?;
        Ok(r.revoked)
    }

    /// Push an audit segment to the control plane, which re-verifies it independently
    /// against the pinned public bundle. Returns the centre's response so the caller
    /// can advance its push cursor or resync from genesis (P13).
    pub async fn push_audit(&self, req: &AuditPushRequest) -> Result<AuditPushResponse> {
        let resp = self
            .http
            .post(format!("{}/v1/audit", self.server))
            .bearer_auth(&self.node_token)
            .json(req)
            .send()
            .await
            .map_err(|e| SdkError::Http(e.to_string()))?;
        let resp = error_for_status(resp).await?;
        resp.json::<AuditPushResponse>()
            .await
            .map_err(|e| SdkError::Http(e.to_string()))
    }

    async fn get_json<T: serde::de::DeserializeOwned>(&self, path: &str) -> Result<T> {
        let resp = self
            .http
            .get(format!("{}{}", self.server, path))
            .bearer_auth(&self.node_token)
            .send()
            .await
            .map_err(|e| SdkError::Http(e.to_string()))?;
        let resp = error_for_status(resp).await?;
        resp.json().await.map_err(|e| SdkError::Serde(e.to_string()))
    }
}

/// Turn a non-2xx response into an [`SdkError::Http`] carrying the body, so a
/// misconfigured server or an unauthorized token surfaces a readable message.
async fn error_for_status(resp: reqwest::Response) -> Result<reqwest::Response> {
    let status = resp.status();
    if status.is_success() {
        Ok(resp)
    } else {
        let body = resp.text().await.unwrap_or_default();
        Err(SdkError::Http(format!("{status}: {body}")))
    }
}
