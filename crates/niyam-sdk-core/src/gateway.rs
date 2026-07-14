//! Governed model traffic. A team that embeds the gate still makes model calls;
//! those calls, content safety (Drishti) and budgets are enforced by pointing the
//! team's OpenAI/Anthropic-compatible client at a running Niyam gateway rather than
//! at the provider directly. The SDK deliberately does NOT re-implement safety in
//! each app: that would let every app carry its own model copy and drift from the
//! central thresholds, which is exactly the self-policing-outside-the-centre the
//! platform forbids. Safety stays a single, centrally-governed gateway concern.

/// A pointer to a governed Niyam gateway plus the client key minted for this team.
#[derive(Clone)]
pub struct Gateway {
    base_url: String,
    client_key: String,
}

impl Gateway {
    /// Point at a gateway `base_url` (e.g. `http://gw.internal:8080`) with the
    /// `client_key` the control plane minted for this team.
    pub fn new(base_url: impl Into<String>, client_key: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            client_key: client_key.into(),
        }
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// The base URL to set on an OpenAI-compatible client so its calls are governed.
    pub fn openai_base_url(&self) -> String {
        format!("{}/v1", self.base_url)
    }

    /// The `Authorization` header value carrying the governed client key.
    pub fn authorization(&self) -> String {
        format!("Bearer {}", self.client_key)
    }

    /// Every header to attach to a governed model request (name, value) pairs.
    pub fn headers(&self) -> Vec<(String, String)> {
        vec![("Authorization".to_string(), self.authorization())]
    }
}
