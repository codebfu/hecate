//! Copyright (C) 2026 Gaultier HUBERT
//! SPDX-License-Identifier: GPL-3.0-or-later

//! Types for Propylaea proxy enrollment and sync with Hecate.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::agent::AgentState;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProxyState {
    PendingApproval,
    Active,
    Revoked,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProxyEnrollRequest {
    pub enrollment_token: String,
    /// When set, must match a proxy-bound enrollment token (re-enroll).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_id: Option<Uuid>,
    pub public_key: String,
    pub hostname: String,
    pub version: String,
    #[serde(default)]
    pub attestation: serde_json::Value,
    /// Agent-facing base URL of this proxy (`PUBLIC_URL`), used by the Hecate UI to
    /// build enrollment commands and QR codes. Omitted by older proxies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProxyEnrollResponse {
    pub proxy_id: Uuid,
    pub state: ProxyState,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum ProxyRateLimitClass {
    Enroll,
    Allowed,
    Unrecognized,
}

impl ProxyRateLimitClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Enroll => "enroll",
            Self::Allowed => "allowed",
            Self::Unrecognized => "unrecognized",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "enroll" => Some(Self::Enroll),
            "allowed" => Some(Self::Allowed),
            "unrecognized" => Some(Self::Unrecognized),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProxyRateLimitEntry {
    pub ip: String,
    pub class: ProxyRateLimitClass,
    pub count: u32,
    pub limit: u32,
    /// RFC3339 timestamp when the current window started.
    pub window_started_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProxyRateLimitUnban {
    pub ip: String,
    pub class: ProxyRateLimitClass,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProxyHeartbeatRequest {
    pub version: String,
    pub uptime_secs: u64,
    pub hostname: String,
    /// Currently limited client IPs (count > limit), reported by Propylaea.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rate_limits: Vec<ProxyRateLimitEntry>,
    /// Agent-facing base URL (`PUBLIC_URL`); `None` clears a previously reported URL.
    #[serde(default)]
    pub public_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProxySyncAgent {
    pub agent_id: Uuid,
    pub credential_pubkey: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_pubkey_previous: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_pubkey_previous_expires_at: Option<String>,
    pub state: AgentState,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProxySyncEnrollmentToken {
    pub token_hmac: String,
    pub expires_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound_machine_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound_proxy_id: Option<Uuid>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProxySyncResponse {
    pub agents: Vec<ProxySyncAgent>,
    pub enrollment_tokens: Vec<ProxySyncEnrollmentToken>,
    #[serde(default)]
    pub proxy_enrollment_tokens: Vec<ProxySyncEnrollmentToken>,
    /// Pending operator unbans for this proxy (delivered once via sync).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rate_limit_unbans: Vec<ProxyRateLimitUnban>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProxySummary {
    pub id: Uuid,
    pub hostname: String,
    pub state: ProxyState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub enrolled_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<String>,
}

/// HTTP path constants for proxy↔Hecate communication.
pub mod paths {
    pub const ENROLL: &str = "/api/v1/proxy/enroll";
    pub const SYNC: &str = "/api/v1/proxy/sync";
    pub const HEARTBEAT: &str = "/api/v1/proxy/heartbeat";
}

/// Maximum length of an agent-facing public URL.
pub const MAX_PUBLIC_URL_LEN: usize = 255;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PublicUrlError {
    #[error("public URL is too long (max {MAX_PUBLIC_URL_LEN} characters)")]
    TooLong,
    #[error("public URL is not a valid URL: {0}")]
    Invalid(String),
    #[error("public URL must use https")]
    NotHttps,
    #[error("public URL must not contain credentials, a query or a fragment")]
    ExtraParts,
}

/// Validate and normalize the agent-facing base URL of a proxy or server.
///
/// Agents send their requests to this URL, so it must be `https` with a host,
/// without credentials, query or fragment. A path prefix is allowed (reverse
/// proxies); the trailing slash is removed.
pub fn normalize_public_url(raw: &str) -> Result<String, PublicUrlError> {
    let trimmed = raw.trim();
    if trimmed.len() > MAX_PUBLIC_URL_LEN {
        return Err(PublicUrlError::TooLong);
    }
    let parsed =
        url::Url::parse(trimmed).map_err(|error| PublicUrlError::Invalid(error.to_string()))?;
    if parsed.scheme() != "https" {
        return Err(PublicUrlError::NotHttps);
    }
    if parsed.host_str().is_none_or(str::is_empty) {
        return Err(PublicUrlError::Invalid("missing host".into()));
    }
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(PublicUrlError::ExtraParts);
    }
    Ok(parsed.as_str().trim_end_matches('/').to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_https_urls() {
        assert_eq!(
            normalize_public_url(" https://Proxy.Example:8443/ ").unwrap(),
            "https://proxy.example:8443"
        );
        assert_eq!(
            normalize_public_url("https://edge.example/hecate/").unwrap(),
            "https://edge.example/hecate"
        );
    }

    #[test]
    fn rejects_unsafe_urls() {
        assert_eq!(
            normalize_public_url("http://proxy.example").unwrap_err(),
            PublicUrlError::NotHttps
        );
        assert_eq!(
            normalize_public_url("https://user:pw@proxy.example").unwrap_err(),
            PublicUrlError::ExtraParts
        );
        assert_eq!(
            normalize_public_url("https://proxy.example/?a=1").unwrap_err(),
            PublicUrlError::ExtraParts
        );
        assert!(matches!(
            normalize_public_url("not a url").unwrap_err(),
            PublicUrlError::Invalid(_)
        ));
        let long = format!("https://{}.example", "a".repeat(300));
        assert_eq!(normalize_public_url(&long).unwrap_err(), PublicUrlError::TooLong);
    }

    #[test]
    fn heartbeat_public_url_is_optional_on_the_wire() {
        let legacy: ProxyHeartbeatRequest = serde_json::from_value(serde_json::json!({
            "version": "1.0.0", "uptime_secs": 1, "hostname": "edge"
        }))
        .unwrap();
        assert_eq!(legacy.public_url, None);

        let enroll: ProxyEnrollRequest = serde_json::from_value(serde_json::json!({
            "enrollment_token": "t", "public_key": "k", "hostname": "edge", "version": "1",
            "public_url": "https://edge.example"
        }))
        .unwrap();
        assert_eq!(enroll.public_url.as_deref(), Some("https://edge.example"));
    }
}
