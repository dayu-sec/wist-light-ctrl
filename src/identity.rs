//! 客户端证书身份解析与 center 服务登记表。
//!
//! - agent：URI SAN `spiffe://<tenant_id>/<environment_id>/agent/<agent_id>`
//!   （与网关 `agent-identity-mtls.md` 同口径）；
//! - center 内部服务：URI SAN `wist://service/<service>`（独立 CA-I 签发）；
//! - 握手期链验由 [`crate::tls`] 的多租户 verifier 完成；这里只解主体。
//!
//! 服务中心的租户范围 / scope 来自部署侧登记表（`[[identity.centers]]`），
//! 不读请求里的自述字段。

use std::collections::HashMap;

use serde::Serialize;
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};

const AGENT_URI_PREFIX: &str = "spiffe://";
const AGENT_URI_MARKER: &str = "/agent/";
const SERVICE_URI_PREFIX: &str = "wist://service/";

/// agent 客户端证书里的身份。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AgentIdentity {
    pub tenant_id: String,
    pub env_id: String,
    pub agent_id: String,
}

impl AgentIdentity {
    pub fn new(
        tenant_id: impl Into<String>,
        env_id: impl Into<String>,
        agent_id: impl Into<String>,
    ) -> Self {
        Self {
            tenant_id: tenant_id.into(),
            env_id: env_id.into(),
            agent_id: agent_id.into(),
        }
    }
}

/// center 内部服务身份（服务名）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CenterIdentity {
    pub service: String,
}

impl CenterIdentity {
    pub fn new(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
        }
    }
}

/// 拼出 agent 的 URI SAN。
pub fn agent_uri(identity: &AgentIdentity) -> String {
    format!(
        "{AGENT_URI_PREFIX}{}/{}{AGENT_URI_MARKER}{}",
        identity.tenant_id, identity.env_id, identity.agent_id
    )
}

/// 从 URI SAN 还原 agent 身份；不是本系统的 agent URI 即报错。
pub fn parse_agent_uri(uri: &str) -> Result<AgentIdentity, String> {
    let rest = uri
        .strip_prefix(AGENT_URI_PREFIX)
        .ok_or_else(|| format!("agent URI must start with `{AGENT_URI_PREFIX}`: {uri}"))?;
    let (tenant_id, rest) = rest
        .split_once('/')
        .ok_or_else(|| format!("agent URI missing tenant segment: {uri}"))?;
    let (env_id, agent_id) = rest
        .split_once(AGENT_URI_MARKER)
        .ok_or_else(|| format!("agent URI missing `{AGENT_URI_MARKER}` segment: {uri}"))?;
    if tenant_id.is_empty() || env_id.is_empty() || agent_id.is_empty() || agent_id.contains('/') {
        return Err(format!(
            "agent URI has an empty or malformed segment: {uri}"
        ));
    }
    Ok(AgentIdentity::new(tenant_id, env_id, agent_id))
}

/// 拼出 center 服务 URI SAN。
pub fn service_uri(service: &str) -> String {
    format!("{SERVICE_URI_PREFIX}{service}")
}

/// 从 URI SAN 还原 center 服务名。
pub fn parse_service_uri(uri: &str) -> Result<CenterIdentity, String> {
    let service = uri
        .strip_prefix(SERVICE_URI_PREFIX)
        .ok_or_else(|| format!("service URI must start with `{SERVICE_URI_PREFIX}`: {uri}"))?;
    if service.is_empty() || service.contains('/') {
        return Err(format!("service URI has an empty or malformed name: {uri}"));
    }
    Ok(CenterIdentity::new(service))
}

/// 从已验链的客户端叶证书 DER 解析身份。
///
/// 先找 agent URI SAN，再找 service URI SAN；都没有报错。
pub fn identity_from_certificate_der(certificate_der: &[u8]) -> Result<ClientIdentity, String> {
    let (_, certificate) = X509Certificate::from_der(certificate_der)
        .map_err(|err| format!("failed to parse client certificate: {err}"))?;
    let san = certificate
        .subject_alternative_name()
        .map_err(|err| format!("failed to read client certificate SAN: {err}"))?
        .ok_or_else(|| "client certificate has no subject alternative name".to_string())?;

    let mut agent = None;
    let mut center = None;
    for name in &san.value.general_names {
        if let GeneralName::URI(uri) = name {
            if agent.is_none()
                && let Ok(identity) = parse_agent_uri(uri)
            {
                agent = Some(identity);
            }
            if center.is_none()
                && let Ok(identity) = parse_service_uri(uri)
            {
                center = Some(identity);
            }
        }
    }
    match (agent, center) {
        (Some(agent), None) => Ok(ClientIdentity::Agent(agent)),
        (None, Some(center)) => Ok(ClientIdentity::Center(center)),
        (Some(_), Some(_)) => {
            Err("client certificate must not carry both agent and service URI SANs".to_string())
        }
        (None, None) => Err("client certificate has no agent or service URI SAN".to_string()),
    }
}

/// 已验链的客户端身份。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientIdentity {
    Agent(AgentIdentity),
    Center(CenterIdentity),
}

/// center 服务登记条目（来自 `[[identity.centers]]`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CenterGrant {
    pub service: String,
    /// 该服务身份限定的租户。
    pub tenant_id: String,
    /// 允许的 scope 白名单。
    pub scopes: Vec<String>,
}

impl CenterGrant {
    pub fn has_scope(&self, required: &str) -> bool {
        self.scopes
            .iter()
            .any(|scope| scope == required || scope == "probe:*")
    }
}

/// center 服务登记表：服务名 → 租户与 scope。
#[derive(Debug, Clone, Default)]
pub struct CenterRegistry {
    grants: HashMap<String, CenterGrant>,
}

impl CenterRegistry {
    pub fn from_grants(grants: impl IntoIterator<Item = CenterGrant>) -> Self {
        let map = grants
            .into_iter()
            .map(|grant| (grant.service.clone(), grant))
            .collect();
        Self { grants: map }
    }

    pub fn get(&self, service: &str) -> Option<&CenterGrant> {
        self.grants.get(service)
    }

    pub fn len(&self) -> usize {
        self.grants.len()
    }

    pub fn is_empty(&self) -> bool {
        self.grants.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_uri_round_trips() {
        let identity = AgentIdentity::new("tenant-a", "env-prod", "agent-1");
        let uri = agent_uri(&identity);
        assert_eq!(uri, "spiffe://tenant-a/env-prod/agent/agent-1");
        assert_eq!(parse_agent_uri(&uri).unwrap(), identity);
    }

    #[test]
    fn malformed_agent_uris_are_rejected() {
        assert!(parse_agent_uri("spiffe://tenant/env/agent/").is_err());
        assert!(parse_agent_uri("spiffe://tenant/agent/a").is_err());
        assert!(parse_agent_uri("spiffe:///env/agent/a").is_err());
        assert!(parse_agent_uri("spiffe://tenant/env/agent/a/b").is_err());
        assert!(parse_agent_uri("wist://service/wist-center").is_err());
    }

    #[test]
    fn service_uri_round_trips() {
        let uri = service_uri("wist-center");
        assert_eq!(parse_service_uri(&uri).unwrap().service, "wist-center");
        assert!(parse_service_uri("wist://service/").is_err());
        assert!(parse_service_uri("spiffe://tenant/env/agent/a").is_err());
    }

    #[test]
    fn scope_wildcard_and_exact_match() {
        let grant = CenterGrant {
            service: "wist-center".into(),
            tenant_id: "tenant-a".into(),
            scopes: vec!["probe:write".into()],
        };
        assert!(grant.has_scope("probe:write"));
        assert!(!grant.has_scope("probe:read"));

        let wildcard = CenterGrant {
            scopes: vec!["probe:*".into()],
            ..grant
        };
        assert!(wildcard.has_scope("probe:write"));
    }
}
