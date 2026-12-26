//! 客户端证书身份解析（agent）。
//!
//! - agent：URI SAN `spiffe://<tenant_id>/<environment_id>/agent/<agent_id>`
//!   （与网关 `agent-identity-mtls.md` 同口径）；
//! - 握手期链验由 [`crate::tls`] 的多租户 verifier 完成；这里只解主体。
//!
//! 灯塔不再接受 center 的服务身份登记：测试许可由灯塔出站向中心拉取（`[center]`），
//! 入站 mTLS 只服务 agentd 认领。

use serde::Serialize;
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};

const AGENT_URI_PREFIX: &str = "spiffe://";
const AGENT_URI_MARKER: &str = "/agent/";
/// 网关 agent CA 中间证书里的网关 URI SAN 前缀（中心 CA-G 签发）。
const GATEWAY_URI_PREFIX: &str = "wist://gateway/";

/// agent 客户端证书里的身份。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AgentIdentity {
    pub tenant_id: String,
    pub env_id: String,
    pub agent_id: String,
    /// 客户端证书链里中间 CA（中心 CA-G 签发的网关 agent CA）标注的网关 id。
    ///
    /// 旧租户 CA 模式（无中间证书）为 `None`；A 方案下共享灯塔用它做认领者绑定。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gateway_id: Option<String>,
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
            gateway_id: None,
        }
    }

    pub fn with_gateway_id(mut self, gateway_id: Option<String>) -> Self {
        self.gateway_id = gateway_id;
        self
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

/// 从已验链的客户端叶证书 DER 解析 agent 身份。
pub fn identity_from_certificate_der(certificate_der: &[u8]) -> Result<AgentIdentity, String> {
    let (_, certificate) = X509Certificate::from_der(certificate_der)
        .map_err(|err| format!("failed to parse client certificate: {err}"))?;
    let san = certificate
        .subject_alternative_name()
        .map_err(|err| format!("failed to read client certificate SAN: {err}"))?
        .ok_or_else(|| "client certificate has no subject alternative name".to_string())?;

    for name in &san.value.general_names {
        if let GeneralName::URI(uri) = name
            && let Ok(identity) = parse_agent_uri(uri)
        {
            return Ok(identity);
        }
    }
    Err("client certificate has no agent URI SAN".to_string())
}

/// 从中间 CA 证书 DER 读网关 URI SAN（`wist://gateway/<gateway_id>`）。
///
/// 不是网关 agent CA（没有该 URI SAN）则返回 `None`。
pub fn gateway_id_from_certificate_der(certificate_der: &[u8]) -> Option<String> {
    let (_, certificate) = X509Certificate::from_der(certificate_der).ok()?;
    let san = certificate.subject_alternative_name().ok()??;
    for name in &san.value.general_names {
        if let GeneralName::URI(uri) = name
            && let Some(id) = uri
                .strip_prefix(GATEWAY_URI_PREFIX)
                .filter(|id| !id.is_empty())
        {
            return Some(id.to_string());
        }
    }
    None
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
}
