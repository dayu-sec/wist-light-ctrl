//! 服务配置：配置文件路径来自参数或 `WIST_LIGHT_CONFIG`，缺省 `/etc/wist-light/wist-light-ctrl.toml`。
//!
//! 两条纪律：
//! 1. **`${SEC_XXX}` 由本服务展开**：先查 `WIST_LIGHT_SEC_FILE` 指向的 YAML（缺省
//!    `~/.galaxy/sec_value.yml`），再用进程环境变量覆盖；展开后仍有占位符就拒绝启动
//!    （fail-closed，绝不把 `${...}` 当字面值用）；
//! 2. **身份锚点来自配置**：`[identity]` 里是服务器证书、center 服务 CA、center 登记表
//!    与按租户的 agent CA 信任锚；缺省不启用 mTLS（API 因缺少已验证身份而全部拒绝）。

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use orion_sec::sec::NoSecConv;
use orion_sec::{SecFileFmt, load_sec_dict, load_secfile_by};
use orion_variate::vars::{EnvChecker, EnvDict, EnvEvaluable, ValueType};
use serde::Deserialize;

use crate::identity::{CenterGrant, CenterRegistry};

/// 密钥文件路径的环境变量名。
const SEC_FILE_ENV: &str = "WIST_LIGHT_SEC_FILE";

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub server: ServerConfig,
    pub vantage: VantageConfig,
    #[serde(default)]
    pub probe: ProbeConfig,
    #[serde(default)]
    pub limits: LimitsConfig,
    #[serde(default)]
    pub storage: StorageConfig,
    /// 配置了才启用 mTLS；未配置时服务可启动，但所有 API 因无已验证身份而拒绝。
    #[serde(default)]
    pub identity: Option<IdentityConfig>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// API 监听地址（配置了 `[identity]` 时是 mTLS 监听）。
    pub listen_addr: String,
    /// 明文探活监听地址（只服务 `/livez`、`/healthz`；mTLS 下供编排/反代探活）。
    #[serde(default)]
    pub health_listen_addr: Option<String>,
    /// 对外基址（OpenAPI servers / 探活用）。
    #[serde(default)]
    pub public_base_url: String,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct VantageConfig {
    /// 这个实例的 vantage 身份（多 vantage 时每个实例唯一）。
    pub id: String,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProbeConfig {
    /// 单个目标的 TCP connect 超时（毫秒）。
    #[serde(default = "default_connect_timeout_ms")]
    pub connect_timeout_ms: u64,
    /// 登记任务不指定 ttl_seconds 时的默认有效期（秒）。
    #[serde(default = "default_task_ttl_secs")]
    pub default_task_ttl_secs: u64,
    /// 允许的最大有效期（秒）；超出的登记被拒。
    #[serde(default = "default_max_task_ttl_secs")]
    pub max_task_ttl_secs: u64,
    /// 单个任务允许的最大目标数。
    #[serde(default = "default_max_targets_per_task")]
    pub max_targets_per_task: usize,
}

fn default_connect_timeout_ms() -> u64 {
    2000
}
fn default_task_ttl_secs() -> u64 {
    120
}
fn default_max_task_ttl_secs() -> u64 {
    900
}
fn default_max_targets_per_task() -> usize {
    16
}

impl Default for ProbeConfig {
    fn default() -> Self {
        Self {
            connect_timeout_ms: default_connect_timeout_ms(),
            default_task_ttl_secs: default_task_ttl_secs(),
            max_task_ttl_secs: default_max_task_ttl_secs(),
            max_targets_per_task: default_max_targets_per_task(),
        }
    }
}

/// 每租户 / 每 agent 的限流与配额（防邻居噪音）。
///
/// 数值为 `0` 表示不限制该项。
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LimitsConfig {
    /// 单租户每分钟最多登记任务数。
    #[serde(default = "default_register_per_tenant")]
    pub register_per_tenant_per_minute: u32,
    /// 单 agent 每分钟最多认领数。
    #[serde(default = "default_claims_per_agent")]
    pub claims_per_agent_per_minute: u32,
    /// 单租户同时进行的探测数上限。
    #[serde(default = "default_active_probes_per_tenant")]
    pub max_active_probes_per_tenant: u32,
    /// 单 agent 同时进行的探测数上限。
    #[serde(default = "default_active_probes_per_agent")]
    pub max_active_probes_per_agent: u32,
    /// 单租户未完成（pending/probing）任务配额。
    #[serde(default = "default_active_tasks_per_tenant")]
    pub max_active_tasks_per_tenant: u32,
    /// 单 agent 未完成任务配额。
    #[serde(default = "default_active_tasks_per_agent")]
    pub max_active_tasks_per_agent: u32,
}

fn default_register_per_tenant() -> u32 {
    60
}
fn default_claims_per_agent() -> u32 {
    30
}
fn default_active_probes_per_tenant() -> u32 {
    4
}
fn default_active_probes_per_agent() -> u32 {
    2
}
fn default_active_tasks_per_tenant() -> u32 {
    100
}
fn default_active_tasks_per_agent() -> u32 {
    8
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            register_per_tenant_per_minute: default_register_per_tenant(),
            claims_per_agent_per_minute: default_claims_per_agent(),
            max_active_probes_per_tenant: default_active_probes_per_tenant(),
            max_active_probes_per_agent: default_active_probes_per_agent(),
            max_active_tasks_per_tenant: default_active_tasks_per_tenant(),
            max_active_tasks_per_agent: default_active_tasks_per_agent(),
        }
    }
}

/// 任务/结果持久化。`database_url` 为空时用内存账本（重启丢失）。
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StorageConfig {
    /// PG URL；支持 `${SEC_...}` 占位（口令不进配置文件明文）。
    #[serde(default)]
    pub database_url: Option<String>,
    /// 过期后保留多久用于幂等重试/生命周期语义（秒）。
    #[serde(default = "default_retention_after_expiry_secs")]
    pub retention_after_expiry_secs: u64,
}

fn default_retention_after_expiry_secs() -> u64 {
    300
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            database_url: None,
            retention_after_expiry_secs: default_retention_after_expiry_secs(),
        }
    }
}

/// 客户端证书/mTLS 身份配置。
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct IdentityConfig {
    /// 本服务服务器证书（PEM，含链）。
    pub server_cert_path: PathBuf,
    /// 本服务私钥（PEM，0600）。
    pub server_key_path: PathBuf,
    /// 内部服务 CA（CA-I）：center 服务客户端证书的信任锚。
    pub center_ca_path: PathBuf,
    /// center 服务登记表（服务名 → 租户 / scope）。
    #[serde(default)]
    pub centers: Vec<CenterServiceConfig>,
    /// 按租户的 agent CA 信任锚（每个租户可多份 CA 用于轮换，放同一 PEM 文件）。
    #[serde(default)]
    pub tenant_agent_cas: Vec<TenantAgentCaConfig>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CenterServiceConfig {
    /// 服务证书 URI SAN `wist://service/<service>` 里的服务名。
    pub service: String,
    /// 该 center 服务身份限定的租户。
    pub tenant_id: String,
    /// 允许的 scope 列表（如 `probe:write`）。
    #[serde(default)]
    pub scopes: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TenantAgentCaConfig {
    /// 租户 ID，必须与 agent 证书 URI SAN 的 `tenant_id` 一致。
    pub tenant_id: String,
    /// 该租户 agent CA 信任锚 PEM 路径。
    pub ca_path: PathBuf,
}

impl IdentityConfig {
    pub fn center_registry(&self) -> CenterRegistry {
        CenterRegistry::from_grants(self.centers.iter().map(|center| CenterGrant {
            service: center.service.clone(),
            tenant_id: center.tenant_id.clone(),
            scopes: center.scopes.clone(),
        }))
    }
}

impl Config {
    pub fn load(path: Option<&Path>) -> anyhow::Result<Self> {
        let path = match path {
            Some(path) => path.to_path_buf(),
            None => default_config_path(),
        };
        let text = std::fs::read_to_string(&path)
            .with_context(|| format!("read config {}", path.display()))?;
        let dict = secret_dict()?;
        Self::parse_with(&text, &dict).with_context(|| format!("parse config {}", path.display()))
    }

    pub fn parse(text: &str) -> anyhow::Result<Self> {
        Self::parse_with(text, &EnvDict::new())
    }

    pub fn parse_with(raw: &str, dict: &EnvDict) -> anyhow::Result<Self> {
        let expanded: String = raw.to_string().env_eval(dict);
        if expanded.needs_env_eval() {
            bail!(
                "unresolved variable(s) in config: {}",
                expanded.list_env_vars().join(", ")
            );
        }
        let config: Config = toml::from_str(&expanded).context("decode toml")?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        if self.server.listen_addr.trim().is_empty() {
            bail!("server.listen_addr is required");
        }
        self.server
            .listen_addr
            .parse::<std::net::SocketAddr>()
            .with_context(|| format!("invalid server.listen_addr: {}", self.server.listen_addr))?;
        if let Some(health_addr) = &self.server.health_listen_addr {
            health_addr
                .parse::<std::net::SocketAddr>()
                .with_context(|| format!("invalid server.health_listen_addr: {health_addr}"))?;
        }
        if self.vantage.id.trim().is_empty() {
            bail!("vantage.id is required");
        }
        if self.probe.connect_timeout_ms == 0 {
            bail!("probe.connect_timeout_ms must be > 0");
        }
        if self.probe.default_task_ttl_secs == 0
            || self.probe.default_task_ttl_secs > self.probe.max_task_ttl_secs
        {
            bail!("probe.default_task_ttl_secs must be in 1..=max_task_ttl_secs");
        }
        if self.probe.max_targets_per_task == 0 {
            bail!("probe.max_targets_per_task must be > 0");
        }
        if self.storage.retention_after_expiry_secs == 0 {
            bail!("storage.retention_after_expiry_secs must be > 0");
        }
        if let Some(identity) = &self.identity {
            validate_identity(identity)?;
        }
        Ok(())
    }
}

fn validate_identity(identity: &IdentityConfig) -> anyhow::Result<()> {
    for (label, path) in [
        ("identity.server_cert_path", &identity.server_cert_path),
        ("identity.server_key_path", &identity.server_key_path),
        ("identity.center_ca_path", &identity.center_ca_path),
    ] {
        if path.as_os_str().is_empty() {
            bail!("{label} is required");
        }
    }
    if identity.centers.is_empty() {
        bail!("identity.centers must not be empty");
    }
    let mut services = HashSet::new();
    for center in &identity.centers {
        if center.service.trim().is_empty() {
            bail!("identity.centers[].service is required");
        }
        if center.tenant_id.trim().is_empty() {
            bail!("identity.centers[].tenant_id is required");
        }
        if center.scopes.is_empty() {
            bail!("identity.centers[].scopes must not be empty");
        }
        if !services.insert(center.service.trim().to_string()) {
            bail!("duplicate center service: {}", center.service);
        }
    }
    if identity.tenant_agent_cas.is_empty() {
        bail!("identity.tenant_agent_cas must not be empty");
    }
    let mut tenants = HashSet::new();
    for ca in &identity.tenant_agent_cas {
        if ca.tenant_id.trim().is_empty() {
            bail!("identity.tenant_agent_cas[].tenant_id is required");
        }
        if ca.ca_path.as_os_str().is_empty() {
            bail!("identity.tenant_agent_cas[].ca_path is required");
        }
        if !tenants.insert(ca.tenant_id.trim().to_string()) {
            bail!("duplicate tenant agent CA: {}", ca.tenant_id);
        }
    }
    Ok(())
}

pub fn default_config_path() -> PathBuf {
    std::env::var_os("WIST_LIGHT_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/etc/wist-light/wist-light-ctrl.toml"))
}

/// 密钥字典：先读密钥文件，再用进程环境变量覆盖（环境优先）。
fn secret_dict() -> anyhow::Result<EnvDict> {
    let mut dict = match std::env::var_os(SEC_FILE_ENV).filter(|path| !path.is_empty()) {
        Some(path) => load_sec_file(Path::new(&path))?,
        None => load_sec_dict().unwrap_or_default(),
    };
    for (key, value) in std::env::vars() {
        dict.insert(key, ValueType::from(value.as_str()));
    }
    Ok(dict)
}

fn load_sec_file(path: &Path) -> anyhow::Result<EnvDict> {
    if !path.exists() {
        bail!(
            "secrets file not found: {} ({SEC_FILE_ENV})",
            path.display()
        );
    }
    let space = load_secfile_by(path.to_path_buf(), SecFileFmt::Yaml)
        .map_err(|err| anyhow::anyhow!("failed to load secrets {}: {err}", path.display()))?;
    let mut dict = EnvDict::new();
    for (key, value) in space.no_sec() {
        dict.insert(key, value);
    }
    Ok(dict)
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: &str = r#"
[server]
listen_addr = "127.0.0.1:19500"
public_base_url = "https://light.example.com"

[vantage]
id = "vantage-dev-1"
"#;

    const WITH_IDENTITY: &str = r#"
[server]
listen_addr = "0.0.0.0:19500"

[vantage]
id = "vantage-prod-1"

[identity]
server_cert_path = "/etc/wist-light/tls/server.crt.pem"
server_key_path = "/etc/wist-light/tls/server.key.pem"
center_ca_path = "/etc/wist-light/tls/center-ca.pem"

[[identity.centers]]
service = "wist-center"
tenant_id = "tenant-a"
scopes = ["probe:write"]

[[identity.tenant_agent_cas]]
tenant_id = "tenant-a"
ca_path = "/etc/wist-light/trust/tenant-a-agent-ca.pem"
"#;

    #[test]
    fn parses_minimal_config_with_default_policies() {
        let config = Config::parse(EXAMPLE).expect("parse");
        assert_eq!(config.server.listen_addr, "127.0.0.1:19500");
        assert_eq!(config.vantage.id, "vantage-dev-1");
        assert_eq!(config.probe, ProbeConfig::default());
        assert_eq!(config.limits, LimitsConfig::default());
        assert_eq!(config.storage, StorageConfig::default());
        assert!(config.identity.is_none());
    }

    #[test]
    fn parses_identity_and_builds_center_registry() {
        let config = Config::parse(WITH_IDENTITY).expect("parse");
        let identity = config.identity.expect("identity");
        let registry = identity.center_registry();
        let grant = registry.get("wist-center").expect("grant");
        assert_eq!(grant.tenant_id, "tenant-a");
        assert!(grant.has_scope("probe:write"));
        assert_eq!(identity.tenant_agent_cas.len(), 1);
    }

    #[test]
    fn rejects_blank_vantage_id() {
        let text = EXAMPLE.replace("vantage-dev-1", " ");
        assert!(Config::parse(&text).is_err());
    }

    #[test]
    fn rejects_unknown_fields() {
        let text = format!("{EXAMPLE}\nunknown = 1\n");
        assert!(Config::parse(&text).is_err());
    }

    #[test]
    fn rejects_default_ttl_above_max() {
        let text =
            format!("{EXAMPLE}\n[probe]\ndefault_task_ttl_secs = 1000\nmax_task_ttl_secs = 60\n");
        assert!(Config::parse(&text).is_err());
    }

    #[test]
    fn rejects_identity_without_centers_or_tenant_cas() {
        let no_centers = WITH_IDENTITY.replace(
            "[[identity.centers]]\nservice = \"wist-center\"\ntenant_id = \"tenant-a\"\nscopes = [\"probe:write\"]\n",
            "",
        );
        assert!(Config::parse(&no_centers).is_err());
        let no_agents = WITH_IDENTITY.replace(
            "[[identity.tenant_agent_cas]]\ntenant_id = \"tenant-a\"\nca_path = \"/etc/wist-light/trust/tenant-a-agent-ca.pem\"\n",
            "",
        );
        assert!(Config::parse(&no_agents).is_err());
    }

    #[test]
    fn expands_sec_placeholder_and_rejects_unresolved() {
        let raw = format!(
            "{EXAMPLE}\n[storage]\ndatabase_url = \"postgres://u:${{SEC_WIST_LIGHT_PG_PASSWORD}}@pg:5432/db\"\n"
        );
        let mut dict = EnvDict::new();
        dict.insert("SEC_WIST_LIGHT_PG_PASSWORD", ValueType::from("s3cret"));
        let config = Config::parse_with(&raw, &dict).expect("parse");
        assert_eq!(
            config.storage.database_url.as_deref(),
            Some("postgres://u:s3cret@pg:5432/db")
        );
        let err = Config::parse_with(&raw, &EnvDict::new()).unwrap_err();
        assert!(err.to_string().contains("SEC_WIST_LIGHT_PG_PASSWORD"));
    }
}
