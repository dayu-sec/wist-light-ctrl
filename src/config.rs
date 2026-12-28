//! 服务配置：配置文件路径来自参数或 `WIST_LIGHT_CONFIG`，缺省 `/etc/wist-light/wist-light-ctrl.toml`。
//!
//! 两条纪律：
//! 1. **`${SEC_XXX}` 由本服务展开**：先查 `WIST_LIGHT_SEC_FILE` 指向的 YAML（缺省
//!    `~/.galaxy/sec_value.yml`），再用进程环境变量覆盖；展开后仍有占位符就拒绝启动
//!    （fail-closed，绝不把 `${...}` 当字面值用）；
//! 2. **身份锚点来自配置**：`[identity]` 里是服务端证书与按租户的 agent CA 信任锚；
//!    `[center]` 是本节点作为 gateway 节点向中心拉取测试许可的 mTLS 材料。

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use orion_sec::sec::NoSecConv;
use orion_sec::{SecFileFmt, load_sec_dict, load_secfile_by};
use orion_variate::vars::{EnvChecker, EnvDict, EnvEvaluable, ValueType};
use serde::Deserialize;

use crate::model::VantageKind;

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
    /// 客户外部地址开放端口扫描（`[external_scan]`；无 `enabled` 开关——是否扫描由中心
    /// 下发的 `external_target_policy.port_scan_enabled` 决定）。
    #[serde(default)]
    pub external_scan: ExternalScanConfig,
    /// 配置了才启用 mTLS；未配置时服务可启动，但所有 API 因无已验证身份而拒绝。
    #[serde(default)]
    pub identity: Option<IdentityConfig>,
    /// 向中心拉取测试许可（新模型）：本节点复用 gateway 节点认证出站拉取。
    /// 缺省 = 不拉取。
    #[serde(default)]
    pub center: Option<CenterPullConfig>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// API 监听地址（配置了 `[identity]` 时是 mTLS 监听）。
    pub listen_addr: String,
    /// 明文内部监听地址：`/livez`、`/healthz` 与只读运维 API（不对外发布）。
    #[serde(default)]
    pub health_listen_addr: Option<String>,
    /// 对外基址（OpenAPI servers / 探活用）。
    #[serde(default)]
    pub public_base_url: String,
    /// 运维只读 API（`/api/v1/admin/probe-records`）的管理令牌（Bearer）。
    /// 建议写 `${SEC_ADMIN_TOKEN}`（gateway-stack 与网关共用同一把）；
    /// 缺省 / 空 = 只读 API 关闭（fail-closed，不泄露探测记录）。
    #[serde(default)]
    pub admin_token: Option<String>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct VantageConfig {
    /// 这个实例的 vantage 身份（多 vantage 时每个实例唯一）。
    pub id: String,
    /// 灯塔 vantage 类型：`internet` / `internal`（缺省 `internet`）。
    #[serde(default)]
    pub kind: VantageKind,
    /// 灯塔节点 id（向中心拉许可时用）；缺省 = `id`。
    #[serde(default)]
    pub lighthouse_id: Option<String>,
    /// 灯塔侧所在网段（如 `10.168.0.0/24`）；可选，仅 `kind = "internal"` 生效。
    ///
    /// 互联网灯塔（`kind = "internet"`）的「侧」就是公网，宿主默认路由网卡通常是云 VPC
    /// 私网，不能代表灯塔侧网络，因此 `network()` 对 `internet` 一律返回 `None`。
    /// 不能由容器内网卡自动猜（容器看到的往往是 docker bridge）；由栈宿主侧
    /// localize 脚本生成初值，现场可用 `LIGHT_NETWORK_CIDR` 覆盖。
    #[serde(default)]
    pub network: Option<String>,
}

impl VantageConfig {
    pub fn lighthouse_id(&self) -> &str {
        self.lighthouse_id
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .unwrap_or(&self.id)
    }

    /// 生效的灯塔侧网段：仅 `kind = "internal"` 有效，`internet` 恒为 `None`。
    pub fn network(&self) -> Option<&str> {
        if matches!(self.kind, VantageKind::Internet) {
            return None;
        }
        self.network
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
    }
}

/// 向中心拉取测试许可（复用 gateway 节点的 mTLS 认证）。
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CenterPullConfig {
    /// 中心网关面基址（如 `https://center.example:3100`）。
    pub endpoint: String,
    /// 本节点作为 gateway 节点的 mTLS 客户端证书/私钥（CA-G 签，URI SAN `wist://gateway/<id>`）。
    /// 可改用 `credential_json_path`（直接读 gwlinkd 的 `credential.json`）。
    #[serde(default)]
    pub client_cert_path: Option<PathBuf>,
    #[serde(default)]
    pub client_key_path: Option<PathBuf>,
    /// gwlinkd 身份文件（`credential.json`：`bundle.certificate` + `private_key_pem`）路径。
    /// 与 `client_cert_path` / `client_key_path` 二选一；两者都配时以本项为准。
    #[serde(default)]
    pub credential_json_path: Option<PathBuf>,
    /// 中心服务端信任锚（PEM）；缺省 = 系统根。
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
    /// 拉取轮询间隔（秒；默认 2，夹 1..=60）。
    #[serde(default = "default_center_poll_interval_secs")]
    pub poll_interval_seconds: u64,
    /// HTTP 超时（秒；默认 10，夹 1..=60）。
    #[serde(default = "default_center_timeout_seconds")]
    pub timeout_seconds: u64,
    /// 启动后先向中心注册灯塔节点（默认 true）。
    #[serde(default = "default_true")]
    pub register_on_start: bool,
    /// 注册上报给中心、供 agentd 关联的对外地址；缺省 = `server.public_base_url`。
    #[serde(default)]
    pub public_endpoint: Option<String>,
    /// 注册上报给中心的灯塔服务器信任锚（PEM 文件路径，可选）。
    #[serde(default)]
    pub public_ca_path: Option<PathBuf>,
}

fn default_center_poll_interval_secs() -> u64 {
    2
}
fn default_center_timeout_seconds() -> u64 {
    10
}
fn default_true() -> bool {
    true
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
    256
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

/// 客户外部地址开放端口扫描（`[external_scan]`）。
///
/// 无 `enabled` 开关：是否扫描由中心下发的 `external_target_policy.port_scan_enabled` 决定；
/// 本节只配置候选端口、并发、超时、单地址安全上限与后台周期。
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExternalScanConfig {
    /// 显式候选端口集（非空时优先于 `profile`）；每项 1..=65535。
    #[serde(default)]
    pub ports: Vec<u16>,
    /// 端口候选档位：`common`（默认，有界常见端口集）或 `full`（1..=65535，按 max_ports_per_address 截断）。
    #[serde(default = "default_external_scan_profile")]
    pub profile: String,
    /// 同时在飞的 TCP connect 数上限。
    #[serde(default = "default_external_scan_concurrency")]
    pub concurrency: usize,
    /// 单个外部端口 connect 超时（毫秒）。
    #[serde(default = "default_external_scan_connect_timeout_ms")]
    pub connect_timeout_ms: u64,
    /// 单地址本地安全上限（与中心策略 `max_ports_per_address` 取较小值）。
    #[serde(default = "default_external_scan_max_ports_per_address")]
    pub max_ports_per_address: usize,
    /// 后台周期扫描间隔（秒）。
    #[serde(default = "default_external_scan_interval_seconds")]
    pub interval_seconds: u64,
    /// 向中心周期同步客户外部地址清单的间隔（秒）；缺省 60。
    #[serde(default = "default_external_scan_sync_interval_seconds")]
    pub sync_interval_seconds: u64,
}

fn default_external_scan_profile() -> String {
    "common".to_string()
}
fn default_external_scan_concurrency() -> usize {
    16
}
fn default_external_scan_connect_timeout_ms() -> u64 {
    500
}
fn default_external_scan_max_ports_per_address() -> usize {
    64
}
fn default_external_scan_interval_seconds() -> u64 {
    300
}
fn default_external_scan_sync_interval_seconds() -> u64 {
    60
}

impl Default for ExternalScanConfig {
    fn default() -> Self {
        Self {
            ports: Vec::new(),
            profile: default_external_scan_profile(),
            concurrency: default_external_scan_concurrency(),
            connect_timeout_ms: default_external_scan_connect_timeout_ms(),
            max_ports_per_address: default_external_scan_max_ports_per_address(),
            interval_seconds: default_external_scan_interval_seconds(),
            sync_interval_seconds: default_external_scan_sync_interval_seconds(),
        }
    }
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
    /// 按租户的 agent CA 信任锚（每个租户可多份 CA 用于轮换，放同一 PEM 文件）。
    ///
    /// 旧的租户 CA 模式（办公灯塔内嵌场景）：按证书 URI SAN 的 tenant 段选 CA。
    #[serde(default)]
    pub tenant_agent_cas: Vec<TenantAgentCaConfig>,
    /// 新的中心 CA 模式（A 方案，共享互联网灯塔用）：信任中心 CA-G 根（PEM 文件）。
    ///
    /// 客户端必须出示完整链：`agent leaf → 网关 agent CA（中心 CA-G 签发）→ CA-G 根`；
    /// 灯塔从中间 CA 证书的 `wist://gateway/<id>` URI SAN 取得 `gateway_id` 做认领绑定。
    /// 与 `tenant_agent_cas` 二选一（或同时配时本项优先）。
    #[serde(default)]
    pub gateway_agent_ca_root_path: Option<PathBuf>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TenantAgentCaConfig {
    /// 租户 ID，必须与 agent 证书 URI SAN 的 `tenant_id` 一致。
    pub tenant_id: String,
    /// 该租户 agent CA 信任锚 PEM 路径。
    pub ca_path: PathBuf,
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
        if let Some(admin_token) = self.server.admin_token.as_deref() {
            if admin_token.trim().is_empty() {
                bail!("server.admin_token must not be blank when set");
            }
            if admin_token.trim().len() < 8 {
                bail!("server.admin_token is too short (min 8 chars)");
            }
        }
        if self.vantage.id.trim().is_empty() {
            bail!("vantage.id is required");
        }
        validate_identifier("vantage.id", self.vantage.id.trim())?;
        if let Some(lighthouse_id) = self.vantage.lighthouse_id.as_deref()
            && lighthouse_id.trim().is_empty()
        {
            bail!("vantage.lighthouse_id must not be blank when set");
        }
        if let Some(lighthouse_id) = self.vantage.lighthouse_id.as_deref() {
            validate_identifier("vantage.lighthouse_id", lighthouse_id.trim())?;
        }
        if let Some(network) = self.vantage.network.as_deref() {
            let trimmed = network.trim();
            if trimmed.is_empty() {
                bail!("vantage.network must not be blank when set");
            }
            validate_cidr("vantage.network", trimmed)?;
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
        validate_external_scan(&self.external_scan)?;
        if let Some(identity) = &self.identity {
            validate_identity(identity)?;
        }
        if let Some(center) = &self.center {
            validate_center(center, &self.server.public_base_url)?;
        }
        Ok(())
    }
}

fn validate_external_scan(scan: &ExternalScanConfig) -> anyhow::Result<()> {
    let profile = scan.profile.trim();
    if !matches!(profile, "common" | "full") {
        bail!(
            "external_scan.profile must be common|full, got {:?}",
            scan.profile
        );
    }
    if scan.ports.contains(&0) {
        bail!("external_scan.ports must be in 1..=65535");
    }
    if scan.concurrency == 0 {
        bail!("external_scan.concurrency must be > 0");
    }
    if scan.connect_timeout_ms == 0 {
        bail!("external_scan.connect_timeout_ms must be > 0");
    }
    if scan.max_ports_per_address == 0 {
        bail!("external_scan.max_ports_per_address must be > 0");
    }
    if scan.interval_seconds == 0 {
        bail!("external_scan.interval_seconds must be > 0");
    }
    if scan.sync_interval_seconds == 0 {
        bail!("external_scan.sync_interval_seconds must be > 0");
    }
    Ok(())
}

fn validate_cidr(label: &str, value: &str) -> anyhow::Result<()> {
    if value.len() > 128 {
        bail!("{label} is too long (max 128 bytes)");
    }
    if value.chars().any(char::is_whitespace) {
        bail!("{label} must not contain whitespace");
    }
    let Some((addr, prefix)) = value.split_once('/') else {
        bail!("{label} must be a CIDR like 10.0.0.0/24");
    };
    let Ok(ip) = addr.parse::<std::net::IpAddr>() else {
        bail!("{label} has invalid address {addr:?}");
    };
    let Ok(prefix) = prefix.parse::<u8>() else {
        bail!("{label} has invalid prefix {prefix:?}");
    };
    let max = match ip {
        std::net::IpAddr::V4(_) => 32,
        std::net::IpAddr::V6(_) => 128,
    };
    if prefix > max {
        bail!("{label} prefix must be 0..={max}, got {prefix}");
    }
    Ok(())
}

fn validate_identifier(label: &str, value: &str) -> anyhow::Result<()> {
    if value.is_empty() {
        bail!("{label} is required");
    }
    if value.len() > 128 {
        bail!("{label} is too long (max 128 bytes)");
    }
    if !value
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | ':'))
    {
        bail!("{label} contains unsupported characters: {value:?}");
    }
    Ok(())
}

fn validate_center(center: &CenterPullConfig, public_base_url: &str) -> anyhow::Result<()> {
    let endpoint = center.endpoint.trim();
    if endpoint.is_empty() {
        bail!("center.endpoint is required");
    }
    if !(endpoint.starts_with("https://") || endpoint.starts_with("http://")) {
        bail!("center.endpoint must start with http:// or https://");
    }
    let json_path = center.credential_json_path.as_deref();
    if let Some(path) = json_path
        && path.as_os_str().is_empty()
    {
        bail!("center.credential_json_path must not be blank when set");
    }
    let has_credential_json = json_path
        .filter(|path| !path.as_os_str().is_empty())
        .is_some();
    let cert_set = center
        .client_cert_path
        .as_deref()
        .is_some_and(|path| !path.as_os_str().is_empty());
    let key_set = center
        .client_key_path
        .as_deref()
        .is_some_and(|path| !path.as_os_str().is_empty());
    if !has_credential_json {
        if cert_set != key_set {
            bail!("center.client_cert_path and center.client_key_path must be set together");
        }
        if !cert_set {
            bail!(
                "center.credential_json_path or center.client_cert_path + center.client_key_path is required"
            );
        }
    }
    if let Some(path) = center.ca_file.as_ref()
        && path.as_os_str().is_empty()
    {
        bail!("center.ca_file must not be blank when set");
    }
    if center.poll_interval_seconds == 0 || center.poll_interval_seconds > 60 {
        bail!("center.poll_interval_seconds must be in 1..=60");
    }
    if center.timeout_seconds == 0 || center.timeout_seconds > 60 {
        bail!("center.timeout_seconds must be in 1..=60");
    }
    if center.register_on_start {
        let configured = center
            .public_endpoint
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| public_base_url.trim());
        if configured.is_empty() {
            bail!(
                "center.public_endpoint or server.public_base_url is required when center.register_on_start = true"
            );
        }
    }
    Ok(())
}

fn validate_identity(identity: &IdentityConfig) -> anyhow::Result<()> {
    for (label, path) in [
        ("identity.server_cert_path", &identity.server_cert_path),
        ("identity.server_key_path", &identity.server_key_path),
    ] {
        if path.as_os_str().is_empty() {
            bail!("{label} is required");
        }
    }
    let has_gateway_root = identity
        .gateway_agent_ca_root_path
        .as_deref()
        .is_some_and(|path| !path.as_os_str().is_empty());
    if !has_gateway_root && identity.tenant_agent_cas.is_empty() {
        bail!("identity.tenant_agent_cas or identity.gateway_agent_ca_root_path is required");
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
kind = "internal"

[identity]
server_cert_path = "/etc/wist-light/tls/server.crt.pem"
server_key_path = "/etc/wist-light/tls/server.key.pem"

[[identity.tenant_agent_cas]]
tenant_id = "tenant-a"
ca_path = "/etc/wist-light/trust/tenant-a-agent-ca.pem"
"#;

    const WITH_CENTER: &str = r#"
[server]
listen_addr = "0.0.0.0:19500"
public_base_url = "https://light.example.com"

[vantage]
id = "internet"
kind = "internet"

[center]
endpoint = "https://center.example:3100"
client_cert_path = "/etc/wist-light/center-client.crt.pem"
client_key_path = "/etc/wist-light/center-client.key.pem"
"#;

    #[test]
    fn parses_minimal_config_with_default_policies() {
        let config = Config::parse(EXAMPLE).expect("parse");
        assert_eq!(config.server.listen_addr, "127.0.0.1:19500");
        assert_eq!(config.vantage.id, "vantage-dev-1");
        assert_eq!(config.vantage.kind, VantageKind::Internet);
        assert_eq!(config.vantage.lighthouse_id(), "vantage-dev-1");
        assert_eq!(config.probe, ProbeConfig::default());
        assert_eq!(config.probe.max_targets_per_task, 256);
        assert_eq!(config.limits, LimitsConfig::default());
        assert_eq!(config.storage, StorageConfig::default());
        assert!(config.identity.is_none());
        assert!(config.center.is_none());
    }

    #[test]
    fn parses_identity_vantage_kind_and_tenant_agent_cas() {
        let config = Config::parse(WITH_IDENTITY).expect("parse");
        assert_eq!(config.vantage.kind, VantageKind::Internal);
        let identity = config.identity.expect("identity");
        assert_eq!(identity.tenant_agent_cas.len(), 1);
        assert_eq!(identity.tenant_agent_cas[0].tenant_id, "tenant-a");
    }

    #[test]
    fn parses_center_pull_config_with_defaults() {
        let config = Config::parse(WITH_CENTER).expect("parse");
        let center = config.center.expect("center");
        assert_eq!(center.endpoint, "https://center.example:3100");
        assert_eq!(center.poll_interval_seconds, 2);
        assert_eq!(center.timeout_seconds, 10);
        assert!(center.register_on_start);
        assert!(center.public_endpoint.is_none());
    }

    #[test]
    fn rejects_invalid_center_pull_config() {
        let bad_endpoint = WITH_CENTER.replace("https://center.example:3100", "center.example");
        assert!(Config::parse(&bad_endpoint).is_err());
        let zero_interval = format!("{WITH_CENTER}\npoll_interval_seconds = 0\n");
        assert!(Config::parse(&zero_interval).is_err());
        let no_public =
            WITH_CENTER.replace("public_base_url = \"https://light.example.com\"\n", "");
        assert!(
            Config::parse(&no_public).is_err(),
            "register_on_start needs an advertised endpoint"
        );
        let fixed = WITH_CENTER
            .replace("public_base_url = \"https://light.example.com\"\n", "")
            .replace(
                "endpoint = \"https://center.example:3100\"",
                "endpoint = \"https://center.example:3100\"\nregister_on_start = false",
            );
        assert!(Config::parse(&fixed).is_ok());
    }

    #[test]
    fn rejects_blank_or_short_admin_token() {
        let blank = EXAMPLE.replace(
            "listen_addr = \"127.0.0.1:19500\"",
            "listen_addr = \"127.0.0.1:19500\"\nadmin_token = \"   \"",
        );
        assert!(Config::parse(&blank).is_err());
        let short = EXAMPLE.replace(
            "listen_addr = \"127.0.0.1:19500\"",
            "listen_addr = \"127.0.0.1:19500\"\nadmin_token = \"short\"",
        );
        assert!(Config::parse(&short).is_err());
        let ok = EXAMPLE.replace(
            "listen_addr = \"127.0.0.1:19500\"",
            "listen_addr = \"127.0.0.1:19500\"\nadmin_token = \"strong-admin-token\"",
        );
        assert!(Config::parse(&ok).is_ok());
    }

    #[test]
    fn rejects_blank_vantage_id() {
        let text = EXAMPLE.replace("vantage-dev-1", " ");
        assert!(Config::parse(&text).is_err());
    }

    #[test]
    fn lighthouse_id_defaults_to_vantage_id_and_rejects_blank() {
        let config = Config::parse(EXAMPLE).expect("parse");
        assert_eq!(config.vantage.lighthouse_id(), "vantage-dev-1");
        let explicit = EXAMPLE.replace(
            "id = \"vantage-dev-1\"",
            "id = \"vantage-dev-1\"\nkind = \"internal\"\nlighthouse_id = \"internal-gw-1\"",
        );
        let config = Config::parse(&explicit).expect("parse explicit");
        assert_eq!(config.vantage.kind, VantageKind::Internal);
        assert_eq!(config.vantage.lighthouse_id(), "internal-gw-1");
        let bad = EXAMPLE.replace(
            "id = \"vantage-dev-1\"",
            "id = \"vantage-dev-1\"\nlighthouse_id = \"   \"",
        );
        assert!(Config::parse(&bad).is_err());
        let bad_chars = EXAMPLE.replace("vantage-dev-1", "vantage dev/1");
        assert!(
            Config::parse(&bad_chars).is_err(),
            "vantage id 只允许 [A-Za-z0-9._:-]（与中心登记校验同口径）"
        );
    }

    #[test]
    fn rejects_incomplete_center_pull_identity() {
        let cert_only = WITH_CENTER.replace(
            "client_key_path = \"/etc/wist-light/center-client.key.pem\"\n",
            "",
        );
        assert!(Config::parse(&cert_only).is_err());
    }

    #[test]
    fn rejects_unknown_fields() {
        let text = format!("{EXAMPLE}\nunknown = 1\n");
        assert!(Config::parse(&text).is_err());
    }

    #[test]
    fn parses_optional_vantage_network_cidr_and_rejects_invalid() {
        assert!(
            Config::parse(EXAMPLE)
                .expect("parse")
                .vantage
                .network()
                .is_none()
        );
        // internet 灯塔忽略 network（配置可保留但不上报），避免把云 VPC 私网当灯塔侧网络。
        let internet_with_network = EXAMPLE.replace(
            "id = \"vantage-dev-1\"",
            "id = \"vantage-dev-1\"\nnetwork = \" 10.168.0.0/24 \"",
        );
        assert_eq!(
            Config::parse(&internet_with_network)
                .expect("parse internet network")
                .vantage
                .network(),
            None
        );

        let internal = EXAMPLE.replace(
            "id = \"vantage-dev-1\"",
            "id = \"vantage-dev-1\"\nkind = \"internal\"\nnetwork = \" 10.168.0.0/24 \"",
        );
        let config = Config::parse(&internal).expect("parse internal network");
        assert_eq!(config.vantage.network(), Some("10.168.0.0/24"));
        let v6 = internal.replace("10.168.0.0/24", "2001:db8::/32");
        assert!(Config::parse(&v6).is_ok());
        for bad in ["   ", "not-a-cidr", "10.0.0.0/33", "10.0.0.0", "10.0.0.0/"] {
            let text = EXAMPLE.replace(
                "id = \"vantage-dev-1\"",
                &format!("id = \"vantage-dev-1\"\nkind = \"internal\"\nnetwork = \"{bad}\""),
            );
            assert!(Config::parse(&text).is_err(), "must reject network={bad:?}");
        }
    }

    #[test]
    fn rejects_default_ttl_above_max() {
        let text =
            format!("{EXAMPLE}\n[probe]\ndefault_task_ttl_secs = 1000\nmax_task_ttl_secs = 60\n");
        assert!(Config::parse(&text).is_err());
    }

    #[test]
    fn rejects_identity_without_tenant_agent_cas() {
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

    #[test]
    fn external_scan_section_defaults_and_validates() {
        let config = Config::parse(EXAMPLE).expect("parse");
        assert_eq!(config.external_scan, ExternalScanConfig::default());
        assert_eq!(config.external_scan.profile, "common");
        assert!(config.external_scan.ports.is_empty());
        assert_eq!(config.external_scan.concurrency, 16);
        assert_eq!(config.external_scan.connect_timeout_ms, 500);
        assert_eq!(config.external_scan.max_ports_per_address, 64);
        assert_eq!(config.external_scan.interval_seconds, 300);
        assert_eq!(config.external_scan.sync_interval_seconds, 60);

        let explicit = format!(
            "{EXAMPLE}\n[external_scan]\nports = [443, 80]\nprofile = \"full\"\nconcurrency = 4\nconnect_timeout_ms = 100\nmax_ports_per_address = 8\ninterval_seconds = 30\n"
        );
        let config = Config::parse(&explicit).expect("parse explicit");
        assert_eq!(config.external_scan.ports, vec![443, 80]);
        assert_eq!(config.external_scan.profile, "full");
        assert_eq!(config.external_scan.concurrency, 4);
        assert_eq!(config.external_scan.connect_timeout_ms, 100);
        assert_eq!(config.external_scan.max_ports_per_address, 8);
        assert_eq!(config.external_scan.interval_seconds, 30);

        for bad in [
            "profile = \"weird\"",
            "concurrency = 0",
            "connect_timeout_ms = 0",
            "max_ports_per_address = 0",
            "interval_seconds = 0",
            "sync_interval_seconds = 0",
            "ports = [0, 443]",
        ] {
            let text = format!("{EXAMPLE}\n[external_scan]\n{bad}\n");
            assert!(Config::parse(&text).is_err(), "must reject {bad}");
        }
    }
}
