//! 任务与探测结果的 wire/领域类型（v1：TCP IPv4）。

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeMode {
    ExistingListener,
    TestListener,
}

/// 灯塔 vantage 类型：共享互联网灯塔 / gateway-stack 办公灯塔。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum VantageKind {
    #[default]
    Internet,
    Internal,
}

impl VantageKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Internet => "internet",
            Self::Internal => "internal",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Family {
    #[default]
    V4,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeTarget {
    pub proto: Protocol,
    pub family: Family,
    pub port: u16,
}

/// 从中心拉取的一条测试许可（与中心 `GET /api/v1/gateway/lighthouse/tasks` 同形状）。
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PulledTask {
    pub probe_id: String,
    pub lighthouse_id: String,
    pub vantage_id: String,
    pub kind: VantageKind,
    pub tenant_id: String,
    pub env_id: String,
    pub agent_id: String,
    /// 目标 agent 所属网关（A 方案身份绑定；旧中心不带 → 空）。
    #[serde(default)]
    pub gateway_id: String,
    pub mode: ProbeMode,
    /// 许可预置目标：固定端口模式已删除，含非空 `targets` 的许可入账即被拒绝。
    pub targets: Vec<ProbeTarget>,
    /// 中心许可的单任务端口上限（缺省 = 灯塔本地 `max_targets_per_task`）。
    #[serde(default)]
    pub max_targets: Option<usize>,
    /// 一次调查共用取件号（明文；本服务只存 sha256 摘要）。
    pub probe_token: String,
    #[serde(default)]
    pub created_at: Option<DateTime<Utc>>,
    pub expires_at: DateTime<Utc>,
    /// 客户外部地址（仅 internet 灯塔且中心有有效快照时非空；旧中心不带 → 空）。
    #[serde(default)]
    pub external_addresses: Vec<ExternalAddress>,
    /// 外部目标策略（旧中心不带 → `None`，使用本地默认策略）。
    #[serde(default)]
    pub external_target_policy: Option<ExternalTargetPolicy>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimRequest {
    pub probe_id: String,
    pub token: String,
    /// 本次暴露面调查发现的监听端口（已经过 agentd 侧筛选：TCP IPv4 非 loopback）。
    ///
    /// 灯塔只探测这些发现到的端口（去重、跳过 0，输入上限 256，再按许可 `max_targets` 截断）；
    /// 不带任何端口则拒绝认领。许可预置 `targets` 已不再支持。
    #[serde(default)]
    pub ports: Vec<u16>,
    /// 路径绑定验证：agentd 临时监听的端口 + 一次性 nonce。
    ///
    /// 灯塔从认证会话观测到的源 IP 连 `binding.port`，用 nonce 做挑战应答；
    /// 成功说明“这个源 IP 当前的流量确实能回到 agentd 自身”（仅该端口）。
    #[serde(default)]
    pub binding: Option<BindingClaim>,
    /// 外部探测信标基准（agentd 生成）：本次任务给每个外部目标分配唯一
    /// 信标 TTL/DSCP，供 agentd 在 NAT 改写源元组时归属入站 SYN。
    #[serde(default)]
    pub probe_marker: Option<ProbeMarkerClaim>,
}

/// agentd 下发的探测信标基准（`probe_marker`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeMarkerClaim {
    /// 每个外部探测 socket 的 IP TTL（主机观测值 = ttl_base - hops）。
    pub ttl_base: u8,
    /// 逐目标 DSCP 的基准种子（light 按目标序号派生不同 DSCP）。
    pub tos_base: u8,
}

/// 实际用于某个外部探测 socket 的信标（随结果回传，供 agentd 匹配）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeMarker {
    pub ttl: u8,
    pub tos: u8,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BindingClaim {
    pub port: u16,
    pub nonce: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BindingOutcome {
    /// 挑战应答成功：从灯塔 vantage 到观测源 IP:port 的路径到达了 agentd 自身。
    Verified,
    /// TCP 连上了，但对方无法完成本次 nonce 挑战（A 上是别的服务/别的映射）。
    Unauthenticated,
    /// 连不上（拒绝 / 不可达 / 网络错误）。
    Unreachable,
    /// 连接 / 挑战超时。
    Timeout,
    /// 观测源地址不是 IPv4（当前无法验证）。
    Unsupported,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindingResult {
    pub port: u16,
    pub outcome: BindingOutcome,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetOutcome {
    Reachable,
    Refused,
    Timeout,
    Unreachable,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetResult {
    pub proto: Protocol,
    pub family: Family,
    pub port: u16,
    pub outcome: TargetOutcome,
    pub latency_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeResult {
    pub probe_id: String,
    pub tenant_id: String,
    pub env_id: String,
    pub agent_id: String,
    pub vantage_id: String,
    /// vantage 类型（internet / internal）；旧账本结果缺省按 internet 解码。
    #[serde(default)]
    pub vantage_kind: VantageKind,
    pub mode: ProbeMode,
    /// 灯塔从本次认证连接观测到的源地址（TCP IPv4 探测目标）。
    pub observed_source_ip: String,
    pub targets: Vec<TargetResult>,
    /// 路径绑定验证结果（agentd 未提交 `binding` 时缺省为空）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding: Option<BindingResult>,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    /// 外部地址扫描信息（P2：只带 `scan`，`results` 为空；无外部地址时省略）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_targets: Vec<ExternalTarget>,
}

// ── 客户外部地址（与 wist-contracts `wist.external_addresses/v1` / §18 同形状） ──

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ExternalAddressKind {
    Eip,
    WanIp,
    EniPublicIp,
    NatPublicIp,
    LoadBalancerVip,
    #[default]
    Unknown,
}

impl ExternalAddressKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Eip => "eip",
            Self::WanIp => "wan_ip",
            Self::EniPublicIp => "eni_public_ip",
            Self::NatPublicIp => "nat_public_ip",
            Self::LoadBalancerVip => "load_balancer_vip",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AddressSharing {
    Dedicated,
    Shared,
    #[default]
    Unknown,
}

impl AddressSharing {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dedicated => "dedicated",
            Self::Shared => "shared",
            Self::Unknown => "unknown",
        }
    }

    pub fn conservative(self, other: Self) -> Self {
        fn rank(sharing: AddressSharing) -> u8 {
            match sharing {
                AddressSharing::Dedicated => 0,
                AddressSharing::Unknown => 1,
                AddressSharing::Shared => 2,
            }
        }
        if rank(self) >= rank(other) {
            self
        } else {
            other
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PortMappingProto {
    #[default]
    Tcp,
    Udp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortMapping {
    pub proto: PortMappingProto,
    pub external_port: u16,
    pub internal_ip: String,
    pub internal_port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalAddress {
    pub ip: String,
    #[serde(default)]
    pub family: Family,
    #[serde(default)]
    pub kind: ExternalAddressKind,
    #[serde(default)]
    pub sharing: AddressSharing,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub port_hints: Vec<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub port_mappings: Vec<PortMapping>,
}

/// 中心周期下发的客户外部地址同步响应（`GET /api/v1/gateway/lighthouse/external-addresses`）。
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ExternalAddressesSyncResponse {
    #[serde(default)]
    pub lighthouse_id: String,
    #[serde(default)]
    pub generated_at: Option<String>,
    #[serde(default)]
    pub tenants: Vec<ExternalAddressesSyncTenant>,
}

/// 一个租户在同步响应中的外部地址与扫描策略。
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalAddressesSyncTenant {
    pub tenant_id: String,
    #[serde(default)]
    pub observed_at: Option<String>,
    #[serde(default)]
    pub received_at: Option<String>,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default)]
    pub addresses: Vec<ExternalAddress>,
    #[serde(default)]
    pub policy: ExternalTargetPolicy,
}

/// 中心下发的 `external_target_policy`（缺省字段回落契约默认值）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ExternalTargetPolicy {
    pub scan_ttl_seconds: u64,
    pub max_addresses: usize,
    pub max_ports_per_address: usize,
    pub max_external_targets: usize,
    pub port_scan_enabled: bool,
}

impl Default for ExternalTargetPolicy {
    fn default() -> Self {
        Self {
            scan_ttl_seconds: 3600,
            max_addresses: 16,
            max_ports_per_address: 64,
            max_external_targets: 256,
            port_scan_enabled: true,
        }
    }
}

/// 单个地址的端口来源（闭集；每个地址只取单一来源）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExternalPortSource {
    AtlasHint,
    ScanCache,
    ScanFresh,
}

/// 扫描状态（闭集：未扫描时省略整个 `scan`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExternalScanState {
    CacheHit,
    Scanned,
    Partial,
    Failed,
    Pending,
}

impl ExternalScanState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CacheHit => "cache_hit",
            Self::Scanned => "scanned",
            Self::Partial => "partial",
            Self::Failed => "failed",
            Self::Pending => "pending",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalTargetScan {
    pub state: ExternalScanState,
    pub scanned_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub open_ports_count: usize,
    pub truncated: bool,
    pub detail: String,
}

/// 单个外部 `ip:port` 的探测结果（P3 填充；P2 为空）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalTargetResult {
    pub proto: Protocol,
    pub family: Family,
    pub port: u16,
    pub outcome: TargetOutcome,
    pub latency_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// 本次探测使用的本地源端口（每探测 socket 绑定独立本地端口，供 agentd 做 SYN 唯一归属）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_port: Option<u16>,
    /// 本次探测使用的本地源 IP（NAT 前；供 agentd 做源 IP+端口匹配）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_ip: Option<String>,
    /// 本次探测使用的信标（TTL/DSCP）；未设置时省略。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_marker: Option<ProbeMarker>,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalTarget {
    pub ip: String,
    pub family: Family,
    pub kind: ExternalAddressKind,
    pub sharing: AddressSharing,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_ref: Option<String>,
    pub port_source: ExternalPortSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan: Option<ExternalTargetScan>,
    /// 端口映射提示（来自客户外部地址快照；仅作本机端口匹配提示）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub port_mappings: Vec<PortMapping>,
    #[serde(default)]
    pub results: Vec<ExternalTargetResult>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_wire_shape_is_strict() {
        let target: ProbeTarget =
            serde_json::from_str(r#"{"proto":"tcp","family":"v4","port":443}"#).expect("decode");
        assert_eq!(target.port, 443);
        assert!(
            serde_json::from_str::<ProbeTarget>(r#"{"proto":"udp","family":"v4","port":443}"#)
                .is_err()
        );
        assert!(
            serde_json::from_str::<ProbeTarget>(r#"{"proto":"tcp","family":"v6","port":443}"#)
                .is_err()
        );
        assert!(
            serde_json::from_str::<ProbeTarget>(
                r#"{"proto":"tcp","family":"v4","port":443,"extra":1}"#
            )
            .is_err()
        );
    }

    #[test]
    fn pulled_task_decodes_old_payload_and_external_fields() {
        let now = Utc::now();
        let old = serde_json::json!({
            "probe_id": "prb_old",
            "lighthouse_id": "internet",
            "vantage_id": "internet",
            "kind": "internet",
            "tenant_id": "tenant-a",
            "env_id": "env-dev",
            "agent_id": "agent-1",
            "mode": "existing_listener",
            "targets": [],
            "probe_token": "plt_old",
            "expires_at": now.to_rfc3339(),
        });
        let decoded: PulledTask = serde_json::from_value(old).expect("old payload");
        assert!(decoded.external_addresses.is_empty());
        assert!(decoded.external_target_policy.is_none());

        let new = serde_json::json!({
            "probe_id": "prb_new",
            "lighthouse_id": "internet",
            "vantage_id": "internet",
            "kind": "internet",
            "tenant_id": "tenant-a",
            "env_id": "env-dev",
            "agent_id": "agent-1",
            "mode": "existing_listener",
            "targets": [],
            "probe_token": "plt_new",
            "expires_at": now.to_rfc3339(),
            "external_addresses": [{
                "ip": "203.0.113.10",
                "family": "v4",
                "kind": "eip",
                "sharing": "dedicated",
                "port_hints": [443, 80],
                "port_mappings": [{
                    "proto": "tcp",
                    "external_port": 443,
                    "internal_ip": "10.0.0.5",
                    "internal_port": 8443
                }]
            }],
            "external_target_policy": {
                "scan_ttl_seconds": 120,
                "max_addresses": 2,
                "max_ports_per_address": 3,
                "max_external_targets": 4,
                "port_scan_enabled": false
            }
        });
        let decoded: PulledTask = serde_json::from_value(new).expect("new payload");
        assert_eq!(decoded.external_addresses.len(), 1);
        assert_eq!(decoded.external_addresses[0].ip, "203.0.113.10");
        assert_eq!(decoded.external_addresses[0].port_hints, vec![443, 80]);
        assert_eq!(decoded.external_addresses[0].port_mappings.len(), 1);
        let policy = decoded.external_target_policy.expect("policy");
        assert_eq!(policy.scan_ttl_seconds, 120);
        assert_eq!(policy.max_addresses, 2);
        assert_eq!(policy.max_ports_per_address, 3);
        assert_eq!(policy.max_external_targets, 4);
        assert!(!policy.port_scan_enabled);

        // 策略字段缺失时回落默认值。
        let partial = serde_json::json!({
            "probe_id": "prb_default",
            "lighthouse_id": "internet",
            "vantage_id": "internet",
            "kind": "internet",
            "tenant_id": "tenant-a",
            "env_id": "env-dev",
            "agent_id": "agent-1",
            "mode": "existing_listener",
            "targets": [],
            "probe_token": "plt_default",
            "expires_at": now.to_rfc3339(),
            "external_target_policy": {}
        });
        let decoded: PulledTask = serde_json::from_value(partial).expect("default policy");
        let policy = decoded.external_target_policy.expect("policy");
        assert_eq!(policy.scan_ttl_seconds, 3600);
        assert_eq!(policy.max_addresses, 16);
        assert_eq!(policy.max_ports_per_address, 64);
        assert_eq!(policy.max_external_targets, 256);
        assert!(policy.port_scan_enabled);
    }

    #[test]
    fn external_target_serializes_contract_shape() {
        let now = Utc::now();
        let target = ExternalTarget {
            ip: "203.0.113.10".to_string(),
            family: Family::V4,
            kind: ExternalAddressKind::Eip,
            sharing: AddressSharing::Dedicated,
            provider: Some("tencentcloud".to_string()),
            external_ref: Some("eip-1".to_string()),
            port_source: ExternalPortSource::ScanFresh,
            scan: Some(ExternalTargetScan {
                state: ExternalScanState::Scanned,
                scanned_at: now,
                expires_at: now + chrono::Duration::seconds(3600),
                open_ports_count: 1,
                truncated: false,
                detail: String::new(),
            }),
            port_mappings: Vec::new(),
            results: Vec::new(),
        };
        let value = serde_json::to_value(&target).expect("json");
        assert_eq!(value["ip"], "203.0.113.10");
        assert_eq!(value["family"], "v4");
        assert_eq!(value["kind"], "eip");
        assert_eq!(value["sharing"], "dedicated");
        assert_eq!(value["port_source"], "scan_fresh");
        assert_eq!(value["scan"]["state"], "scanned");
        assert_eq!(value["scan"]["open_ports_count"], 1);
        assert_eq!(value["results"], serde_json::json!([]));
    }
}
