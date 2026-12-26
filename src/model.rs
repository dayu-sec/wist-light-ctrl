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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Family {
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
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimRequest {
    pub probe_id: String,
    pub token: String,
    /// 本次暴露面调查发现的监听端口（已经过 agentd 侧筛选：TCP IPv4 非 loopback）。
    ///
    /// 灯塔只探测这些发现到的端口（去重、跳过 0，输入上限 100，再按许可 `max_targets` 截断）；
    /// 不带任何端口则拒绝认领。许可预置 `targets` 已不再支持。
    #[serde(default)]
    pub ports: Vec<u16>,
    /// 路径绑定验证：agentd 临时监听的端口 + 一次性 nonce。
    ///
    /// 灯塔从认证会话观测到的源 IP 连 `binding.port`，用 nonce 做挑战应答；
    /// 成功说明“这个源 IP 当前的流量确实能回到 agentd 自身”（仅该端口）。
    #[serde(default)]
    pub binding: Option<BindingClaim>,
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
}
