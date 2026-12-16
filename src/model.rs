//! 任务与探测结果的 wire/领域类型（v1：TCP IPv4）。

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeMode {
    ExistingListener,
    TestListener,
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

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterTaskRequest {
    pub env_id: String,
    pub agent_id: String,
    pub mode: ProbeMode,
    pub targets: Vec<ProbeTarget>,
    /// 不填用配置默认值；不能超过配置上限。
    #[serde(default)]
    pub ttl_seconds: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RegisterTaskResponse {
    pub probe_id: String,
    pub token: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimRequest {
    pub probe_id: String,
    pub token: String,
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
    pub mode: ProbeMode,
    /// 灯塔从本次认证连接观测到的源地址（TCP IPv4 探测目标）。
    pub observed_source_ip: String,
    pub targets: Vec<TargetResult>,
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
