//! TCP IPv4 可达性探测（只做握手即断，不发应用层数据）。

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use tokio::net::TcpStream;

use crate::model::{ProbeMode, ProbeResult, ProbeTarget, TargetOutcome, TargetResult};

/// 对一个源 IP 上的全部目标逐个做 TCP connect。
///
/// 返回逐目标结果；单个目标失败不影响其它目标。
pub async fn probe_targets(
    observed_ip: IpAddr,
    targets: &[ProbeTarget],
    timeout: Duration,
) -> Vec<TargetResult> {
    let mut results = Vec::with_capacity(targets.len());
    for target in targets {
        results.push(probe_one(observed_ip, *target, timeout).await);
    }
    results
}

async fn probe_one(observed_ip: IpAddr, target: ProbeTarget, timeout: Duration) -> TargetResult {
    let port = target.port;
    let ip = match observed_ip {
        IpAddr::V4(v4) => std::net::IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => std::net::IpAddr::V4(v4),
            None => {
                return TargetResult {
                    proto: target.proto,
                    family: target.family,
                    port,
                    outcome: TargetOutcome::Unknown,
                    latency_ms: 0,
                    detail: Some("observed source address is not IPv4".into()),
                };
            }
        },
    };

    let addr = SocketAddr::new(ip, port);
    let started = Instant::now();
    let outcome = match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
        Ok(Ok(stream)) => {
            // 不发送任何应用层数据；连接建立即视为可达，随后关闭。
            drop(stream);
            (TargetOutcome::Reachable, None)
        }
        Ok(Err(err)) => classify_io_error(&err),
        Err(_) => (
            TargetOutcome::Timeout,
            Some("connect timed out".to_string()),
        ),
    };
    TargetResult {
        proto: target.proto,
        family: target.family,
        port,
        outcome: outcome.0,
        latency_ms: started.elapsed().as_millis() as u64,
        detail: outcome.1,
    }
}

fn classify_io_error(err: &std::io::Error) -> (TargetOutcome, Option<String>) {
    use std::io::ErrorKind::*;
    let detail = Some(err.to_string());
    match err.kind() {
        ConnectionRefused => (TargetOutcome::Refused, detail),
        TimedOut => (TargetOutcome::Timeout, detail),
        HostUnreachable | NetworkUnreachable | AddrNotAvailable => {
            (TargetOutcome::Unreachable, detail)
        }
        _ => (TargetOutcome::Unknown, detail),
    }
}

/// 构造最终结果（API 与测试共用）。
#[allow(clippy::too_many_arguments)]
pub fn build_result(
    probe_id: &str,
    tenant_id: &str,
    env_id: &str,
    agent_id: &str,
    vantage_id: &str,
    mode: ProbeMode,
    observed_ip: IpAddr,
    targets: Vec<TargetResult>,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> ProbeResult {
    ProbeResult {
        probe_id: probe_id.to_string(),
        tenant_id: tenant_id.to_string(),
        env_id: env_id.to_string(),
        agent_id: agent_id.to_string(),
        vantage_id: vantage_id.to_string(),
        mode,
        observed_source_ip: observed_ip.to_string(),
        targets,
        started_at,
        finished_at,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Family, Protocol};
    use std::net::Ipv4Addr;

    #[tokio::test]
    async fn reachable_and_refused_are_distinguished() {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let open_port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                drop(stream);
            }
        });

        let closed_listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let closed_port = closed_listener.local_addr().unwrap().port();
        drop(closed_listener);

        let targets = vec![
            ProbeTarget {
                proto: Protocol::Tcp,
                family: Family::V4,
                port: open_port,
            },
            ProbeTarget {
                proto: Protocol::Tcp,
                family: Family::V4,
                port: closed_port,
            },
        ];
        let results = probe_targets(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            &targets,
            Duration::from_millis(500),
        )
        .await;
        assert_eq!(results[0].outcome, TargetOutcome::Reachable);
        assert_eq!(results[1].outcome, TargetOutcome::Refused);
    }
}
