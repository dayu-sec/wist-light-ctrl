//! TCP IPv4 可达性探测（只做握手即断，不发应用层数据）。

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::model::{
    BindingOutcome, BindingResult, ProbeMode, ProbeResult, ProbeTarget, TargetOutcome,
    TargetResult, VantageKind,
};

/// 对源 IP 上的全部目标**并发**做 TCP connect（只握手即断）。
///
/// 并发的原因：串行时 N 个超时目标最坏要 N × timeout；agentd 的认领请求超时
/// （默认 15s）会先到，灯塔已经进入 probing、agentd 却拿到超时 —— 明明测了却只能报 unknown。
/// 返回结果保持 `targets` 的输入顺序。
pub async fn probe_targets(
    observed_ip: IpAddr,
    targets: &[ProbeTarget],
    timeout: Duration,
) -> Vec<TargetResult> {
    let mut set = tokio::task::JoinSet::new();
    for (index, target) in targets.iter().enumerate() {
        let target = *target;
        set.spawn(async move { (index, probe_one(observed_ip, target, timeout).await) });
    }
    let mut pairs: Vec<(usize, TargetResult)> = Vec::with_capacity(targets.len());
    while let Some(joined) = set.join_next().await {
        if let Ok(pair) = joined {
            pairs.push(pair);
        }
    }
    pairs.sort_by_key(|(index, _)| *index);
    pairs.into_iter().map(|(_, result)| result).collect()
}

/// 观测源地址归一到 IPv4：双栈监听下 `peer.ip()` 可能是 `::ffff:a.b.c.d`。
fn normalize_observed_ip(observed_ip: IpAddr) -> IpAddr {
    match observed_ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        other => other,
    }
}

async fn probe_one(observed_ip: IpAddr, target: ProbeTarget, timeout: Duration) -> TargetResult {
    let port = target.port;
    let ip = match normalize_observed_ip(observed_ip) {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(_) => {
            return TargetResult {
                proto: target.proto,
                family: target.family,
                port,
                outcome: TargetOutcome::Unknown,
                latency_ms: 0,
                detail: Some("observed source address is not IPv4".into()),
            };
        }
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

/// 路径绑定验证的挑战应答：`HMAC-SHA256(key = nonce, msg = challenge)` 的 hex。
pub(crate) fn binding_mac(nonce: &str, challenge: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(nonce.as_bytes()).expect("hmac accepts any key");
    mac.update(challenge.as_bytes());
    hex_lower(&mac.finalize().into_bytes())
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

/// 验证灯塔观测到的源 IP 能否在当前会话的验证端口上回到 agentd 自身。
///
/// 严守只连 `observed_ip`（不从请求里取任何地址）；只做一次挑战应答，不发应用层以外的东西。
pub async fn verify_binding(
    observed_ip: IpAddr,
    probe_id: &str,
    port: u16,
    nonce: &str,
    timeout: Duration,
) -> BindingResult {
    let ip = match normalize_observed_ip(observed_ip) {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(_) => {
            return BindingResult {
                port,
                outcome: BindingOutcome::Unsupported,
                detail: Some("observed source address is not IPv4".into()),
            };
        }
    };
    let challenge = format!("wist-binding:{probe_id}:{}", Utc::now().timestamp());
    let exchange = async {
        let mut stream = TcpStream::connect(SocketAddr::new(ip, port))
            .await
            .map_err(|err| {
                (
                    BindingOutcome::Unreachable,
                    format!("connect failed: {err}"),
                )
            })?;
        stream
            .write_all(challenge.as_bytes())
            .await
            .map_err(|err| (BindingOutcome::Unreachable, format!("write failed: {err}")))?;
        stream
            .write_all(b"\n")
            .await
            .map_err(|err| (BindingOutcome::Unreachable, format!("write failed: {err}")))?;
        let mut buf = [0u8; 128];
        let mut len = 0usize;
        loop {
            if len >= buf.len() {
                return Err((
                    BindingOutcome::Unauthenticated,
                    "binding reply is too long".to_string(),
                ));
            }
            let read = stream
                .read(&mut buf[len..])
                .await
                .map_err(|err| (BindingOutcome::Unreachable, format!("read failed: {err}")))?;
            if read == 0 {
                break;
            }
            len += read;
            if buf[..len].contains(&b'\n') {
                break;
            }
        }
        let reply = std::str::from_utf8(&buf[..len])
            .map_err(|_| {
                (
                    BindingOutcome::Unauthenticated,
                    "reply is not utf-8".to_string(),
                )
            })?
            .trim();
        let presented = reply.strip_prefix("OK ").ok_or_else(|| {
            (
                BindingOutcome::Unauthenticated,
                "unexpected binding reply".to_string(),
            )
        })?;
        let expected = binding_mac(nonce, &challenge);
        if constant_time_eq(presented.as_bytes(), expected.as_bytes()) {
            Ok(())
        } else {
            Err((
                BindingOutcome::Unauthenticated,
                "binding challenge mismatch".to_string(),
            ))
        }
    };
    match tokio::time::timeout(timeout, exchange).await {
        Ok(Ok(())) => BindingResult {
            port,
            outcome: BindingOutcome::Verified,
            detail: None,
        },
        Ok(Err((outcome, detail))) => BindingResult {
            port,
            outcome,
            detail: Some(detail),
        },
        Err(_) => BindingResult {
            port,
            outcome: BindingOutcome::Timeout,
            detail: Some("binding handshake timed out".into()),
        },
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
    vantage_kind: VantageKind,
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
        vantage_kind,
        mode,
        observed_source_ip: normalize_observed_ip(observed_ip).to_string(),
        targets,
        binding: None,
        started_at,
        finished_at,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Family, Protocol};
    use std::net::Ipv4Addr;

    #[test]
    fn ipv4_mapped_observed_ip_is_normalized() {
        let mapped: IpAddr = "::ffff:203.0.113.10".parse().expect("mapped ip");
        let normalized: IpAddr = "203.0.113.10".parse().expect("ipv4");
        assert_eq!(normalize_observed_ip(mapped), normalized);
        assert_eq!(normalize_observed_ip(normalized), normalized);
        let v6: IpAddr = "2001:db8::1".parse().expect("v6");
        assert_eq!(normalize_observed_ip(v6), v6);

        let now = Utc::now();
        let result = build_result(
            "prb_1",
            "tenant-a",
            "env-dev",
            "agent-1",
            "vantage-1",
            VantageKind::Internal,
            ProbeMode::ExistingListener,
            mapped,
            Vec::new(),
            now,
            now,
        );
        assert_eq!(result.observed_source_ip, "203.0.113.10");
    }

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

    /// 并发探测后结果仍按输入的 targets 顺序返回（报告行顺序不能乱）。
    #[tokio::test]
    async fn concurrent_probes_keep_target_order() {
        let open_listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let open_port = open_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((stream, _)) = open_listener.accept().await {
                drop(stream);
            }
        });
        let closed = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let closed_port = closed.local_addr().unwrap().port();
        drop(closed);

        let targets: Vec<ProbeTarget> = [open_port, closed_port, open_port]
            .into_iter()
            .map(|port| ProbeTarget {
                proto: Protocol::Tcp,
                family: Family::V4,
                port,
            })
            .collect();
        let results = probe_targets(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            &targets,
            Duration::from_millis(500),
        )
        .await;
        assert_eq!(results.len(), 3);
        assert_eq!(results[0].port, open_port);
        assert_eq!(results[0].outcome, TargetOutcome::Reachable);
        assert_eq!(results[1].port, closed_port);
        assert_eq!(results[1].outcome, TargetOutcome::Refused);
        assert_eq!(results[2].port, open_port);
        assert_eq!(results[2].outcome, TargetOutcome::Reachable);
    }
}
