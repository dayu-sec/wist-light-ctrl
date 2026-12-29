//! TCP IPv4 可达性探测（只做握手即断，不发应用层数据）。

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};

use crate::external_scan::ExternalTargetPlan;
use crate::model::{
    BindingOutcome, BindingResult, ExternalTarget, ExternalTargetResult, Family, ProbeMarker,
    ProbeMarkerClaim, ProbeMode, ProbeResult, ProbeTarget, Protocol, TargetOutcome, TargetResult,
    VantageKind,
};

/// 对观测源 IP 上的全部目标**并发**做 TCP connect（只握手即断）。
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

/// 对外部地址探测计划里的开放/提示端口做 TCP 握手即断探测并填充 `results[]`。
///
/// 每目标单独记录 `started_at`/`finished_at`（供 agentd 与同窗口本机入站 SYN 对齐）；
/// 所有外部目标共享同一个 `concurrency` 信号量（不突破本地外部探测上限）。
/// 结果保持输入 order、每地址内端口升序。
pub async fn probe_external_targets(
    mut plans: Vec<ExternalTargetPlan>,
    timeout: Duration,
    concurrency: usize,
    marker_seed: Option<ProbeMarkerClaim>,
) -> Vec<ExternalTarget> {
    let semaphore = Arc::new(tokio::sync::Semaphore::new(concurrency.max(1)));
    let mut set = tokio::task::JoinSet::new();
    for (index, plan) in plans.iter().enumerate() {
        let Ok(ip) = plan.target.ip.trim().parse::<Ipv4Addr>() else {
            continue;
        };
        let marker = marker_seed.map(|seed| derive_external_marker(seed, index));
        for &port in &plan.ports {
            if port == 0 {
                continue;
            }
            let Ok(permit) = semaphore.clone().acquire_owned().await else {
                break;
            };
            set.spawn(async move {
                let _permit = permit;
                (index, probe_external_one(ip, port, timeout, marker).await)
            });
        }
    }
    let mut buckets: Vec<Vec<(u16, ExternalTargetResult)>> =
        plans.iter().map(|_| Vec::new()).collect();
    while let Some(joined) = set.join_next().await {
        if let Ok((index, (port, result))) = joined
            && let Some(bucket) = buckets.get_mut(index)
        {
            bucket.push((port, result));
        }
    }
    for (plan, mut bucket) in plans.iter_mut().zip(buckets) {
        bucket.sort_by_key(|(port, _)| *port);
        plan.target.results = bucket.into_iter().map(|(_, result)| result).collect();
    }
    plans.into_iter().map(|plan| plan.target).collect()
}

/// 按目标序号从 agentd 的基准派生该目标的探测信标。
///
/// TTL 逐目标相同（受路由递减无法安全编码）；逐目标区分放在 DSCP：
/// `dscp = (tos_base + index) % 63 + 1`（避开 0），`tos = dscp << 2`（低 2 位 ECN 置 0）。
pub fn derive_external_marker(seed: ProbeMarkerClaim, target_index: usize) -> ProbeMarker {
    let dscp = ((usize::from(seed.tos_base) + target_index) % 63) + 1;
    ProbeMarker {
        ttl: seed.ttl_base,
        tos: (dscp as u8) << 2,
    }
}

/// 目标地址对应的本地路由源 IP（UDP connect 只做路由选路，不发包）。
fn local_source_ip(ip: Ipv4Addr) -> Option<IpAddr> {
    let socket = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    socket
        .connect(std::net::SocketAddr::new(IpAddr::V4(ip), 9))
        .ok()?;
    socket.local_addr().ok().map(|addr| addr.ip())
}

async fn probe_external_one(
    ip: Ipv4Addr,
    port: u16,
    timeout: Duration,
    marker: Option<ProbeMarker>,
) -> (u16, ExternalTargetResult) {
    let started_at = Utc::now();
    let started = Instant::now();
    let addr = SocketAddr::new(IpAddr::V4(ip), port);
    // 每个外部探测 socket 绑定独立本地源端口：并发探测多个外部 IP 时，
    // 不会因复用同一源端口导致 agentd 的本机入站 SYN 无法唯一归属。
    let (outcome, source_port, source_ip, applied_marker) = match TcpSocket::new_v4() {
        Ok(socket) => match socket.bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)) {
            Ok(()) => {
                let local_addr = socket.local_addr().ok();
                let source_port = local_addr.map(|addr| addr.port());
                // bind 后 local_addr IP 仍是 0.0.0.0；用路由查得到真正的本地源 IP。
                let source_ip = local_source_ip(ip).map(|ip| ip.to_string());
                let applied_marker = marker.filter(|marker| {
                    let sock = socket2::SockRef::from(&socket);
                    sock.set_ttl_v4(u32::from(marker.ttl)).is_ok()
                        && sock.set_tos_v4(u32::from(marker.tos)).is_ok()
                });
                let outcome = match tokio::time::timeout(timeout, socket.connect(addr)).await {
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
                (outcome, source_port, source_ip, applied_marker)
            }
            Err(err) => (classify_io_error(&err), None, None, None),
        },
        Err(err) => (classify_io_error(&err), None, None, None),
    };
    let finished_at = Utc::now();
    (
        port,
        ExternalTargetResult {
            proto: Protocol::Tcp,
            family: Family::V4,
            port,
            outcome: outcome.0,
            latency_ms: started.elapsed().as_millis() as u64,
            detail: outcome.1,
            source_port,
            source_ip,
            probe_marker: applied_marker,
            started_at,
            finished_at,
        },
    )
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
        external_targets: Vec::new(),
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

    #[test]
    fn external_markers_are_unique_per_target() {
        let seed = ProbeMarkerClaim {
            ttl_base: 200,
            tos_base: 5,
        };
        let first = derive_external_marker(seed, 0);
        let second = derive_external_marker(seed, 1);
        assert_eq!(first.ttl, 200);
        assert_eq!(second.ttl, 200);
        assert_ne!(first.tos, second.tos);
        assert_ne!(first.tos & 0xFC, 0, "DSCP 不能为 0");
        assert_eq!(first.tos & 0x03, 0, "ECN 位保持 0");
        // 超过 63 个目标时循环避 0，仍然非 0。
        for index in 0..128 {
            let marker = derive_external_marker(seed, index);
            assert_ne!(marker.tos & 0xFC, 0);
        }
    }

    /// 外部目标逐端口探测：记录逐目标时间窗、吞吐保持端口顺序、共享并发上限。
    #[tokio::test]
    async fn external_targets_are_probed_with_time_windows() {
        use crate::external_scan::ExternalTargetPlan;
        use crate::model::{
            AddressSharing, ExternalAddressKind, ExternalPortSource, ExternalTarget,
        };

        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let open_port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                drop(stream);
            }
        });
        let closed = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let closed_port = closed.local_addr().unwrap().port();
        drop(closed);

        let plan = ExternalTargetPlan {
            target: ExternalTarget {
                ip: "127.0.0.1".into(),
                family: Family::V4,
                kind: ExternalAddressKind::Eip,
                sharing: AddressSharing::Dedicated,
                provider: None,
                external_ref: None,
                port_source: ExternalPortSource::ScanFresh,
                scan: None,
                port_mappings: Vec::new(),
                results: Vec::new(),
            },
            ports: vec![closed_port, open_port],
        };
        let probed = probe_external_targets(vec![plan], Duration::from_millis(500), 2, None).await;
        assert_eq!(probed.len(), 1);
        let results = &probed[0].results;
        assert_eq!(results.len(), 2);
        assert!(results[0].port < results[1].port, "端口升序");
        let open_result = results
            .iter()
            .find(|result| result.port == open_port)
            .expect("open port result");
        let closed_result = results
            .iter()
            .find(|result| result.port == closed_port)
            .expect("closed port result");
        assert_eq!(open_result.outcome, TargetOutcome::Reachable);
        assert_eq!(closed_result.outcome, TargetOutcome::Refused);
        assert!(
            open_result.source_port.is_some(),
            "外部探测应记录绑定到的本地源端口"
        );
        assert!(open_result.source_ip.is_some(), "外部探测应记录本地源 IP");
        assert_ne!(
            open_result.source_ip.as_deref(),
            Some("0.0.0.0"),
            "源 IP 不能是 bind 后的 0.0.0.0"
        );
        assert!(open_result.probe_marker.is_none(), "未下发信标时不带标记");
        for result in results {
            assert_eq!(result.proto, Protocol::Tcp);
            assert_eq!(result.family, Family::V4);
            assert!(result.started_at <= result.finished_at);
        }
    }

    /// 多地址计划保持输入顺序；非法 IP / 0 端口不伪造结果也不 panic。
    #[tokio::test]
    async fn external_target_plans_keep_order_and_skip_invalid_entries() {
        use crate::external_scan::ExternalTargetPlan;
        use crate::model::{
            AddressSharing, ExternalAddressKind, ExternalPortSource, ExternalTarget,
        };

        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let open_port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                drop(stream);
            }
        });
        let make = |ip: &str, ports: Vec<u16>| ExternalTargetPlan {
            target: ExternalTarget {
                ip: ip.into(),
                family: Family::V4,
                kind: ExternalAddressKind::Eip,
                sharing: AddressSharing::Dedicated,
                provider: None,
                external_ref: None,
                port_source: ExternalPortSource::ScanFresh,
                scan: None,
                port_mappings: Vec::new(),
                results: Vec::new(),
            },
            ports,
        };
        let plans = vec![
            make("2001:db8::1", vec![80]),
            make("127.0.0.1", vec![0, open_port]),
        ];
        let probed = probe_external_targets(plans, Duration::from_millis(500), 2, None).await;
        assert_eq!(probed.len(), 2, "输出保持输入 order");
        assert_eq!(probed[0].ip, "2001:db8::1");
        assert!(probed[0].results.is_empty(), "非法 IPv4 不伪造结果");
        assert_eq!(probed[1].ip, "127.0.0.1");
        assert_eq!(probed[1].results.len(), 1, "端口 0 被跳过");
        assert_eq!(probed[1].results[0].port, open_port);
        assert_eq!(probed[1].results[0].outcome, TargetOutcome::Reachable);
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
