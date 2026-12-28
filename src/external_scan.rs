//! 客户外部地址开放端口扫描与缓存（P2）。
//!
//! 行为约束（`exposure-reachability-lighthouse.md` §18.4 / P2 计划）：
//! - 目标地址只来自中心下发的许可（`external_addresses`），本模块不接受外部指定目标；
//! - 地址登记表按 `tenant + ip` 去重合并（`sharing` 取更保守的 `shared`），`last_seen` 落在 TTL 内；
//! - 地址来源：中心周期同步（`GET /api/v1/gateway/lighthouse/external-addresses`）与任务许可；
//! - 扫描缓存 key = `tenant + ip`，TTL 读任务策略 `scan_ttl_seconds`（默认 3600s）；
//! - **claim 不执行冷扫描**，只读缓存；决定端口来源（每个地址单一来源）：
//!   1. `port_scan_enabled=false`：用 `port_hints`（`atlas_hint`，省略 `scan`；空 hints 不进 `external_targets`）；
//!   2. 未过期缓存 → `scan_cache`（`scan.state = cache_hit`）；
//!   3. 缓存缺失/过期 → `scan_fresh` + `scan.state = pending`（`results=[]`，后台扫描完成后下次命中）。
//! - 扫描只做 TCP connect 握手即断；候选端口集有界，截断显式标 `truncated=true` 且状态记 `partial`；
//! - 不写「未暴露」：失败 `state=failed`、无开放端口 `open_ports_count=0` -> `scanned`。

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::Serialize;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::config::ExternalScanConfig;
use crate::model::{
    AddressSharing, ExternalAddress, ExternalAddressKind, ExternalAddressesSyncTenant,
    ExternalPortSource, ExternalScanState, ExternalTarget, ExternalTargetPolicy,
    ExternalTargetScan, PortMapping,
};

/// 默认有界常见端口集（`profile = "common"`）。
pub const COMMON_PORTS: &[u16] = &[
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 465, 587, 993, 995, 1433, 1521,
    2049, 2375, 2376, 3000, 3128, 3306, 3389, 5432, 5672, 5900, 6379, 7001, 8000, 8008, 8080, 8081,
    8443, 8888, 9000, 9090, 9200, 11211, 27017,
];

/// 构造有界候选端口集（显式 `ports` 优先；否则按 `profile`；最终按 `limit` 截断）。
///
/// 返回 `(候选端口, 是否截断, 截断前总数)`。
pub fn candidate_ports(config: &ExternalScanConfig, limit: usize) -> (Vec<u16>, bool, usize) {
    let limit = limit.max(1);
    let mut ports: Vec<u16> = if !config.ports.is_empty() {
        config.ports.clone()
    } else if config.profile.trim().eq_ignore_ascii_case("full") {
        (1..=u16::MAX).collect()
    } else {
        COMMON_PORTS.to_vec()
    };
    ports.retain(|port| *port != 0);
    ports.sort_unstable();
    ports.dedup();
    let total = ports.len();
    let truncated = total > limit;
    if truncated {
        ports.truncate(limit);
    }
    (ports, truncated, total)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortScanResult {
    pub state: ExternalScanState,
    pub open_ports: Vec<u16>,
    pub truncated: bool,
    pub detail: String,
}

impl PortScanResult {
    fn failed(detail: impl Into<String>) -> Self {
        Self {
            state: ExternalScanState::Failed,
            open_ports: Vec::new(),
            truncated: false,
            detail: detail.into(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ScanCacheEntry {
    pub state: ExternalScanState,
    pub scanned_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub open_ports: Vec<u16>,
    pub truncated: bool,
    pub detail: String,
}

#[derive(Debug, Clone)]
struct RegistryEntry {
    tenant_id: String,
    address: ExternalAddress,
    last_seen: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    ttl_seconds: u64,
    max_ports_per_address: usize,
    scan_enabled: bool,
}

#[derive(Default)]
struct ScanState {
    registry: BTreeMap<(String, String), RegistryEntry>,
    cache: BTreeMap<(String, String), ScanCacheEntry>,
}

/// 外部地址扫描管理器：登记表 + 缓存 + 有界扫描。
pub struct ExternalScanManager {
    config: ExternalScanConfig,
    state: Mutex<ScanState>,
    /// 同一时间只允许一个后台扫描，避免周期 tick / 任务触发叠加打满并发。
    scanning: AtomicBool,
}

/// 一个外部地址的探测计划：wire 侧 `ExternalTarget` + 本次待探测端口列表。
pub struct ExternalTargetPlan {
    pub target: ExternalTarget,
    pub ports: Vec<u16>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExternalScanConfigSummary {
    pub profile: String,
    pub explicit_ports: usize,
    pub candidate_ports: usize,
    pub concurrency: usize,
    pub connect_timeout_ms: u64,
    pub max_ports_per_address: usize,
    pub interval_seconds: u64,
    pub sync_interval_seconds: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExternalScanRegistrySummary {
    pub tenant_id: String,
    pub ip: String,
    pub kind: ExternalAddressKind,
    pub sharing: AddressSharing,
    pub last_seen: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExternalScanCacheSummary {
    pub tenant_id: String,
    pub ip: String,
    pub state: ExternalScanState,
    pub scanned_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub open_ports_count: usize,
    pub truncated: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExternalScanSummary {
    pub config: ExternalScanConfigSummary,
    pub registry: Vec<ExternalScanRegistrySummary>,
    pub cache: Vec<ExternalScanCacheSummary>,
}

impl ExternalScanManager {
    pub fn new(config: ExternalScanConfig) -> Self {
        Self {
            config,
            state: Mutex::new(ScanState::default()),
            scanning: AtomicBool::new(false),
        }
    }

    pub fn config(&self) -> &ExternalScanConfig {
        &self.config
    }

    /// 把中心许可中的外部地址登记到注册表（同 `tenant + ip` 合并，更保守的 sharing）。
    pub fn register_task(
        &self,
        tenant_id: &str,
        addresses: &[ExternalAddress],
        policy: &ExternalTargetPolicy,
        now: DateTime<Utc>,
    ) {
        let ttl_seconds = policy.scan_ttl_seconds.max(1);
        let expires_at = now + ChronoDuration::seconds(ttl_seconds as i64);
        let max_ports_per_address = policy.max_ports_per_address.max(1);
        let scan_enabled = policy.port_scan_enabled;
        let mut state = self.state.lock().expect("lock external scan");
        for address in addresses {
            let Some(ip) = canonical_ipv4_key(&address.ip) else {
                continue;
            };
            let key = (tenant_id.to_string(), ip.clone());
            merge_registry_entry(
                &mut state.registry,
                key,
                tenant_id,
                address,
                now,
                expires_at,
                ttl_seconds,
                max_ports_per_address,
                scan_enabled,
            );
        }
    }

    /// 用中心周期同步的完整清单替换注册表（全量替换语义：清单中消失的 IP 停止扫描并清缓存）。
    ///
    /// 成功同步后的地址集合是权威集合；仍存在的地址保留既有缓存，由下一次扫描按 TTL 刷新。
    pub fn replace_registry(&self, tenants: &[ExternalAddressesSyncTenant], now: DateTime<Utc>) {
        let mut new_registry: BTreeMap<(String, String), RegistryEntry> = BTreeMap::new();
        for tenant in tenants {
            let tenant_id = tenant.tenant_id.trim();
            if tenant_id.is_empty() {
                continue;
            }
            let ttl_seconds = tenant.policy.scan_ttl_seconds.max(1);
            let expires_at = now + ChronoDuration::seconds(ttl_seconds as i64);
            let max_ports_per_address = tenant.policy.max_ports_per_address.max(1);
            let max_addresses = tenant.policy.max_addresses.max(1);
            let scan_enabled = tenant.policy.port_scan_enabled;
            for address in tenant.addresses.iter().take(max_addresses) {
                let Some(ip) = canonical_ipv4_key(&address.ip) else {
                    continue;
                };
                let key = (tenant_id.to_string(), ip);
                merge_registry_entry(
                    &mut new_registry,
                    key,
                    tenant_id,
                    address,
                    now,
                    expires_at,
                    ttl_seconds,
                    max_ports_per_address,
                    scan_enabled,
                );
            }
        }
        let mut state = self.state.lock().expect("lock external scan");
        state
            .cache
            .retain(|key, entry| entry.expires_at > now && new_registry.contains_key(key));
        state.registry = new_registry;
    }

    /// 清理过期登记项与缓存（过期地址不再扫描）。
    pub fn purge_expired(&self, now: DateTime<Utc>) {
        let mut state = self.state.lock().expect("lock external scan");
        state.registry.retain(|_, entry| entry.expires_at > now);
        state.cache.retain(|_, entry| entry.expires_at > now);
    }

    /// 后台周期扫描：对注册表中仍处于授权窗口且缓存缺失/过期的地址做一次有界扫描。
    pub async fn scan_tick(&self, now: DateTime<Utc>) -> usize {
        if self.scanning.swap(true, Ordering::SeqCst) {
            return 0;
        }
        self.purge_expired(now);
        let due: Vec<((String, String), Ipv4Addr, usize, u64)> = {
            let state = self.state.lock().expect("lock external scan");
            state
                .registry
                .iter()
                .filter_map(|(key, entry)| {
                    if !entry.scan_enabled {
                        return None;
                    }
                    let fresh = state
                        .cache
                        .get(key)
                        .is_some_and(|cache| cache.expires_at > now);
                    if fresh {
                        return None;
                    }
                    let ip = canonical_ipv4(&entry.address.ip)?;
                    Some((
                        key.clone(),
                        ip,
                        entry.max_ports_per_address,
                        entry.ttl_seconds,
                    ))
                })
                .collect()
        };
        let mut scanned = 0;
        for (key, ip, max_ports, ttl_seconds) in due {
            let limit = max_ports.min(self.config.max_ports_per_address.max(1));
            let (ports, truncated, total) = candidate_ports(&self.config, limit);
            let result = if ports.is_empty() {
                PortScanResult::failed("no candidate ports configured")
            } else {
                scan_ipv4_ports(
                    ip,
                    &ports,
                    Duration::from_millis(self.config.connect_timeout_ms.max(1)),
                    self.config.concurrency.max(1),
                    truncated,
                    total,
                )
                .await
            };
            let entry = ScanCacheEntry {
                state: result.state,
                scanned_at: now,
                expires_at: now + ChronoDuration::seconds(ttl_seconds.max(1) as i64),
                open_ports: result.open_ports,
                truncated: result.truncated,
                detail: result.detail,
            };
            let mut state = self.state.lock().expect("lock external scan");
            state.cache.insert(key, entry);
            scanned += 1;
        }
        self.scanning.store(false, Ordering::SeqCst);
        scanned
    }

    /// claim 时按策略生成 `ProbeResult.external_targets[]`（只含 `scan`，不含逐目标探测结果）。
    pub async fn external_targets_for_task(
        &self,
        tenant_id: &str,
        addresses: &[ExternalAddress],
        policy: &ExternalTargetPolicy,
        now: DateTime<Utc>,
    ) -> Vec<ExternalTarget> {
        self.external_target_plans_for_task(tenant_id, addresses, policy, now)
            .await
            .into_iter()
            .map(|plan| plan.target)
            .collect()
    }

    /// claim 时按策略生成外部目标与对应待探测端口（`targets[]` + 每地址候选开放端口）。
    ///
    /// **只读缓存，不做同步冷扫描**：缓存缺失/过期时返回 `scan.state = pending` + 空端口，
    /// `claim` 立即返回；后台扫描完成后再由后续调查命中 `scan_cache`。
    /// 每个地址单一 `port_source`；预算截断（`max_ports_per_address` / `max_external_targets`）
    /// 同时作用于返回的端口列表与 `scan.open_ports_count` / `scan.truncated`。
    pub async fn external_target_plans_for_task(
        &self,
        tenant_id: &str,
        addresses: &[ExternalAddress],
        policy: &ExternalTargetPolicy,
        now: DateTime<Utc>,
    ) -> Vec<ExternalTargetPlan> {
        self.purge_expired(now);
        let max_addresses = policy.max_addresses.max(1);
        let max_ports = policy.max_ports_per_address.max(1);
        let ttl_seconds = policy.scan_ttl_seconds.max(1);
        let mut budget = policy.max_external_targets;
        let mut targets = Vec::new();
        if !policy.port_scan_enabled {
            for address in addresses.iter().take(max_addresses) {
                if canonical_ipv4_key(&address.ip).is_none() {
                    continue;
                }
                let mut hints = address
                    .port_hints
                    .iter()
                    .copied()
                    .filter(|port| *port != 0)
                    .collect::<Vec<_>>();
                hints.sort_unstable();
                hints.dedup();
                if hints.len() > max_ports {
                    hints.truncate(max_ports);
                }
                // 空 hints：不猜端口，该地址不进入 external_targets。
                if hints.is_empty() || budget == 0 {
                    continue;
                }
                let exposed = hints.len().min(budget);
                budget -= exposed;
                let ports = hints[..exposed].to_vec();
                let mut target = build_target(address, ExternalPortSource::AtlasHint, None);
                target.results.clear();
                targets.push(ExternalTargetPlan { target, ports });
            }
            return targets;
        }

        for address in addresses.iter().take(max_addresses) {
            let Some(ip) = canonical_ipv4_key(&address.ip) else {
                continue;
            };
            let key = (tenant_id.to_string(), ip);
            let cached = {
                let state = self.state.lock().expect("lock external scan");
                state
                    .cache
                    .get(&key)
                    .filter(|entry| entry.expires_at > now)
                    .cloned()
            };
            let (port_source, entry, state_out) = match cached {
                Some(entry) => {
                    // 成功扫描的缓存结果标 cache_hit；失败/不完整保留真实状态，避免弱化证据。
                    let state_out = match entry.state {
                        ExternalScanState::Scanned => ExternalScanState::CacheHit,
                        other => other,
                    };
                    (ExternalPortSource::ScanCache, entry, state_out)
                }
                None => (
                    ExternalPortSource::ScanFresh,
                    ScanCacheEntry {
                        state: ExternalScanState::Pending,
                        scanned_at: now,
                        expires_at: now + ChronoDuration::seconds(ttl_seconds as i64),
                        open_ports: Vec::new(),
                        truncated: false,
                        detail: "scan pending".to_string(),
                    },
                    ExternalScanState::Pending,
                ),
            };
            let open_count = entry.open_ports.len().min(budget);
            let budget_truncated = open_count < entry.open_ports.len();
            budget -= open_count;
            let mut open_ports = entry.open_ports.clone();
            open_ports.sort_unstable();
            open_ports.dedup();
            open_ports.truncate(open_count);
            let scan = ExternalTargetScan {
                state: state_out,
                scanned_at: entry.scanned_at,
                expires_at: entry.expires_at,
                open_ports_count: open_count,
                truncated: entry.truncated || budget_truncated,
                detail: entry.detail,
            };
            targets.push(ExternalTargetPlan {
                target: build_target(address, port_source, Some(scan)),
                ports: open_ports,
            });
        }
        targets
    }

    /// 只读运维摘要（管理面 `GET /api/v1/admin/external-scan`；不含 token）。
    pub fn summary(&self, now: DateTime<Utc>) -> ExternalScanSummary {
        self.purge_expired(now);
        let state = self.state.lock().expect("lock external scan");
        ExternalScanSummary {
            config: ExternalScanConfigSummary {
                profile: self.config.profile.clone(),
                explicit_ports: self.config.ports.len(),
                candidate_ports: candidate_port_count(&self.config),
                concurrency: self.config.concurrency,
                connect_timeout_ms: self.config.connect_timeout_ms,
                max_ports_per_address: self.config.max_ports_per_address,
                interval_seconds: self.config.interval_seconds,
                sync_interval_seconds: self.config.sync_interval_seconds,
            },
            registry: state
                .registry
                .values()
                .map(|entry| ExternalScanRegistrySummary {
                    tenant_id: entry.tenant_id.clone(),
                    ip: entry.address.ip.clone(),
                    kind: entry.address.kind,
                    sharing: entry.address.sharing,
                    last_seen: entry.last_seen,
                    expires_at: entry.expires_at,
                })
                .collect(),
            cache: state
                .cache
                .iter()
                .map(|((tenant_id, ip), entry)| ExternalScanCacheSummary {
                    tenant_id: tenant_id.clone(),
                    ip: ip.clone(),
                    state: entry.state,
                    scanned_at: entry.scanned_at,
                    expires_at: entry.expires_at,
                    open_ports_count: entry.open_ports.len(),
                    truncated: entry.truncated,
                    detail: entry.detail.clone(),
                })
                .collect(),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn merge_registry_entry(
    registry: &mut BTreeMap<(String, String), RegistryEntry>,
    key: (String, String),
    tenant_id: &str,
    address: &ExternalAddress,
    now: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    ttl_seconds: u64,
    max_ports_per_address: usize,
    scan_enabled: bool,
) {
    match registry.get_mut(&key) {
        Some(entry) => {
            let merged = &mut entry.address;
            merged.sharing = merged.sharing.conservative(address.sharing);
            if matches!(merged.kind, ExternalAddressKind::Unknown)
                && !matches!(address.kind, ExternalAddressKind::Unknown)
            {
                merged.kind = address.kind;
            }
            if merged.provider.is_none() {
                merged.provider = address.provider.clone();
            }
            if merged.external_ref.is_none() {
                merged.external_ref = address.external_ref.clone();
            }
            merge_port_hints(&mut merged.port_hints, &address.port_hints);
            merge_port_mappings(&mut merged.port_mappings, &address.port_mappings);
            entry.last_seen = now;
            entry.expires_at = expires_at;
            entry.ttl_seconds = ttl_seconds;
            entry.max_ports_per_address = max_ports_per_address;
            entry.scan_enabled = scan_enabled;
        }
        None => {
            let mut stored = address.clone();
            stored.ip = key.1.clone();
            stored.port_hints.sort_unstable();
            stored.port_hints.dedup();
            stored.port_mappings.sort_by(port_mapping_order);
            stored.port_mappings.dedup();
            registry.insert(
                key,
                RegistryEntry {
                    tenant_id: tenant_id.to_string(),
                    address: stored,
                    last_seen: now,
                    expires_at,
                    ttl_seconds,
                    max_ports_per_address,
                    scan_enabled,
                },
            );
        }
    }
}

fn build_target(
    address: &ExternalAddress,
    port_source: ExternalPortSource,
    scan: Option<ExternalTargetScan>,
) -> ExternalTarget {
    ExternalTarget {
        ip: address.ip.clone(),
        family: address.family,
        kind: address.kind,
        sharing: address.sharing,
        provider: address.provider.clone(),
        external_ref: address.external_ref.clone(),
        port_source,
        scan,
        port_mappings: address.port_mappings.clone(),
        results: Vec::new(),
    }
}

fn candidate_port_count(config: &ExternalScanConfig) -> usize {
    if !config.ports.is_empty() {
        let mut ports: Vec<u16> = config
            .ports
            .iter()
            .copied()
            .filter(|port| *port != 0)
            .collect();
        ports.sort_unstable();
        ports.dedup();
        ports.len()
    } else if config.profile.trim().eq_ignore_ascii_case("full") {
        u16::MAX as usize
    } else {
        COMMON_PORTS.len()
    }
}

fn canonical_ipv4(raw: &str) -> Option<Ipv4Addr> {
    raw.trim().parse::<Ipv4Addr>().ok()
}

fn canonical_ipv4_key(raw: &str) -> Option<String> {
    canonical_ipv4(raw).map(|ip| ip.to_string())
}

fn merge_port_hints(existing: &mut Vec<u16>, incoming: &[u16]) {
    existing.extend(incoming.iter().copied().filter(|port| *port != 0));
    existing.sort_unstable();
    existing.dedup();
}

fn port_mapping_order(left: &PortMapping, right: &PortMapping) -> std::cmp::Ordering {
    (
        left.proto as u8,
        left.external_port,
        left.internal_ip.as_str(),
        left.internal_port,
    )
        .cmp(&(
            right.proto as u8,
            right.external_port,
            right.internal_ip.as_str(),
            right.internal_port,
        ))
}

fn merge_port_mappings(existing: &mut Vec<PortMapping>, incoming: &[PortMapping]) {
    existing.extend(incoming.iter().cloned());
    existing.sort_by(port_mapping_order);
    existing.dedup();
}

/// 对一组端口并发做 TCP connect（只握手即断）；`truncated` 表示候选集在调用前被截断。
async fn scan_ipv4_ports(
    ip: Ipv4Addr,
    ports: &[u16],
    timeout: Duration,
    concurrency: usize,
    truncated: bool,
    total_candidates: usize,
) -> PortScanResult {
    let semaphore = Arc::new(Semaphore::new(concurrency.max(1)));
    scan_ipv4_ports_shared(ip, ports, timeout, semaphore, truncated, total_candidates).await
}

/// 共享并发信号量的扫描实现（多地址并行时共用同一`concurrency` 预算）。
async fn scan_ipv4_ports_shared(
    ip: Ipv4Addr,
    ports: &[u16],
    timeout: Duration,
    semaphore: Arc<Semaphore>,
    truncated: bool,
    total_candidates: usize,
) -> PortScanResult {
    let mut set = JoinSet::new();
    for port in ports {
        let Ok(permit) = semaphore.clone().acquire_owned().await else {
            return PortScanResult::failed("scan concurrency semaphore closed");
        };
        let addr = SocketAddr::new(IpAddr::V4(ip), *port);
        let port = *port;
        set.spawn(async move {
            let _permit = permit;
            let open = matches!(
                tokio::time::timeout(timeout, tokio::net::TcpStream::connect(addr)).await,
                Ok(Ok(_))
            );
            (port, open)
        });
    }
    let mut open_ports = Vec::new();
    let mut errors = 0usize;
    while let Some(joined) = set.join_next().await {
        match joined {
            Ok((port, true)) => open_ports.push(port),
            Ok(_) => {}
            Err(_) => errors += 1,
        }
    }
    open_ports.sort_unstable();
    if !ports.is_empty() && errors == ports.len() {
        return PortScanResult::failed(format!("scan tasks failed: {errors}"));
    }
    let task_failures = errors > 0;
    let state = if truncated || task_failures {
        ExternalScanState::Partial
    } else {
        ExternalScanState::Scanned
    };
    let detail = if task_failures {
        format!("{errors} scan task(s) failed")
    } else if truncated {
        format!(
            "candidate ports truncated to {} of {total_candidates}",
            ports.len()
        )
    } else {
        String::new()
    };
    PortScanResult {
        state,
        open_ports,
        truncated: truncated || task_failures,
        detail,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ExternalAddressKind, Family, PortMappingProto};

    fn config() -> ExternalScanConfig {
        ExternalScanConfig::default()
    }

    fn address(ip: &str, sharing: AddressSharing, hints: Vec<u16>) -> ExternalAddress {
        ExternalAddress {
            ip: ip.to_string(),
            family: Family::V4,
            kind: ExternalAddressKind::Eip,
            sharing,
            provider: None,
            external_ref: None,
            port_hints: hints,
            port_mappings: Vec::new(),
        }
    }

    #[test]
    fn candidate_ports_are_bounded_and_deduped() {
        let mut cfg = config();
        cfg.ports = vec![443, 0, 22, 443, 80];
        let (ports, truncated, total) = candidate_ports(&cfg, 2);
        assert_eq!(ports, vec![22, 80]);
        assert!(truncated);
        assert_eq!(total, 3);

        let (common, truncated, total) = candidate_ports(&ExternalScanConfig::default(), 1024);
        assert_eq!(common.len(), total);
        assert!(!truncated);
        assert!(common.len() <= 64);
        assert!(common.contains(&443));

        let mut full = config();
        full.profile = "full".to_string();
        let (ports, truncated, total) = candidate_ports(&full, 4);
        assert_eq!(ports, vec![1, 2, 3, 4]);
        assert!(truncated);
        assert_eq!(total, 65535);
    }

    #[tokio::test]
    async fn scan_tick_only_covers_authorized_registry_and_purges_expired() {
        let manager = ExternalScanManager::new(config());
        let now = DateTime::parse_from_rfc3339("2026-12-28T07:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        manager.register_task(
            "tenant-a",
            &[address(
                "203.0.113.10",
                AddressSharing::Dedicated,
                vec![443],
            )],
            &ExternalTargetPolicy {
                scan_ttl_seconds: 60,
                ..ExternalTargetPolicy::default()
            },
            now,
        );
        assert_eq!(manager.scan_tick(now).await, 1);
        assert_eq!(
            manager.scan_tick(now).await,
            0,
            "fresh cache hit skips rescan"
        );

        let later = now + ChronoDuration::seconds(61);
        assert_eq!(
            manager.scan_tick(later).await,
            0,
            "expired registry entries are not scanned"
        );
        let summary = manager.summary(later);
        assert!(summary.registry.is_empty());
        assert!(summary.cache.is_empty());
    }

    #[tokio::test]
    async fn claim_uses_hints_when_scan_disabled_and_omits_empty_hints() {
        let manager = ExternalScanManager::new(config());
        let now = Utc::now();
        let policy = ExternalTargetPolicy {
            port_scan_enabled: false,
            max_ports_per_address: 2,
            ..ExternalTargetPolicy::default()
        };
        let targets = manager
            .external_targets_for_task(
                "tenant-a",
                &[
                    address("203.0.113.10", AddressSharing::Dedicated, vec![443, 80, 22]),
                    address("203.0.113.11", AddressSharing::Shared, Vec::new()),
                ],
                &policy,
                now,
            )
            .await;
        assert_eq!(targets.len(), 1, "空 hints 地址不进入 external_targets");
        let target = &targets[0];
        assert_eq!(target.ip, "203.0.113.10");
        assert_eq!(target.port_source, ExternalPortSource::AtlasHint);
        assert!(target.scan.is_none(), "atlas_hint 省略 scan");
        assert!(target.results.is_empty());
    }

    #[tokio::test]
    async fn claim_returns_pending_before_scan_and_hits_cache_after_background_scan() {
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

        let mut cfg = config();
        cfg.ports = vec![open_port, closed_port];
        cfg.connect_timeout_ms = 200;
        let manager = ExternalScanManager::new(cfg);
        let now = Utc::now();
        let policy = ExternalTargetPolicy::default();
        let addresses = vec![address("127.0.0.1", AddressSharing::Dedicated, Vec::new())];

        // claim 不再冷扫描：无缓存时快速返回 pending + 空端口。
        let first = manager
            .external_target_plans_for_task("tenant-a", &addresses, &policy, now)
            .await;
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].target.port_source, ExternalPortSource::ScanFresh);
        let scan = first[0].target.scan.as_ref().expect("scan");
        assert_eq!(scan.state, ExternalScanState::Pending);
        assert_eq!(scan.open_ports_count, 0);
        assert!(first[0].ports.is_empty());

        // 后台扫描完成后命中缓存并给出开放端口。
        manager.register_task("tenant-a", &addresses, &policy, now);
        assert_eq!(manager.scan_tick(now).await, 1);
        let second = manager
            .external_target_plans_for_task("tenant-a", &addresses, &policy, now)
            .await;
        assert_eq!(second[0].ports, vec![open_port]);
        assert_eq!(second[0].target.port_source, ExternalPortSource::ScanCache);
        let scan = second[0].target.scan.as_ref().expect("scan");
        assert_eq!(scan.state, ExternalScanState::CacheHit);
        assert_eq!(scan.open_ports_count, 1);

        // 缓存过期后回到 pending（等待下一轮后台扫描）。
        let expired = now + ChronoDuration::seconds(3601);
        let third = manager
            .external_target_plans_for_task("tenant-a", &addresses, &policy, expired)
            .await;
        assert_eq!(third[0].target.port_source, ExternalPortSource::ScanFresh);
        assert_eq!(
            third[0].target.scan.as_ref().expect("scan").state,
            ExternalScanState::Pending
        );
    }

    #[tokio::test]
    async fn budget_truncates_open_ports_and_marks_truncated() {
        let first = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let port_a = first.local_addr().unwrap().port();
        let second = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let port_b = second.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((stream, _)) = first.accept().await {
                drop(stream);
            }
        });
        tokio::spawn(async move {
            while let Ok((stream, _)) = second.accept().await {
                drop(stream);
            }
        });

        let mut cfg = config();
        cfg.ports = vec![port_a, port_b];
        let manager = ExternalScanManager::new(cfg);
        let now = Utc::now();
        let policy = ExternalTargetPolicy {
            max_external_targets: 1,
            ..ExternalTargetPolicy::default()
        };
        let addresses = [address("127.0.0.1", AddressSharing::Dedicated, Vec::new())];
        manager.register_task("tenant-a", &addresses, &policy, now);
        assert_eq!(manager.scan_tick(now).await, 1);
        let targets = manager
            .external_targets_for_task("tenant-a", &addresses, &policy, now)
            .await;
        let scan = targets[0].scan.as_ref().expect("scan");
        assert_eq!(scan.open_ports_count, 1, "预算只允许 1 个外部目标");
        assert!(scan.truncated, "预算截断必须显式标记");
    }

    #[tokio::test]
    async fn truncated_candidate_set_marks_partial_with_detail() {
        let first = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let port_a = first.local_addr().unwrap().port();
        let second = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let port_b = second.local_addr().unwrap().port();
        let third = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let port_c = third.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((stream, _)) = first.accept().await {
                drop(stream);
            }
        });
        tokio::spawn(async move {
            while let Ok((stream, _)) = second.accept().await {
                drop(stream);
            }
        });
        tokio::spawn(async move {
            while let Ok((stream, _)) = third.accept().await {
                drop(stream);
            }
        });

        let mut cfg = config();
        cfg.ports = vec![port_a, port_b, port_c];
        let manager = ExternalScanManager::new(cfg);
        let now = Utc::now();
        let policy = ExternalTargetPolicy {
            max_ports_per_address: 2,
            ..ExternalTargetPolicy::default()
        };
        let addresses = [address("127.0.0.1", AddressSharing::Dedicated, Vec::new())];
        manager.register_task("tenant-a", &addresses, &policy, now);
        assert_eq!(manager.scan_tick(now).await, 1);
        let targets = manager
            .external_targets_for_task("tenant-a", &addresses, &policy, now)
            .await;
        let scan = targets[0].scan.as_ref().expect("scan");
        assert_eq!(scan.state, ExternalScanState::Partial);
        assert!(scan.truncated, "候选集截断必须显式标记");
        assert!(
            scan.detail.contains("truncated"),
            "detail 说明截断：{}",
            scan.detail
        );
        assert_eq!(scan.open_ports_count, 2);
    }

    #[tokio::test]
    async fn scan_with_no_candidate_ports_fails_without_panicking() {
        let mut cfg = config();
        cfg.ports = vec![0];
        let manager = ExternalScanManager::new(cfg);
        let now = Utc::now();
        let policy = ExternalTargetPolicy::default();
        let addresses = [address("127.0.0.1", AddressSharing::Dedicated, Vec::new())];
        manager.register_task("tenant-a", &addresses, &policy, now);
        assert_eq!(manager.scan_tick(now).await, 1);
        let targets = manager
            .external_targets_for_task("tenant-a", &addresses, &policy, now)
            .await;
        assert_eq!(targets.len(), 1);
        let scan = targets[0].scan.as_ref().expect("scan");
        assert_eq!(scan.state, ExternalScanState::Failed);
        assert_eq!(scan.open_ports_count, 0);
        assert!(scan.detail.contains("candidate ports"));
    }

    #[tokio::test]
    async fn plans_preserve_port_mappings_and_budget_ports_for_hints() {
        let manager = ExternalScanManager::new(config());
        let now = Utc::now();
        let policy = ExternalTargetPolicy {
            port_scan_enabled: false,
            max_ports_per_address: 2,
            max_external_targets: 2,
            ..ExternalTargetPolicy::default()
        };
        let mut addr = address(
            "203.0.113.10",
            AddressSharing::Dedicated,
            vec![443, 80, 22, 80],
        );
        addr.port_mappings = vec![PortMapping {
            proto: PortMappingProto::Tcp,
            external_port: 443,
            internal_ip: "10.0.0.5".into(),
            internal_port: 8443,
        }];
        let plans = manager
            .external_target_plans_for_task("tenant-a", &[addr], &policy, now)
            .await;
        assert_eq!(plans.len(), 1);
        assert_eq!(
            plans[0].ports,
            vec![22, 80],
            "hint 去重 + 按 max_ports_per_address 截断后升序"
        );
        assert_eq!(plans[0].target.port_mappings.len(), 1);
        assert_eq!(plans[0].target.port_mappings[0].internal_port, 8443);
        assert_eq!(plans[0].target.port_source, ExternalPortSource::AtlasHint);
        assert!(plans[0].target.scan.is_none());
    }

    #[tokio::test]
    async fn scan_enabled_plan_keeps_port_mappings_for_local_port_matching() {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let open_port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                drop(stream);
            }
        });
        let mut cfg = config();
        cfg.ports = vec![open_port];
        let manager = ExternalScanManager::new(cfg);
        let now = Utc::now();
        let policy = ExternalTargetPolicy::default();
        let mut addr = address("127.0.0.1", AddressSharing::Shared, Vec::new());
        addr.port_mappings = vec![PortMapping {
            proto: PortMappingProto::Tcp,
            external_port: open_port,
            internal_ip: "10.0.0.6".into(),
            internal_port: 9443,
        }];
        let addresses = [addr];
        manager.register_task("tenant-a", &addresses, &policy, now);
        assert_eq!(manager.scan_tick(now).await, 1);
        let plans = manager
            .external_target_plans_for_task("tenant-a", &addresses, &policy, now)
            .await;
        assert_eq!(plans.len(), 1);
        assert_eq!(plans[0].ports, vec![open_port]);
        assert_eq!(plans[0].target.port_mappings[0].internal_port, 9443);
        assert_eq!(plans[0].target.port_source, ExternalPortSource::ScanCache);
    }

    #[test]
    fn register_merges_duplicate_ip_with_conservative_sharing() {
        let manager = ExternalScanManager::new(config());
        let now = Utc::now();
        let policy = ExternalTargetPolicy::default();
        manager.register_task(
            "tenant-a",
            &[address(
                "203.0.113.10",
                AddressSharing::Dedicated,
                vec![443],
            )],
            &policy,
            now,
        );
        manager.register_task(
            "tenant-a",
            &[address("203.0.113.10", AddressSharing::Shared, vec![80])],
            &policy,
            now,
        );
        let summary = manager.summary(now);
        assert_eq!(summary.registry.len(), 1);
        assert_eq!(summary.registry[0].sharing, AddressSharing::Shared);

        // 不同租户的同 IP 互不合并。
        manager.register_task(
            "tenant-b",
            &[address("203.0.113.10", AddressSharing::Dedicated, vec![80])],
            &policy,
            now,
        );
        let summary = manager.summary(now);
        assert_eq!(summary.registry.len(), 2);
    }
}
