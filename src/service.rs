//! 任务生命周期（多租户共享）。
//!
//! 逻辑依据：`wist-design/doc/design/center/exposure-reachability-lighthouse-plan.md`
//! - 测试许可由灯塔出站向中心拉取（`[center]`），不再由 center 直连登记；
//! - token 只是短期取件号；范围（目标、模式、租户/环境/agent、有效期）在任务记录里；
//! - agent 认领必须与登记对象（tenant/env/agent）一致；
//! - 目标地址只取认证会话观测到的源地址；v1 只做 TCP IPv4；
//! - 同一任务重复认领幂等返回同一结果；过期/撤销拒绝；
//! - 限流/配额按租户与 agent 分级；账本由 [`TaskStore`] 持久化（内存或 PG）。

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use sha2::{Digest, Sha256};

use crate::config::{Config, LimitsConfig};
use crate::external_scan::{ExternalScanManager, ExternalScanSummary};
use crate::identity::AgentIdentity;
use crate::model::{
    BindingClaim, ExternalAddressesSyncTenant, Family, ProbeMarkerClaim, ProbeResult, ProbeTarget,
    Protocol, PulledTask, VantageKind,
};
use crate::probe::{build_result, probe_external_targets, probe_targets, verify_binding};
use crate::store::{StartOutcome, TaskRecord, TaskStatus, TaskStore};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceError {
    InvalidInput(String),
    NotFound,
    Forbidden,
    Expired,
    Revoked,
    InProgress,
    RateLimited,
    QuotaExceeded,
    Storage(String),
}

impl ServiceError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidInput(_) => "invalid_request",
            Self::NotFound => "task_not_found",
            Self::Forbidden => "identity_mismatch",
            Self::Expired => "task_expired",
            Self::Revoked => "task_revoked",
            Self::InProgress => "probe_in_progress",
            Self::RateLimited => "rate_limited",
            Self::QuotaExceeded => "quota_exceeded",
            Self::Storage(_) => "storage_error",
        }
    }

    pub fn message(&self) -> String {
        match self {
            Self::InvalidInput(message) => message.clone(),
            Self::NotFound => "task not found".into(),
            Self::Forbidden => "task does not belong to this identity".into(),
            Self::Expired => "task expired".into(),
            Self::Revoked => "task revoked".into(),
            Self::InProgress => "probe is already in progress".into(),
            Self::RateLimited => "too many requests; retry later".into(),
            Self::QuotaExceeded => "tenant or agent quota exceeded".into(),
            Self::Storage(message) => format!("storage error: {message}"),
        }
    }
}

/// 滑动窗口限流 + 在途探测计数（进程内状态）。
#[derive(Debug, Default)]
struct RateState {
    windows: HashMap<String, VecDeque<Instant>>,
    active_probes: HashMap<String, u32>,
}

impl RateState {
    fn allow(&mut self, key: &str, limit: u32, window: Duration, now: Instant) -> bool {
        if limit == 0 {
            return true;
        }
        let entries = self.windows.entry(key.to_string()).or_default();
        while let Some(front) = entries.front() {
            if now.duration_since(*front) >= window {
                entries.pop_front();
            } else {
                break;
            }
        }
        if entries.len() >= limit as usize {
            return false;
        }
        entries.push_back(now);
        true
    }

    fn try_acquire_probe(&mut self, tenant: &str, agent_key: &str, limits: &LimitsConfig) -> bool {
        let tenant_active = *self.active_probes.get(tenant).unwrap_or(&0);
        if limits.max_active_probes_per_tenant > 0
            && tenant_active >= limits.max_active_probes_per_tenant
        {
            return false;
        }
        let agent_active = *self.active_probes.get(agent_key).unwrap_or(&0);
        if limits.max_active_probes_per_agent > 0
            && agent_active >= limits.max_active_probes_per_agent
        {
            return false;
        }
        *self.active_probes.entry(tenant.to_string()).or_insert(0) += 1;
        *self.active_probes.entry(agent_key.to_string()).or_insert(0) += 1;
        true
    }

    fn release_probe(&mut self, tenant: &str, agent_key: &str) {
        decrement(&mut self.active_probes, tenant);
        decrement(&mut self.active_probes, agent_key);
    }
}

fn decrement(map: &mut HashMap<String, u32>, key: &str) {
    if let Some(count) = map.get_mut(key) {
        if *count > 1 {
            *count -= 1;
        } else {
            map.remove(key);
        }
    }
}

/// agentd 认领时提交的发现端口列表的输入上限：超过时只取前 256 个（并记日志），
/// 防止已认证但异常/恶意的 agent 用超大列表拖垮去重逻辑。
const MAX_DISCOVERED_PORTS_INPUT: usize = 256;

/// 认领时的有效探测目标：只来自 agentd 本次暴露面调查发现的监听端口。
///
/// 先按 [`MAX_DISCOVERED_PORTS_INPUT`] 截断输入列表，再去重（跳过 0），
/// 最后按许可 `max_targets` 截断；没有可测端口则拒绝认领。
fn claim_targets(
    discovered_ports: &[u16],
    max_targets: usize,
) -> Result<Vec<ProbeTarget>, ServiceError> {
    if discovered_ports.len() > MAX_DISCOVERED_PORTS_INPUT {
        log::warn!(
            "event=LightProbePortsInputTruncated submitted={} input_limit={}",
            discovered_ports.len(),
            MAX_DISCOVERED_PORTS_INPUT
        );
    }
    let bounded = &discovered_ports[..discovered_ports.len().min(MAX_DISCOVERED_PORTS_INPUT)];
    let mut ports: Vec<u16> = Vec::new();
    for port in bounded {
        if *port == 0 || ports.contains(port) {
            continue;
        }
        ports.push(*port);
    }
    if ports.is_empty() {
        return Err(ServiceError::InvalidInput(
            "no discovered TCP listener ports to probe".into(),
        ));
    }
    if ports.len() > max_targets {
        log::warn!(
            "event=LightProbePortsTruncated discovered={} max_targets={}",
            ports.len(),
            max_targets
        );
        ports.truncate(max_targets);
    }
    Ok(ports
        .into_iter()
        .map(|port| ProbeTarget {
            proto: Protocol::Tcp,
            family: Family::V4,
            port,
        })
        .collect())
}

fn validate_binding(binding: Option<BindingClaim>) -> Result<Option<BindingClaim>, ServiceError> {
    let Some(mut claim) = binding else {
        return Ok(None);
    };
    if claim.port == 0 {
        return Err(ServiceError::InvalidInput(
            "binding.port must be in 1..=65535".into(),
        ));
    }
    let nonce = claim.nonce.trim().to_string();
    if nonce.len() < 16 || nonce.len() > 128 || !nonce.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return Err(ServiceError::InvalidInput(
            "binding.nonce must be 16..=128 hex characters".into(),
        ));
    }
    claim.nonce = nonce;
    Ok(Some(claim))
}

fn validate_probe_marker(
    marker: Option<ProbeMarkerClaim>,
) -> Result<Option<ProbeMarkerClaim>, ServiceError> {
    let Some(marker) = marker else {
        return Ok(None);
    };
    if marker.ttl_base == 0 {
        return Err(ServiceError::InvalidInput(
            "probe_marker.ttl_base must be in 1..=255".into(),
        ));
    }
    Ok(Some(marker))
}

fn limiter_key(tenant_id: &str, agent_id: &str) -> String {
    format!("{tenant_id}/{agent_id}")
}

/// 从中心拉取一条许可后入账的结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IngestOutcome {
    /// 新任务已入账。
    Inserted,
    /// 同一 `probe_id` 已在账本（重复拉取），未覆盖。
    AlreadyKnown,
}

pub struct Service {
    store: std::sync::Arc<dyn TaskStore>,
    vantage_id: String,
    vantage_kind: VantageKind,
    lighthouse_id: String,
    connect_timeout: Duration,
    max_ttl_secs: u64,
    max_targets: usize,
    retention_after_expiry_secs: u64,
    limits: LimitsConfig,
    external_scan: std::sync::Arc<ExternalScanManager>,
    rate: Mutex<RateState>,
}

impl Service {
    pub fn new(config: &Config, store: std::sync::Arc<dyn TaskStore>) -> Self {
        Self {
            store,
            vantage_id: config.vantage.id.trim().to_string(),
            vantage_kind: config.vantage.kind,
            lighthouse_id: config.vantage.lighthouse_id().trim().to_string(),
            connect_timeout: Duration::from_millis(config.probe.connect_timeout_ms),
            max_ttl_secs: config.probe.max_task_ttl_secs,
            max_targets: config.probe.max_targets_per_task,
            retention_after_expiry_secs: config.storage.retention_after_expiry_secs,
            limits: config.limits.clone(),
            external_scan: std::sync::Arc::new(ExternalScanManager::new(
                config.external_scan.clone(),
            )),
            rate: Mutex::new(RateState::default()),
        }
    }

    /// 外部扫描只读摘要（管理面 `GET /api/v1/admin/external-scan`）。
    pub fn external_scan_summary(&self, now: DateTime<Utc>) -> ExternalScanSummary {
        self.external_scan.summary(now)
    }

    /// 后台周期扫描一次（只扫授权窗口内的注册地址 + 过期缓存）。返回本次扫描数。
    pub async fn run_external_scan_tick(&self) -> usize {
        self.external_scan.scan_tick(Utc::now()).await
    }

    /// 异步触发一次后台外部扫描（不阻塞调用方；已有扫描在跑时自动跳过）。
    pub fn kick_external_scan(&self) {
        let manager = self.external_scan.clone();
        tokio::spawn(async move {
            let scanned = manager.scan_tick(Utc::now()).await;
            if scanned > 0 {
                log::info!("event=ExternalScanTick scanned={scanned}");
            }
        });
    }

    /// 应用中心周期同步的客户外部地址清单（全量替换注册表）。
    pub fn apply_external_addresses_sync(
        &self,
        tenants: &[ExternalAddressesSyncTenant],
        now: DateTime<Utc>,
    ) {
        self.external_scan.replace_registry(tenants, now);
    }

    pub fn store_kind(&self) -> &'static str {
        self.store.kind()
    }

    pub fn vantage_id(&self) -> &str {
        &self.vantage_id
    }

    pub fn vantage_kind(&self) -> VantageKind {
        self.vantage_kind
    }

    pub fn lighthouse_id(&self) -> &str {
        &self.lighthouse_id
    }

    /// 把中心拉回来的一条测试许可入账。
    ///
    /// 幂等：同一 `probe_id` 已入账则返回 `AlreadyKnown`（不覆盖既有状态/结果）。
    /// 许可必须属于本灯塔（lighthouse / vantage / kind 一致）；过期不入账。
    pub async fn ingest_center_task(
        &self,
        task: PulledTask,
        now: DateTime<Utc>,
    ) -> Result<IngestOutcome, ServiceError> {
        let probe_id = task.probe_id.trim().to_string();
        if probe_id.is_empty() {
            return Err(ServiceError::InvalidInput("probe_id is required".into()));
        }
        if task.lighthouse_id.trim() != self.lighthouse_id {
            return Err(ServiceError::InvalidInput(format!(
                "task lighthouse_id {:?} does not match local {:?}",
                task.lighthouse_id, self.lighthouse_id
            )));
        }
        if task.vantage_id.trim() != self.vantage_id {
            return Err(ServiceError::InvalidInput(format!(
                "task vantage_id {:?} does not match local {:?}",
                task.vantage_id, self.vantage_id
            )));
        }
        if task.kind != self.vantage_kind {
            return Err(ServiceError::InvalidInput(format!(
                "task kind {:?} does not match local {:?}",
                task.kind, self.vantage_kind
            )));
        }
        let tenant_id = task.tenant_id.trim().to_string();
        let env_id = task.env_id.trim().to_string();
        let agent_id = task.agent_id.trim().to_string();
        let gateway_id = task.gateway_id.trim().to_string();
        if tenant_id.is_empty() {
            return Err(ServiceError::InvalidInput("tenant_id is required".into()));
        }
        if env_id.is_empty() {
            return Err(ServiceError::InvalidInput("env_id is required".into()));
        }
        if agent_id.is_empty() {
            return Err(ServiceError::InvalidInput("agent_id is required".into()));
        }
        // 固定端口模式已删除：许可不得携带预置 targets；端口由 agentd 在认领时提交
        // 本次暴露面调查发现的监听端口。
        if !task.targets.is_empty() {
            return Err(ServiceError::InvalidInput(
                "fixed targets are not supported; ports are discovered by agentd at claim".into(),
            ));
        }
        // 许可携带的端口上限：缺省 / 超本地安全上限时回落本地 `max_targets_per_task`；
        // 0 是非法值（拒绝而不是静默夹）。
        let max_targets = match task.max_targets {
            Some(0) => {
                return Err(ServiceError::InvalidInput(
                    "max_targets must be greater than 0".into(),
                ));
            }
            Some(limit) if limit > self.max_targets => {
                log::warn!(
                    "task {} max_targets {} exceeds local safety cap {}; clamped",
                    probe_id,
                    limit,
                    self.max_targets
                );
                self.max_targets
            }
            Some(limit) => limit,
            None => self.max_targets,
        };
        let probe_token = task.probe_token.trim();
        if probe_token.is_empty() {
            return Err(ServiceError::InvalidInput("probe_token is required".into()));
        }
        if task.expires_at <= now {
            return Err(ServiceError::Expired);
        }
        let max_expiry = now + ChronoDuration::seconds(self.max_ttl_secs as i64);
        let expires_at = if task.expires_at > max_expiry {
            log::warn!(
                "task {} expires_at {} exceeds max TTL; clamped to {}",
                probe_id,
                task.expires_at,
                max_expiry
            );
            max_expiry
        } else {
            task.expires_at
        };

        // 幂等：同一 probe_id 已入账（重复拉取）→ 不覆盖，也不重复占配额/限流。
        if self
            .store
            .get(&probe_id)
            .await
            .map_err(storage_error)?
            .is_some()
        {
            return Ok(IngestOutcome::AlreadyKnown);
        }

        // 先限流（按租户），再做配额（未完成任务数）与落库。
        {
            let mut rate = self.rate.lock().expect("lock rate");
            if !rate.allow(
                &format!("register:{tenant_id}"),
                self.limits.register_per_tenant_per_minute,
                Duration::from_secs(60),
                Instant::now(),
            ) {
                return Err(ServiceError::RateLimited);
            }
        }
        let counts = self
            .store
            .active_task_counts(&tenant_id, &agent_id, now)
            .await
            .map_err(storage_error)?;
        if self.limits.max_active_tasks_per_tenant > 0
            && counts.tenant >= self.limits.max_active_tasks_per_tenant as u64
        {
            return Err(ServiceError::QuotaExceeded);
        }
        if self.limits.max_active_tasks_per_agent > 0
            && counts.agent >= self.limits.max_active_tasks_per_agent as u64
        {
            return Err(ServiceError::QuotaExceeded);
        }

        self.purge(now).await;
        let external_policy = task.external_target_policy.clone().unwrap_or_default();
        if !task.external_addresses.is_empty() {
            self.external_scan.register_task(
                &tenant_id,
                &task.external_addresses,
                &external_policy,
                now,
            );
        }
        let record = TaskRecord {
            probe_id,
            tenant_id,
            env_id,
            agent_id,
            gateway_id,
            mode: task.mode,
            max_targets,
            targets: task.targets,
            token_hash: token_hash(probe_token),
            created_at: now,
            expires_at,
            revoked_at: None,
            status: TaskStatus::Pending,
            result: None,
            external_addresses: task.external_addresses,
            external_target_policy: task.external_target_policy,
        };
        self.store.insert(record).await.map_err(storage_error)?;
        Ok(IngestOutcome::Inserted)
    }

    /// 认领并执行探测。
    ///
    /// 校验顺序：认证对象（tenant/env/agent）→ 撤销/过期 → token → 已完成后幂等返回 →
    /// 限流/并发配额 → 原子切到 probing → 探测 → 落结果。
    ///
    /// 待探测端口只来自 `discovered_ports`（agentd 本次暴露面调查在本机发现的监听端口）：
    /// 先按输入上限（[`MAX_DISCOVERED_PORTS_INPUT`]）截断、去重，再按许可 `max_targets` 截断；
    /// 一个端口都没有则拒绝认领（不兼容许可预置 targets）。
    /// 认领（用已验链的身份对象）：A 方案下带上门关 id（来自中间 CA）。
    #[allow(clippy::too_many_arguments)]
    pub async fn claim_with_identity(
        &self,
        identity: &AgentIdentity,
        probe_id: &str,
        token: &str,
        discovered_ports: &[u16],
        binding: Option<BindingClaim>,
        probe_marker: Option<ProbeMarkerClaim>,
        observed_ip: IpAddr,
        now: DateTime<Utc>,
    ) -> Result<ProbeResult, ServiceError> {
        self.claim_inner(
            &identity.tenant_id,
            &identity.env_id,
            &identity.agent_id,
            identity.gateway_id.as_deref(),
            probe_id,
            token,
            discovered_ports,
            binding,
            probe_marker,
            observed_ip,
            now,
        )
        .await
    }

    /// 认领（旧签名：不带 certificate chain 上的 gateway_id）。
    #[allow(clippy::too_many_arguments)]
    pub async fn claim(
        &self,
        tenant_id: &str,
        env_id: &str,
        agent_id: &str,
        probe_id: &str,
        token: &str,
        discovered_ports: &[u16],
        binding: Option<BindingClaim>,
        observed_ip: IpAddr,
        now: DateTime<Utc>,
    ) -> Result<ProbeResult, ServiceError> {
        self.claim_inner(
            tenant_id,
            env_id,
            agent_id,
            None,
            probe_id,
            token,
            discovered_ports,
            binding,
            None,
            observed_ip,
            now,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn claim_inner(
        &self,
        tenant_id: &str,
        env_id: &str,
        agent_id: &str,
        gateway_id: Option<&str>,
        probe_id: &str,
        token: &str,
        discovered_ports: &[u16],
        binding: Option<BindingClaim>,
        probe_marker: Option<ProbeMarkerClaim>,
        observed_ip: IpAddr,
        now: DateTime<Utc>,
    ) -> Result<ProbeResult, ServiceError> {
        // 限流先于任何存储访问（purge / get）：认证身份已由 handler 从 mTLS 证书解析，
        // 不能因为令牌错 / probe_id 不存在就绕过限流去打数据库。
        let tenant = tenant_id.trim();
        let agent = agent_id.trim();
        let agent_key = limiter_key(tenant, agent);
        {
            let mut rate = self.rate.lock().expect("lock rate");
            if !rate.allow(
                &format!("claim:{tenant}/{agent}"),
                self.limits.claims_per_agent_per_minute,
                Duration::from_secs(60),
                Instant::now(),
            ) {
                return Err(ServiceError::RateLimited);
            }
        }
        self.purge(now).await;
        let record = self
            .store
            .get(probe_id)
            .await
            .map_err(storage_error)?
            .ok_or(ServiceError::NotFound)?;

        if record.env_id != env_id.trim() || record.agent_id != agent_id.trim() {
            return Err(ServiceError::Forbidden);
        }
        let expected_gateway = record.gateway_id.trim();
        let presented_gateway = gateway_id.map(str::trim).filter(|id| !id.is_empty());
        if !expected_gateway.is_empty() && presented_gateway.is_some() {
            // A 方案：许可绑定目标网关 id；认领者证书链上的网关 agent CA 中间证书
            // （中心 CA-G 签发）标着 `wist://gateway/<id>`，必须与许可一致。
            if presented_gateway != Some(expected_gateway) {
                return Err(ServiceError::Forbidden);
            }
        } else if expected_gateway.is_empty() {
            // 旧许可（没有 gateway_id）：
            // - 办公灯塔（`kind=internal`）是单租户，入站 mTLS 已按本栈唯一的 agent CA 验链，
            //   证书里 tenant 恒为网关侧 `tenant-default`，而许可 tenant 是中心客户 ID（customer_id），
            //   两者本来就不同，不能拿它比对；这里只核对 env / agent。
            // - 共享互联网灯塔（`kind=internet`）仍要求一致。
            let tenant_matches = match self.vantage_kind {
                VantageKind::Internal => true,
                VantageKind::Internet => record.tenant_id == tenant_id.trim(),
            };
            if !tenant_matches {
                return Err(ServiceError::Forbidden);
            }
        } else {
            // 许可带 gateway_id、但客户端没带中间 CA（旧 agent 尚未换到带链证书）：
            // - 办公灯塔（单租户）过渡期按本栈 CA 验链即可，放行；
            // - 共享互联网灯塔（多租户）不能仅凭 token 接受无网关归属的证书，拒绝。
            if self.vantage_kind == VantageKind::Internet {
                return Err(ServiceError::Forbidden);
            }
        }
        if record.is_revoked() {
            return Err(ServiceError::Revoked);
        }
        if now > record.expires_at {
            return Err(ServiceError::Expired);
        }
        let presented = token_hash(token);
        if !constant_time_eq(&presented, &record.token_hash) {
            return Err(ServiceError::Forbidden);
        }
        match record.status {
            TaskStatus::Done => {
                return record.result.ok_or(ServiceError::NotFound);
            }
            TaskStatus::Probing => return Err(ServiceError::InProgress),
            TaskStatus::Pending => {}
        }

        // 先算出本次要探测的目标（只来自 agentd 提交的发现端口）。
        // 放在配额/状态切换之前：目标不合法时直接拒，不把任务留在 probing。
        let targets = claim_targets(discovered_ports, record.max_targets)?;
        // 路径绑定验证参数同样在状态切换前校验（非法则不消耗配额/不置 probing）。
        let binding = validate_binding(binding)?;
        let probe_marker = validate_probe_marker(probe_marker)?;

        {
            let mut rate = self.rate.lock().expect("lock rate");
            if !rate.try_acquire_probe(tenant, &agent_key, &self.limits) {
                return Err(ServiceError::QuotaExceeded);
            }
        }

        match self
            .store
            .try_start(probe_id, now)
            .await
            .map_err(storage_error)
        {
            Ok(StartOutcome::Started) => {}
            Ok(StartOutcome::AlreadyDone(result)) => {
                self.release_agent(&agent_key, tenant);
                return Ok(*result);
            }
            Ok(StartOutcome::InProgress) => {
                self.release_agent(&agent_key, tenant);
                return Err(ServiceError::InProgress);
            }
            Ok(StartOutcome::Missing) => {
                self.release_agent(&agent_key, tenant);
                return Err(ServiceError::NotFound);
            }
            Err(err) => {
                self.release_agent(&agent_key, tenant);
                return Err(err);
            }
        }

        let started_at = Utc::now();
        if !record.external_addresses.is_empty() {
            // claim 只读缓存；缺缓存时返回 pending，同时确保后台扫描已启动。
            self.kick_external_scan();
        }
        let external_policy = record.external_target_policy.clone().unwrap_or_default();
        let external_fut = async {
            if record.external_addresses.is_empty() {
                Vec::new()
            } else {
                let plans = self
                    .external_scan
                    .external_target_plans_for_task(
                        &record.tenant_id,
                        &record.external_addresses,
                        &external_policy,
                        now,
                    )
                    .await;
                probe_external_targets(
                    plans,
                    self.connect_timeout,
                    self.external_scan.config().concurrency,
                    probe_marker,
                )
                .await
            }
        };
        let binding_fut = async {
            match binding.as_ref() {
                Some(claim) => Some(
                    verify_binding(
                        observed_ip,
                        &record.probe_id,
                        claim.port,
                        &claim.nonce,
                        self.connect_timeout,
                    )
                    .await,
                ),
                None => None,
            }
        };
        let (binding_result, results, external_targets) = tokio::join!(
            binding_fut,
            probe_targets(observed_ip, &targets, self.connect_timeout),
            external_fut
        );
        let finished_at = Utc::now();
        let mut result = build_result(
            probe_id,
            &record.tenant_id,
            &record.env_id,
            &record.agent_id,
            &self.vantage_id,
            self.vantage_kind,
            record.mode,
            observed_ip,
            results,
            started_at,
            finished_at,
        );
        result.binding = binding_result;
        result.external_targets = external_targets;

        let complete_result = self.store.complete(probe_id, &result, finished_at).await;
        self.release_agent(&agent_key, tenant);
        complete_result.map_err(storage_error)?;
        Ok(result)
    }

    fn release_agent(&self, agent_key: &str, tenant: &str) {
        let mut rate = self.rate.lock().expect("lock rate");
        rate.release_probe(tenant, agent_key);
    }

    /// 最近的任务记录（只读控制台用）：先按保留期清理，再按创建时间降序返回最多 `limit` 条。
    pub async fn recent_records(
        &self,
        limit: usize,
        now: DateTime<Utc>,
    ) -> Result<Vec<TaskRecord>, ServiceError> {
        self.purge(now).await;
        let limit = limit.clamp(1, 200);
        self.store.list_recent(limit).await.map_err(storage_error)
    }

    async fn purge(&self, now: DateTime<Utc>) {
        let keep_before = now - ChronoDuration::seconds(self.retention_after_expiry_secs as i64);
        if let Err(err) = self.store.purge(keep_before).await {
            log::warn!("task purge failed: {err}");
        }
    }
}

fn storage_error(err: anyhow::Error) -> ServiceError {
    log::error!("task store error: {err:#}");
    ServiceError::Storage(err.to_string())
}

fn token_hash(token: &str) -> [u8; 32] {
    let digest = Sha256::digest(token.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, LimitsConfig, StorageConfig};
    use crate::model::{
        BindingOutcome, ExternalPortSource, ExternalScanState, ExternalTargetPolicy, Family,
        ProbeMode, ProbeTarget, Protocol, TargetOutcome,
    };
    use crate::probe::binding_mac;
    use crate::store::MemoryStore;
    use std::net::Ipv4Addr;
    use std::sync::Arc;

    fn config() -> Config {
        Config::parse(
            r#"
[server]
listen_addr = "127.0.0.1:19500"

[vantage]
id = "vantage-test-1"
"#,
        )
        .expect("config")
    }

    fn service() -> Service {
        Service::new(&config(), Arc::new(MemoryStore::new()))
    }

    fn pulled(probe_id: &str, token: &str, now: DateTime<Utc>) -> PulledTask {
        PulledTask {
            probe_id: probe_id.into(),
            lighthouse_id: "vantage-test-1".into(),
            vantage_id: "vantage-test-1".into(),
            kind: VantageKind::Internet,
            tenant_id: "tenant-a".into(),
            env_id: "env-dev".into(),
            agent_id: "agent-1".into(),
            gateway_id: String::new(),
            mode: ProbeMode::ExistingListener,
            max_targets: None,
            targets: vec![],
            probe_token: token.into(),
            created_at: Some(now),
            expires_at: now + ChronoDuration::seconds(60),
            external_addresses: Vec::new(),
            external_target_policy: None,
        }
    }

    #[tokio::test]
    async fn ingest_claim_is_idempotent_and_checks_identity() {
        let svc = service();
        let now = Utc::now();
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                drop(stream);
            }
        });

        let task = pulled("prb_a", "plt_a", now);
        assert_eq!(
            svc.ingest_center_task(task.clone(), now).await,
            Ok(IngestOutcome::Inserted)
        );
        // 重复拉取幂等。
        assert_eq!(
            svc.ingest_center_task(task, now).await,
            Ok(IngestOutcome::AlreadyKnown)
        );

        assert_eq!(
            svc.claim(
                "tenant-b",
                "env-dev",
                "agent-1",
                "prb_a",
                "plt_a",
                &[port],
                None,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                now,
            )
            .await,
            Err(ServiceError::Forbidden)
        );
        assert_eq!(
            svc.claim(
                "tenant-a",
                "env-dev",
                "agent-other",
                "prb_a",
                "plt_a",
                &[port],
                None,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                now,
            )
            .await,
            Err(ServiceError::Forbidden)
        );
        assert_eq!(
            svc.claim(
                "tenant-a",
                "env-dev",
                "agent-1",
                "prb_a",
                "plt_wrong",
                &[port],
                None,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                now,
            )
            .await,
            Err(ServiceError::Forbidden)
        );

        let first = svc
            .claim(
                "tenant-a",
                "env-dev",
                "agent-1",
                "prb_a",
                "plt_a",
                &[port],
                None,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                now,
            )
            .await
            .expect("claim");
        assert_eq!(first.targets[0].outcome, TargetOutcome::Reachable);
        assert_eq!(first.observed_source_ip, "127.0.0.1");
        assert_eq!(first.vantage_id, "vantage-test-1");
        assert_eq!(first.vantage_kind, VantageKind::Internet);

        let second = svc
            .claim(
                "tenant-a",
                "env-dev",
                "agent-1",
                "prb_a",
                "plt_a",
                &[port],
                None,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                now,
            )
            .await
            .expect("idempotent claim");
        assert_eq!(second, first);
    }

    /// 办公灯塔（单租户）：许可里的 `tenant_id` 是中心客户 ID，而 agent 证书 URI SAN 的
    /// tenant 段是网关侧的 `tenant-default`（固定值）——认领不能因为两者不同而 403；
    /// 仍要核对 env / agent（以及 token），结果里的 tenant_id 保留中心的客户 ID。
    #[tokio::test]
    async fn internal_lighthouse_accepts_customer_tenant_task_claimed_by_gateway_tenant() {
        let cfg = Config::parse(
            r#"
[server]
listen_addr = "127.0.0.1:19500"

[vantage]
id = "internal-test-1"
kind = "internal"
"#,
        )
        .expect("config");
        let svc = Service::new(&cfg, Arc::new(MemoryStore::new()));
        let now = Utc::now();
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                drop(stream);
            }
        });

        let mut task = pulled("prb_internal", "plt_internal", now);
        task.lighthouse_id = "internal-test-1".into();
        task.vantage_id = "internal-test-1".into();
        task.kind = VantageKind::Internal;
        task.tenant_id = "1000000000000000001".into();
        svc.ingest_center_task(task, now).await.expect("ingest");

        // 网关侧证书身份租户恒为 tenant-default，与许可里的客户 ID 不同。
        assert_eq!(
            svc.claim(
                "tenant-default",
                "env-dev",
                "agent-other",
                "prb_internal",
                "plt_internal",
                &[port],
                None,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                now,
            )
            .await,
            Err(ServiceError::Forbidden)
        );
        assert_eq!(
            svc.claim(
                "tenant-default",
                "env-other",
                "agent-1",
                "prb_internal",
                "plt_internal",
                &[port],
                None,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                now,
            )
            .await,
            Err(ServiceError::Forbidden)
        );

        let result = svc
            .claim(
                "tenant-default",
                "env-dev",
                "agent-1",
                "prb_internal",
                "plt_internal",
                &[port],
                None,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                now,
            )
            .await
            .expect("claim");
        assert_eq!(result.tenant_id, "1000000000000000001");
        assert_eq!(result.vantage_kind, VantageKind::Internal);
        assert_eq!(result.targets[0].outcome, TargetOutcome::Reachable);
    }

    /// A 方案：许可带 `gateway_id` 时，认领者必须出示带该网关中间 CA 的证书链
    /// （`identity.gateway_id` 一致），否则 403；错 gateway / 无中间证书都被拒。
    #[tokio::test]
    async fn gateway_bound_task_requires_matching_chain_gateway_id() {
        let svc = service();
        let now = Utc::now();
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                drop(stream);
            }
        });
        let mut task = pulled("prb_gw", "plt_gw", now);
        task.gateway_id = "gw-001".into();
        svc.ingest_center_task(task, now).await.expect("ingest");

        let identity_with = |gateway_id: Option<&str>| {
            AgentIdentity::new("tenant-default", "env-dev", "agent-1")
                .with_gateway_id(gateway_id.map(str::to_string))
        };
        assert_eq!(
            svc.claim_with_identity(
                &identity_with(None),
                "prb_gw",
                "plt_gw",
                &[port],
                None,
                None,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                now,
            )
            .await,
            Err(ServiceError::Forbidden)
        );
        assert_eq!(
            svc.claim_with_identity(
                &identity_with(Some("gw-002")),
                "prb_gw",
                "plt_gw",
                &[port],
                None,
                None,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                now,
            )
            .await,
            Err(ServiceError::Forbidden)
        );
        let result = svc
            .claim_with_identity(
                &identity_with(Some("gw-001")),
                "prb_gw",
                "plt_gw",
                &[port],
                None,
                None,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                now,
            )
            .await
            .expect("claim");
        assert_eq!(result.targets[0].outcome, TargetOutcome::Reachable);
    }

    #[tokio::test]
    async fn expired_and_revoked_tasks_are_rejected() {
        let svc = service();
        let now = Utc::now();
        let mut past = pulled("prb_expired", "plt_e", now);
        past.expires_at = now - ChronoDuration::seconds(1);
        assert_eq!(
            svc.ingest_center_task(past, now).await,
            Err(ServiceError::Expired)
        );

        svc.ingest_center_task(pulled("prb_b", "plt_b", now), now)
            .await
            .expect("ingest");
        let later = now + ChronoDuration::seconds(61);
        assert_eq!(
            svc.claim(
                "tenant-a",
                "env-dev",
                "agent-1",
                "prb_b",
                "plt_b",
                &[443],
                None,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                later,
            )
            .await,
            Err(ServiceError::Expired)
        );

        svc.ingest_center_task(pulled("prb_c", "plt_c", now), now)
            .await
            .expect("ingest");
        svc.store
            .revoke("tenant-a", "prb_c", now)
            .await
            .expect("revoke in store");
        assert_eq!(
            svc.claim(
                "tenant-a",
                "env-dev",
                "agent-1",
                "prb_c",
                "plt_c",
                &[443],
                None,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                now,
            )
            .await,
            Err(ServiceError::Revoked)
        );
    }

    #[tokio::test]
    async fn ingest_validates_scope_and_targets() {
        let svc = service();
        let now = Utc::now();

        // 固定端口模式已删除：任何带预置 targets 的许可都被拒绝（不再兼容）。
        let mut fixed = pulled("prb_1", "plt_1", now);
        fixed.mode = ProbeMode::TestListener;
        fixed.targets = vec![ProbeTarget {
            proto: Protocol::Tcp,
            family: Family::V4,
            port: 443,
        }];
        assert!(matches!(
            svc.ingest_center_task(fixed, now).await,
            Err(ServiceError::InvalidInput(_))
        ));
        // 空 targets（发现模式）才接受。
        let discovered = pulled("prb_discovered", "plt_d", now);
        assert_eq!(
            svc.ingest_center_task(discovered, now).await,
            Ok(IngestOutcome::Inserted)
        );
        // 许可 max_targets == 0 非法。
        let mut zero_cap = pulled("prb_zero_cap", "plt_zero_cap", now);
        zero_cap.max_targets = Some(0);
        assert!(matches!(
            svc.ingest_center_task(zero_cap, now).await,
            Err(ServiceError::InvalidInput(_))
        ));
        let mut wrong_lighthouse = pulled("prb_3", "plt_3", now);
        wrong_lighthouse.lighthouse_id = "other".into();
        assert!(matches!(
            svc.ingest_center_task(wrong_lighthouse, now).await,
            Err(ServiceError::InvalidInput(_))
        ));
        let mut wrong_kind = pulled("prb_4", "plt_4", now);
        wrong_kind.kind = VantageKind::Internal;
        assert!(matches!(
            svc.ingest_center_task(wrong_kind, now).await,
            Err(ServiceError::InvalidInput(_))
        ));
        let mut wrong_vantage = pulled("prb_4b", "plt_4b", now);
        wrong_vantage.vantage_id = "vantage-other".into();
        assert!(matches!(
            svc.ingest_center_task(wrong_vantage, now).await,
            Err(ServiceError::InvalidInput(_))
        ));
        let mut no_token = pulled("prb_5", " ", now);
        no_token.probe_token = " ".into();
        assert!(matches!(
            svc.ingest_center_task(no_token, now).await,
            Err(ServiceError::InvalidInput(_))
        ));
    }

    #[tokio::test]
    async fn per_tenant_ingest_rate_limit_and_agent_task_quota() {
        let mut cfg = config();
        cfg.limits = LimitsConfig {
            register_per_tenant_per_minute: 2,
            max_active_tasks_per_tenant: 100,
            max_active_tasks_per_agent: 100,
            ..LimitsConfig::default()
        };
        let svc = Service::new(&cfg, Arc::new(MemoryStore::new()));
        let now = Utc::now();

        svc.ingest_center_task(pulled("prb_r1", "plt_1", now), now)
            .await
            .expect("first");
        svc.ingest_center_task(pulled("prb_r2", "plt_2", now), now)
            .await
            .expect("second");
        assert_eq!(
            svc.ingest_center_task(pulled("prb_r3", "plt_3", now), now)
                .await,
            Err(ServiceError::RateLimited)
        );
        // 另一个租户不受影响。
        let mut other = pulled("prb_r4", "plt_4", now);
        other.tenant_id = "tenant-b".into();
        assert!(svc.ingest_center_task(other, now).await.is_ok());

        let mut quota_cfg = config();
        quota_cfg.limits = LimitsConfig {
            register_per_tenant_per_minute: 0,
            max_active_tasks_per_tenant: 100,
            max_active_tasks_per_agent: 2,
            ..LimitsConfig::default()
        };
        quota_cfg.storage = StorageConfig::default();
        let quota_svc = Service::new(&quota_cfg, Arc::new(MemoryStore::new()));
        quota_svc
            .ingest_center_task(pulled("prb_q1", "plt_1", now), now)
            .await
            .expect("first");
        quota_svc
            .ingest_center_task(pulled("prb_q2", "plt_2", now), now)
            .await
            .expect("second");
        assert_eq!(
            quota_svc
                .ingest_center_task(pulled("prb_q3", "plt_3", now), now)
                .await,
            Err(ServiceError::QuotaExceeded)
        );
        let mut other_agent = pulled("prb_q4", "plt_4", now);
        other_agent.agent_id = "agent-2".into();
        assert!(quota_svc.ingest_center_task(other_agent, now).await.is_ok());
    }

    #[tokio::test]
    async fn ingest_clamps_expiry_to_max_ttl() {
        let svc = service();
        let now = Utc::now();
        let mut task = pulled("prb_long", "plt_long", now);
        task.expires_at = now + ChronoDuration::seconds(10_000);
        svc.ingest_center_task(task, now).await.expect("ingest");
        // 上限是 900s（max_task_ttl_secs）：在 now+1000s 已过期。
        assert_eq!(
            svc.claim(
                "tenant-a",
                "env-dev",
                "agent-1",
                "prb_long",
                "plt_long",
                &[1],
                None,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                now + ChronoDuration::seconds(1_000),
            )
            .await,
            Err(ServiceError::Expired)
        );
    }

    #[tokio::test]
    async fn recent_records_are_newest_first_and_limited() {
        let svc = service();
        let now = Utc::now();
        svc.ingest_center_task(pulled("prb_old", "plt_1", now), now)
            .await
            .expect("old");
        let later = now + ChronoDuration::seconds(1);
        svc.ingest_center_task(pulled("prb_new", "plt_2", now), later)
            .await
            .expect("new");
        let records = svc
            .recent_records(10, later + ChronoDuration::seconds(1))
            .await
            .expect("records");
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].probe_id, "prb_new");
        assert_eq!(records[1].probe_id, "prb_old");
        let limited = svc
            .recent_records(1, later + ChronoDuration::seconds(1))
            .await
            .expect("limited");
        assert_eq!(limited.len(), 1);
        assert_eq!(limited[0].probe_id, "prb_new");
    }

    #[tokio::test]
    async fn per_agent_claim_rate_limit() {
        let mut cfg = config();
        cfg.limits = LimitsConfig {
            claims_per_agent_per_minute: 2,
            ..LimitsConfig::default()
        };
        let svc = Service::new(&cfg, Arc::new(MemoryStore::new()));
        let now = Utc::now();
        let closed = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = closed.local_addr().unwrap().port();
        drop(closed);

        for i in 0..3 {
            let probe_id = format!("prb_{i}");
            let token = format!("plt_{i}");
            svc.ingest_center_task(pulled(&probe_id, &token, now), now)
                .await
                .expect("ingest");
            let result = svc
                .claim(
                    "tenant-a",
                    "env-dev",
                    "agent-1",
                    &probe_id,
                    &token,
                    &[port],
                    None,
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    now,
                )
                .await;
            if i < 2 {
                assert!(result.is_ok(), "claim {i}: {result:?}");
            } else {
                assert_eq!(result, Err(ServiceError::RateLimited));
            }
        }
    }

    /// 许可 `targets` 为空 = 由暴露面调查发现的端口：认领时提交发现端口，灯塔只探测它们。
    #[tokio::test]
    async fn discovered_ports_claim_probes_agent_reported_listeners() {
        let svc = service();
        let now = Utc::now();
        let open = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let open_port = open.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((stream, _)) = open.accept().await {
                drop(stream);
            }
        });
        let closed = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let closed_port = closed.local_addr().unwrap().port();
        drop(closed);

        let permit = pulled("prb_disc", "plt_disc", now);
        svc.ingest_center_task(permit, now)
            .await
            .expect("ingest discovered permit");

        // 没发现任何端口：拒绝，不进入 probing。
        assert!(matches!(
            svc.claim(
                "tenant-a",
                "env-dev",
                "agent-1",
                "prb_disc",
                "plt_disc",
                &[],
                None,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                now,
            )
            .await,
            Err(ServiceError::InvalidInput(_))
        ));

        // 发现到的端口被探测（去重）：open 可达、closed refused。
        let result = svc
            .claim(
                "tenant-a",
                "env-dev",
                "agent-1",
                "prb_disc",
                "plt_disc",
                &[open_port, open_port, closed_port],
                None,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                now,
            )
            .await
            .expect("claim discovered");
        assert_eq!(result.targets.len(), 2, "{result:?}");
        assert_eq!(result.targets[0].port, open_port);
        assert_eq!(result.targets[0].outcome, TargetOutcome::Reachable);
        assert_eq!(result.targets[1].port, closed_port);
        assert_eq!(result.targets[1].outcome, TargetOutcome::Refused);

        // 许可携带 max_targets：发现端口超限时按许可上限截断。
        let mut capped = pulled("prb_cap", "plt_cap", now);
        capped.max_targets = Some(1);
        svc.ingest_center_task(capped, now)
            .await
            .expect("ingest capped permit");
        let capped_result = svc
            .claim(
                "tenant-a",
                "env-dev",
                "agent-1",
                "prb_cap",
                "plt_cap",
                &[open_port, closed_port],
                None,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                now,
            )
            .await
            .expect("claim capped");
        assert_eq!(capped_result.targets.len(), 1, "{capped_result:?}");
        assert_eq!(capped_result.targets[0].port, open_port);
    }

    #[test]
    fn claim_targets_bounds_input_and_dedupes() {
        // 256 个端口在输入上限内，不被截断。
        let ports: Vec<u16> = (0u16..256).map(|i| 2000 + i).collect();
        let targets = claim_targets(&ports, 256).unwrap();
        assert_eq!(targets.len(), 256);
        assert_eq!(targets[255].port, 2255);

        // 超过输入上限 256：只取前 256 个端口。
        let ports: Vec<u16> = (0u16..300).map(|i| 1000 + i).collect();
        let targets = claim_targets(&ports, 300).unwrap();
        assert_eq!(targets.len(), 256);
        assert_eq!(targets[0].port, 1000);
        assert_eq!(targets[255].port, 1255);

        // 跳过 0 并去重。
        let targets = claim_targets(&[0, 443, 443, 80], 10).unwrap();
        let ports: Vec<u16> = targets.iter().map(|target| target.port).collect();
        assert_eq!(ports, vec![443, 80]);

        // 全 0 等价于没有可测端口。
        assert!(matches!(
            claim_targets(&[0, 0], 10),
            Err(ServiceError::InvalidInput(_))
        ));
    }

    async fn spawn_binding_responder(nonce: &str, correct: bool) -> u16 {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind binding responder");
        let port = listener.local_addr().unwrap().port();
        let nonce = nonce.to_string();
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 256];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let challenge = String::from_utf8_lossy(&buf[..n]).trim().to_string();
                let reply = if correct {
                    format!("OK {}\n", binding_mac(&nonce, &challenge))
                } else {
                    "NOPE\n".to_string()
                };
                let _ = stream.write_all(reply.as_bytes()).await;
            }
        });
        port
    }

    #[tokio::test]
    async fn binding_check_verifies_path_and_reports_outcomes() {
        let svc = service();
        let now = Utc::now();
        let closed = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let closed_port = closed.local_addr().unwrap().port();
        drop(closed);
        let nonce = "0123456789abcdef0123456789abcdef".to_string();

        // 挑战应答成功 -> verified。
        let ok_port = spawn_binding_responder(&nonce, true).await;
        svc.ingest_center_task(pulled("prb_bind_ok", "plt_bind_ok", now), now)
            .await
            .expect("ingest");
        let verified = svc
            .claim(
                "tenant-a",
                "env-dev",
                "agent-1",
                "prb_bind_ok",
                "plt_bind_ok",
                &[closed_port],
                Some(BindingClaim {
                    port: ok_port,
                    nonce: nonce.clone(),
                }),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                now,
            )
            .await
            .expect("claim verified");
        let binding = verified.binding.expect("binding result");
        assert_eq!(binding.outcome, BindingOutcome::Verified);
        assert_eq!(binding.port, ok_port);

        // 连上但答复不是正确 MAC -> unauthenticated。
        let bad_port = spawn_binding_responder(&nonce, false).await;
        svc.ingest_center_task(pulled("prb_bind_bad", "plt_bind_bad", now), now)
            .await
            .expect("ingest");
        let bad = svc
            .claim(
                "tenant-a",
                "env-dev",
                "agent-1",
                "prb_bind_bad",
                "plt_bind_bad",
                &[closed_port],
                Some(BindingClaim {
                    port: bad_port,
                    nonce: nonce.clone(),
                }),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                now,
            )
            .await
            .expect("claim bad");
        assert_eq!(
            bad.binding.expect("binding").outcome,
            BindingOutcome::Unauthenticated
        );

        // 验证端口没人监听 -> unreachable/timeout，但不影响探测本身。
        svc.ingest_center_task(pulled("prb_bind_closed", "plt_bind_closed", now), now)
            .await
            .expect("ingest");
        let closed_result = svc
            .claim(
                "tenant-a",
                "env-dev",
                "agent-1",
                "prb_bind_closed",
                "plt_bind_closed",
                &[closed_port],
                Some(BindingClaim {
                    port: closed_port,
                    nonce,
                }),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                now,
            )
            .await
            .expect("claim closed");
        assert!(matches!(
            closed_result.binding.expect("binding").outcome,
            BindingOutcome::Unreachable | BindingOutcome::Timeout
        ));

        // 非法 binding 在状态切换前拒绝，任务仍可正常认领。
        svc.ingest_center_task(pulled("prb_bind_invalid", "plt_bind_invalid", now), now)
            .await
            .expect("ingest");
        assert!(matches!(
            svc.claim(
                "tenant-a",
                "env-dev",
                "agent-1",
                "prb_bind_invalid",
                "plt_bind_invalid",
                &[closed_port],
                Some(BindingClaim {
                    port: 0,
                    nonce: "0123456789abcdef".into(),
                }),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                now,
            )
            .await,
            Err(ServiceError::InvalidInput(_))
        ));
        let retry = svc
            .claim(
                "tenant-a",
                "env-dev",
                "agent-1",
                "prb_bind_invalid",
                "plt_bind_invalid",
                &[closed_port],
                None,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                now,
            )
            .await
            .expect("claim after invalid binding");
        assert!(retry.binding.is_none());
    }

    /// P2：认领探测结果带外部地址扫描信息（scan_fresh → cache），hints 模式只给 atlas_hint；
    #[tokio::test]
    async fn claim_probe_marker_is_applied_per_target_and_reported() {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0))
            .await
            .unwrap();
        let open_port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                drop(stream);
            }
        });
        let cfg = Config::parse(&format!(
            r#"
[server]
listen_addr = "127.0.0.1:19500"

[vantage]
id = "vantage-test-1"

[external_scan]
ports = [{open_port}]
connect_timeout_ms = 200
"#
        ))
        .expect("config");
        let svc = Service::new(&cfg, Arc::new(MemoryStore::new()));
        let now = Utc::now();
        let mut task = pulled("prb_marker", "plt_marker", now);
        task.external_addresses = vec![
            serde_json::from_value(serde_json::json!({
                "ip": "127.0.0.1",
                "family": "v4",
                "kind": "eip",
                "sharing": "dedicated",
                "port_hints": [open_port]
            }))
            .unwrap(),
            serde_json::from_value(serde_json::json!({
                "ip": "127.0.0.2",
                "family": "v4",
                "kind": "eip",
                "sharing": "dedicated",
                "port_hints": [open_port]
            }))
            .unwrap(),
        ];
        let policy = ExternalTargetPolicy {
            port_scan_enabled: false,
            ..ExternalTargetPolicy::default()
        };
        task.external_target_policy = Some(policy);
        svc.ingest_center_task(task, now).await.expect("ingest");
        let identity = AgentIdentity::new("tenant-a", "env-dev", "agent-1");
        let first = svc
            .claim_with_identity(
                &identity,
                "prb_marker",
                "plt_marker",
                &[open_port],
                None,
                Some(ProbeMarkerClaim {
                    ttl_base: 200,
                    tos_base: 5,
                }),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                now,
            )
            .await
            .expect("claim with marker");
        assert_eq!(first.external_targets.len(), 2);
        let first_result = &first.external_targets[0].results[0];
        let second_result = &first.external_targets[1].results[0];
        let first_marker = first_result.probe_marker.expect("first marker");
        let second_marker = second_result.probe_marker.expect("second marker");
        assert_eq!(first_marker.ttl, 200);
        assert_eq!(second_marker.ttl, 200);
        assert_ne!(first_marker.tos, second_marker.tos, "逐目标 DSCP 不同");
        assert!(first_result.source_ip.is_some(), "返回本地源 IP");
        assert!(first_result.source_port.is_some(), "返回本地源端口");

        // ttl_base=0 在状态切换前拒绝。
        let mut bad_task = pulled("prb_bad_marker", "plt_bad", now);
        bad_task.external_addresses = vec![
            serde_json::from_value(serde_json::json!({
                "ip": "127.0.0.1", "family": "v4", "kind": "eip", "sharing": "dedicated"
            }))
            .unwrap(),
        ];
        bad_task.external_target_policy = Some(ExternalTargetPolicy::default());
        svc.ingest_center_task(bad_task, now)
            .await
            .expect("ingest bad");
        let err = svc
            .claim_with_identity(
                &identity,
                "prb_bad_marker",
                "plt_bad",
                &[open_port],
                None,
                Some(ProbeMarkerClaim {
                    ttl_base: 0,
                    tos_base: 1,
                }),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                now,
            )
            .await
            .expect_err("ttl_base 0 rejected");
        assert!(matches!(err, ServiceError::InvalidInput(_)));
    }

    /// 旧任务（无外部地址）结果不出现 external_targets。
    #[tokio::test]
    async fn claim_includes_external_targets_scans_cache_and_hints() {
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

        let cfg = Config::parse(&format!(
            r#"
[server]
listen_addr = "127.0.0.1:19500"

[vantage]
id = "vantage-test-1"

[external_scan]
ports = [{open_port}, {closed_port}]
connect_timeout_ms = 200
"#
        ))
        .expect("config");
        let svc = Service::new(&cfg, Arc::new(MemoryStore::new()));
        let now = Utc::now();
        let observed = IpAddr::V4(Ipv4Addr::LOCALHOST);

        let mut task = pulled("prb_ext", "plt_ext", now);
        task.external_addresses = vec![
            serde_json::from_value(serde_json::json!({
                "ip": "127.0.0.1",
                "family": "v4",
                "kind": "eip",
                "sharing": "dedicated"
            }))
            .expect("external address"),
        ];
        task.external_target_policy = Some(ExternalTargetPolicy::default());
        svc.ingest_center_task(task, now).await.expect("ingest");
        // 后台扫描由周期同步/定时任务完成；claim 本身不再冷扫描。
        assert_eq!(svc.run_external_scan_tick().await, 1);

        let first = svc
            .claim(
                "tenant-a",
                "env-dev",
                "agent-1",
                "prb_ext",
                "plt_ext",
                &[open_port],
                None,
                observed,
                now,
            )
            .await
            .expect("claim");
        assert_eq!(first.external_targets.len(), 1);
        let ext = &first.external_targets[0];
        assert_eq!(ext.ip, "127.0.0.1");
        assert_eq!(ext.port_source, ExternalPortSource::ScanCache);
        let scan = ext.scan.as_ref().expect("scan");
        assert_eq!(scan.state, ExternalScanState::CacheHit);
        assert_eq!(scan.open_ports_count, 1);
        assert_eq!(ext.results.len(), 1, "P3 对开放端口逐目标探测");
        assert_eq!(ext.results[0].port, open_port);
        assert_eq!(ext.results[0].outcome, TargetOutcome::Reachable);
        assert!(ext.results[0].started_at <= ext.results[0].finished_at);
        let serialized = serde_json::to_value(&first).expect("json");
        assert_eq!(
            serialized["external_targets"][0]["port_source"],
            "scan_cache"
        );
        assert_eq!(
            serialized["external_targets"][0]["results"][0]["port"],
            open_port
        );
        assert_eq!(
            serialized["external_targets"][0]["results"][0]["outcome"],
            "reachable"
        );

        // 重复认领幂等：返回同一份外部结果。
        let again = svc
            .claim(
                "tenant-a",
                "env-dev",
                "agent-1",
                "prb_ext",
                "plt_ext",
                &[open_port],
                None,
                observed,
                now,
            )
            .await
            .expect("idempotent claim");
        assert_eq!(again.external_targets, first.external_targets);

        // 新建第二个任务验证缓存命中（cache_hit / scan_cache）。
        let mut second_task = pulled("prb_ext_cache", "plt_ext_cache", now);
        second_task.external_addresses = vec![
            serde_json::from_value(serde_json::json!({
                "ip": "127.0.0.1",
                "family": "v4",
                "kind": "eip",
                "sharing": "dedicated"
            }))
            .expect("external address"),
        ];
        second_task.external_target_policy = Some(ExternalTargetPolicy::default());
        svc.ingest_center_task(second_task, now)
            .await
            .expect("ingest second");
        let cached = svc
            .claim(
                "tenant-a",
                "env-dev",
                "agent-1",
                "prb_ext_cache",
                "plt_ext_cache",
                &[open_port],
                None,
                observed,
                now,
            )
            .await
            .expect("claim cache");
        assert_eq!(
            cached.external_targets[0].port_source,
            ExternalPortSource::ScanCache
        );
        let scan = cached.external_targets[0].scan.as_ref().expect("scan");
        assert_eq!(scan.state, ExternalScanState::CacheHit);
        assert_eq!(scan.open_ports_count, 1);
        assert_eq!(cached.external_targets[0].results.len(), 1);
        assert_eq!(
            cached.external_targets[0].results[0].outcome,
            TargetOutcome::Reachable
        );

        // hints 模式（port_scan_enabled=false）：atlas_hint 且省略 scan。
        let mut hints_task = pulled("prb_hints", "plt_hints", now);
        hints_task.external_addresses = vec![
            serde_json::from_value(serde_json::json!({
                "ip": "203.0.113.10",
                "kind": "eip",
                "sharing": "dedicated",
                "port_hints": [443, 80]
            }))
            .expect("external address"),
        ];
        hints_task.external_target_policy = Some(ExternalTargetPolicy {
            port_scan_enabled: false,
            ..ExternalTargetPolicy::default()
        });
        svc.ingest_center_task(hints_task, now)
            .await
            .expect("ingest hints");
        let hints = svc
            .claim(
                "tenant-a",
                "env-dev",
                "agent-1",
                "prb_hints",
                "plt_hints",
                &[open_port],
                None,
                observed,
                now,
            )
            .await
            .expect("claim hints");
        assert_eq!(hints.external_targets.len(), 1);
        assert_eq!(
            hints.external_targets[0].port_source,
            ExternalPortSource::AtlasHint
        );
        assert!(hints.external_targets[0].scan.is_none());
        assert_eq!(hints.external_targets[0].results.len(), 2);
        let hint_ports: Vec<u16> = hints.external_targets[0]
            .results
            .iter()
            .map(|result| result.port)
            .collect();
        assert_eq!(hint_ports, vec![80, 443], "hint 端口按升序探测");
        for result in &hints.external_targets[0].results {
            assert!(result.started_at <= result.finished_at);
        }

        // 旧任务（无外部地址）：结果不包含 external_targets。
        svc.ingest_center_task(pulled("prb_old", "plt_old", now), now)
            .await
            .expect("ingest old");
        let old = svc
            .claim(
                "tenant-a",
                "env-dev",
                "agent-1",
                "prb_old",
                "plt_old",
                &[open_port],
                None,
                observed,
                now,
            )
            .await
            .expect("claim old");
        assert!(old.external_targets.is_empty());
        let serialized = serde_json::to_value(&old).expect("json");
        assert!(
            serialized.get("external_targets").is_none(),
            "无外部目标时省略字段（旧 agentd 兼容）：{serialized}"
        );
    }

    /// P3：外部目标探测受 `max_external_targets` 预算截断，且截断显式标记在 `scan.truncated`。
    #[tokio::test]
    async fn claim_external_probe_respects_budget_and_marks_truncated() {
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

        let cfg = Config::parse(&format!(
            r#"
[server]
listen_addr = "127.0.0.1:19501"

[vantage]
id = "vantage-test-1"

[external_scan]
ports = [{port_a}, {port_b}]
connect_timeout_ms = 200
"#
        ))
        .expect("config");
        let svc = Service::new(&cfg, Arc::new(MemoryStore::new()));
        let now = Utc::now();
        let observed = IpAddr::V4(Ipv4Addr::LOCALHOST);

        let mut task = pulled("prb_ext_budget", "plt_ext_budget", now);
        task.external_addresses = vec![
            serde_json::from_value(serde_json::json!({
                "ip": "127.0.0.1",
                "kind": "eip",
                "sharing": "dedicated"
            }))
            .expect("external address"),
        ];
        task.external_target_policy = Some(ExternalTargetPolicy {
            max_external_targets: 1,
            ..ExternalTargetPolicy::default()
        });
        svc.ingest_center_task(task, now).await.expect("ingest");
        assert_eq!(svc.run_external_scan_tick().await, 1);

        let result = svc
            .claim(
                "tenant-a",
                "env-dev",
                "agent-1",
                "prb_ext_budget",
                "plt_ext_budget",
                &[port_a],
                None,
                observed,
                now,
            )
            .await
            .expect("claim");
        assert_eq!(result.external_targets.len(), 1);
        let ext = &result.external_targets[0];
        let scan = ext.scan.as_ref().expect("scan");
        assert_eq!(scan.open_ports_count, 1);
        assert!(scan.truncated, "预算截断必须显式标记");
        assert_eq!(ext.results.len(), 1, "只探测预算内的 1 个端口");
        assert_eq!(ext.results[0].port, port_a.min(port_b));
        assert_eq!(ext.results[0].outcome, TargetOutcome::Reachable);
    }
}
