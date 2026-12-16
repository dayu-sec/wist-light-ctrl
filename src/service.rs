//! 任务生命周期（多租户共享）。
//!
//! 逻辑依据：`wist-design/doc/design/center/exposure-reachability-lighthouse.md`
//! - 任务由 center 登记，token 只是短期取件号；范围（目标、模式、租户/环境/agent、有效期）在任务记录里；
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
use crate::model::{ProbeResult, RegisterTaskRequest, RegisterTaskResponse};
use crate::probe::{build_result, probe_targets};
use crate::store::{RevokeOutcome, StartOutcome, TaskRecord, TaskStatus, TaskStore};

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

fn limiter_key(tenant_id: &str, agent_id: &str) -> String {
    format!("{tenant_id}/{agent_id}")
}

pub struct Service {
    store: std::sync::Arc<dyn TaskStore>,
    vantage_id: String,
    connect_timeout: Duration,
    default_ttl_secs: u64,
    max_ttl_secs: u64,
    max_targets: usize,
    retention_after_expiry_secs: u64,
    limits: LimitsConfig,
    rate: Mutex<RateState>,
}

impl Service {
    pub fn new(vantage_id: String, config: &Config, store: std::sync::Arc<dyn TaskStore>) -> Self {
        Self {
            store,
            vantage_id,
            connect_timeout: Duration::from_millis(config.probe.connect_timeout_ms),
            default_ttl_secs: config.probe.default_task_ttl_secs,
            max_ttl_secs: config.probe.max_task_ttl_secs,
            max_targets: config.probe.max_targets_per_task,
            retention_after_expiry_secs: config.storage.retention_after_expiry_secs,
            limits: config.limits.clone(),
            rate: Mutex::new(RateState::default()),
        }
    }

    pub fn store_kind(&self) -> &'static str {
        self.store.kind()
    }

    pub async fn register(
        &self,
        tenant_id: &str,
        request: RegisterTaskRequest,
        now: DateTime<Utc>,
    ) -> Result<RegisterTaskResponse, ServiceError> {
        let tenant_id = tenant_id.trim();
        if tenant_id.is_empty() {
            return Err(ServiceError::InvalidInput("tenant is required".into()));
        }
        let env_id = request.env_id.trim().to_string();
        let agent_id = request.agent_id.trim().to_string();
        if env_id.is_empty() {
            return Err(ServiceError::InvalidInput("env_id is required".into()));
        }
        if agent_id.is_empty() {
            return Err(ServiceError::InvalidInput("agent_id is required".into()));
        }
        if request.targets.is_empty() {
            return Err(ServiceError::InvalidInput(
                "targets must not be empty".into(),
            ));
        }
        if request.targets.len() > self.max_targets {
            return Err(ServiceError::InvalidInput(format!(
                "too many targets (max {})",
                self.max_targets
            )));
        }
        for target in &request.targets {
            if target.port == 0 {
                return Err(ServiceError::InvalidInput(
                    "target port must be in 1..=65535".into(),
                ));
            }
        }
        let ttl_secs = request.ttl_seconds.unwrap_or(self.default_ttl_secs);
        if ttl_secs == 0 || ttl_secs > self.max_ttl_secs {
            return Err(ServiceError::InvalidInput(format!(
                "ttl_seconds must be in 1..={}",
                self.max_ttl_secs
            )));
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
            .active_task_counts(tenant_id, &agent_id, now)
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
        let probe_id = loop {
            let candidate = format!("prb_{}", random_hex(12));
            if self
                .store
                .get(&candidate)
                .await
                .map_err(storage_error)?
                .is_none()
            {
                break candidate;
            }
        };
        let token = format!("plt_{}", random_hex(24));
        let expires_at = now + ChronoDuration::seconds(ttl_secs as i64);
        let record = TaskRecord {
            probe_id: probe_id.clone(),
            tenant_id: tenant_id.to_string(),
            env_id,
            agent_id,
            mode: request.mode,
            targets: request.targets,
            token_hash: token_hash(&token),
            created_at: now,
            expires_at,
            revoked_at: None,
            status: TaskStatus::Pending,
            result: None,
        };
        self.store.insert(record).await.map_err(storage_error)?;
        Ok(RegisterTaskResponse {
            probe_id,
            token,
            expires_at,
        })
    }

    pub async fn revoke(
        &self,
        tenant_id: &str,
        probe_id: &str,
        now: DateTime<Utc>,
    ) -> Result<(), ServiceError> {
        match self
            .store
            .revoke(tenant_id.trim(), probe_id, now)
            .await
            .map_err(storage_error)?
        {
            RevokeOutcome::Revoked => Ok(()),
            RevokeOutcome::NotFound => Err(ServiceError::NotFound),
        }
    }

    /// 认领并执行探测。
    ///
    /// 校验顺序：认证对象（tenant/env/agent）→ 撤销/过期 → token → 已完成后幂等返回 →
    /// 限流/并发配额 → 原子切到 probing → 探测 → 落结果。
    #[allow(clippy::too_many_arguments)]
    pub async fn claim(
        &self,
        tenant_id: &str,
        env_id: &str,
        agent_id: &str,
        probe_id: &str,
        token: &str,
        observed_ip: IpAddr,
        now: DateTime<Utc>,
    ) -> Result<ProbeResult, ServiceError> {
        self.purge(now).await;
        let record = self
            .store
            .get(probe_id)
            .await
            .map_err(storage_error)?
            .ok_or(ServiceError::NotFound)?;

        if record.tenant_id != tenant_id.trim()
            || record.env_id != env_id.trim()
            || record.agent_id != agent_id.trim()
        {
            return Err(ServiceError::Forbidden);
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

        let tenant = record.tenant_id.as_str();
        let agent = record.agent_id.as_str();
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
                return Ok(result);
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
        let results = probe_targets(observed_ip, &record.targets, self.connect_timeout).await;
        let finished_at = Utc::now();
        let result = build_result(
            probe_id,
            &record.tenant_id,
            &record.env_id,
            &record.agent_id,
            &self.vantage_id,
            record.mode,
            observed_ip,
            results,
            started_at,
            finished_at,
        );

        let complete_result = self.store.complete(probe_id, &result, finished_at).await;
        self.release_agent(&agent_key, tenant);
        complete_result.map_err(storage_error)?;
        Ok(result)
    }

    fn release_agent(&self, agent_key: &str, tenant: &str) {
        let mut rate = self.rate.lock().expect("lock rate");
        rate.release_probe(tenant, agent_key);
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

fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    getrandom::fill(&mut buf).expect("system random source");
    hex::encode(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, LimitsConfig, StorageConfig};
    use crate::model::{Family, ProbeMode, ProbeTarget, Protocol, TargetOutcome};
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
        Service::new(
            "vantage-test-1".into(),
            &config(),
            Arc::new(MemoryStore::new()),
        )
    }

    fn request(port: u16) -> RegisterTaskRequest {
        RegisterTaskRequest {
            env_id: "env-dev".into(),
            agent_id: "agent-1".into(),
            mode: ProbeMode::ExistingListener,
            targets: vec![ProbeTarget {
                proto: Protocol::Tcp,
                family: Family::V4,
                port,
            }],
            ttl_seconds: Some(60),
        }
    }

    #[tokio::test]
    async fn register_claim_is_idempotent_and_checks_identity() {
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

        let registered = svc
            .register("tenant-a", request(port), now)
            .await
            .expect("register");

        assert_eq!(
            svc.claim(
                "tenant-b",
                "env-dev",
                "agent-1",
                &registered.probe_id,
                &registered.token,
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
                &registered.probe_id,
                &registered.token,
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
                &registered.probe_id,
                "plt_wrong",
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
                &registered.probe_id,
                &registered.token,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                now,
            )
            .await
            .expect("claim");
        assert_eq!(first.targets[0].outcome, TargetOutcome::Reachable);
        assert_eq!(first.observed_source_ip, "127.0.0.1");
        assert_eq!(first.vantage_id, "vantage-test-1");

        let second = svc
            .claim(
                "tenant-a",
                "env-dev",
                "agent-1",
                &registered.probe_id,
                &registered.token,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                now,
            )
            .await
            .expect("idempotent claim");
        assert_eq!(second, first);
    }

    #[tokio::test]
    async fn expired_and_revoked_tasks_are_rejected() {
        let svc = service();
        let now = Utc::now();
        let registered = svc
            .register("tenant-a", request(1), now)
            .await
            .expect("register");
        let later = now + ChronoDuration::seconds(61);
        assert_eq!(
            svc.claim(
                "tenant-a",
                "env-dev",
                "agent-1",
                &registered.probe_id,
                &registered.token,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                later,
            )
            .await,
            Err(ServiceError::Expired)
        );

        let registered = svc
            .register("tenant-a", request(1), now)
            .await
            .expect("register");
        svc.revoke("tenant-a", &registered.probe_id, now)
            .await
            .expect("revoke");
        assert_eq!(
            svc.claim(
                "tenant-a",
                "env-dev",
                "agent-1",
                &registered.probe_id,
                &registered.token,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                now,
            )
            .await,
            Err(ServiceError::Revoked)
        );
        assert_eq!(
            svc.revoke("tenant-b", &registered.probe_id, now).await,
            Err(ServiceError::NotFound)
        );
    }

    #[tokio::test]
    async fn register_validates_targets_and_ttl() {
        let svc = service();
        let now = Utc::now();
        let mut bad = request(443);
        bad.targets.clear();
        assert!(matches!(
            svc.register("tenant-a", bad, now).await,
            Err(ServiceError::InvalidInput(_))
        ));
        let mut bad = request(0);
        assert!(matches!(
            svc.register("tenant-a", bad.clone(), now).await,
            Err(ServiceError::InvalidInput(_))
        ));
        bad = request(443);
        bad.ttl_seconds = Some(10_000);
        assert!(matches!(
            svc.register("tenant-a", bad, now).await,
            Err(ServiceError::InvalidInput(_))
        ));
    }

    #[tokio::test]
    async fn per_tenant_register_rate_limit_and_agent_task_quota() {
        let mut cfg = config();
        cfg.limits = LimitsConfig {
            register_per_tenant_per_minute: 2,
            max_active_tasks_per_tenant: 100,
            max_active_tasks_per_agent: 100,
            ..LimitsConfig::default()
        };
        let svc = Service::new("vantage-test-1".into(), &cfg, Arc::new(MemoryStore::new()));
        let now = Utc::now();

        svc.register("tenant-a", request(443), now)
            .await
            .expect("first");
        svc.register("tenant-a", request(443), now)
            .await
            .expect("second");
        assert_eq!(
            svc.register("tenant-a", request(443), now).await,
            Err(ServiceError::RateLimited)
        );
        // 另一个租户不受影响。
        assert!(svc.register("tenant-b", request(443), now).await.is_ok());

        let mut quota_cfg = config();
        quota_cfg.limits = LimitsConfig {
            register_per_tenant_per_minute: 0,
            max_active_tasks_per_tenant: 100,
            max_active_tasks_per_agent: 2,
            ..LimitsConfig::default()
        };
        quota_cfg.storage = StorageConfig::default();
        let quota_svc = Service::new(
            "vantage-test-1".into(),
            &quota_cfg,
            Arc::new(MemoryStore::new()),
        );
        quota_svc
            .register("tenant-a", request(443), now)
            .await
            .expect("first");
        quota_svc
            .register("tenant-a", request(443), now)
            .await
            .expect("second");
        assert_eq!(
            quota_svc.register("tenant-a", request(443), now).await,
            Err(ServiceError::QuotaExceeded)
        );
        let mut other_agent = request(443);
        other_agent.agent_id = "agent-2".into();
        assert!(
            quota_svc
                .register("tenant-a", other_agent, now)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn per_agent_claim_rate_limit() {
        let mut cfg = config();
        cfg.limits = LimitsConfig {
            claims_per_agent_per_minute: 2,
            ..LimitsConfig::default()
        };
        let svc = Service::new("vantage-test-1".into(), &cfg, Arc::new(MemoryStore::new()));
        let now = Utc::now();
        let closed = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = closed.local_addr().unwrap().port();
        drop(closed);

        for i in 0..3 {
            let registered = svc
                .register("tenant-a", request(port), now)
                .await
                .expect("register");
            // 绕过登记配额：每次换 agent 但认领仍用它自己。
            let result = svc
                .claim(
                    "tenant-a",
                    "env-dev",
                    "agent-1",
                    &registered.probe_id,
                    &registered.token,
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
}
