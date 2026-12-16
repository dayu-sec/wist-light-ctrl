//! 任务生命周期与内存账本（多租户共享）。
//!
//! 逻辑依据：`wist-design/doc/design/center/exposure-reachability-lighthouse.md`
//! - 任务由 center 登记，token 只是短期取件号；范围（目标、模式、租户/环境/agent、有效期）在任务记录里；
//! - agent 认领必须与登记对象（tenant/env/agent）一致；
//! - 目标地址只取认证会话观测到的源地址；v1 只做 TCP IPv4；
//! - 同一任务重复认领幂等返回同一结果；过期/撤销拒绝。

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::Duration;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use sha2::{Digest, Sha256};

use crate::config::ProbeConfig;
use crate::model::{
    ProbeMode, ProbeResult, ProbeTarget, RegisterTaskRequest, RegisterTaskResponse,
};
use crate::probe::{build_result, probe_targets};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceError {
    InvalidInput(String),
    NotFound,
    Forbidden,
    Expired,
    Revoked,
    InProgress,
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
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TaskStatus {
    Pending,
    Probing,
    Done,
}

#[derive(Debug, Clone)]
struct TaskRecord {
    tenant_id: String,
    env_id: String,
    agent_id: String,
    mode: ProbeMode,
    targets: Vec<ProbeTarget>,
    token_hash: [u8; 32],
    expires_at: DateTime<Utc>,
    revoked: bool,
    status: TaskStatus,
    result: Option<ProbeResult>,
}

#[derive(Debug, Default)]
struct Inner {
    tasks: HashMap<String, TaskRecord>,
}

pub struct Service {
    inner: Mutex<Inner>,
    vantage_id: String,
    connect_timeout: Duration,
    default_ttl_secs: u64,
    max_ttl_secs: u64,
    max_targets: usize,
}

impl Service {
    pub fn new(vantage_id: String, config: &ProbeConfig) -> Self {
        Self {
            inner: Mutex::new(Inner::default()),
            vantage_id,
            connect_timeout: Duration::from_millis(config.connect_timeout_ms),
            default_ttl_secs: config.default_task_ttl_secs,
            max_ttl_secs: config.max_task_ttl_secs,
            max_targets: config.max_targets_per_task,
        }
    }

    pub fn register(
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

        let mut inner = self.inner.lock().expect("lock tasks");
        purge_old(&mut inner, now);

        let probe_id = loop {
            let candidate = format!("prb_{}", random_hex(12));
            if !inner.tasks.contains_key(&candidate) {
                break candidate;
            }
        };
        let token = format!("plt_{}", random_hex(24));
        let expires_at = now + ChronoDuration::seconds(ttl_secs as i64);
        let record = TaskRecord {
            tenant_id: tenant_id.to_string(),
            env_id,
            agent_id,
            mode: request.mode,
            targets: request.targets,
            token_hash: token_hash(&token),
            expires_at,
            revoked: false,
            status: TaskStatus::Pending,
            result: None,
        };
        inner.tasks.insert(probe_id.clone(), record);
        Ok(RegisterTaskResponse {
            probe_id,
            token,
            expires_at,
        })
    }

    pub fn revoke(
        &self,
        tenant_id: &str,
        probe_id: &str,
        now: DateTime<Utc>,
    ) -> Result<(), ServiceError> {
        let mut inner = self.inner.lock().expect("lock tasks");
        purge_old(&mut inner, now);
        let Some(record) = inner.tasks.get_mut(probe_id) else {
            return Err(ServiceError::NotFound);
        };
        if record.tenant_id != tenant_id.trim() {
            return Err(ServiceError::NotFound);
        }
        record.revoked = true;
        Ok(())
    }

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
        let (mode, targets) = {
            let mut inner = self.inner.lock().expect("lock tasks");
            purge_old(&mut inner, now);
            let Some(record) = inner.tasks.get_mut(probe_id) else {
                return Err(ServiceError::NotFound);
            };
            if record.tenant_id != tenant_id.trim()
                || record.env_id != env_id.trim()
                || record.agent_id != agent_id.trim()
            {
                return Err(ServiceError::Forbidden);
            }
            if record.revoked {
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
                    return record.result.clone().ok_or(ServiceError::NotFound);
                }
                TaskStatus::Probing => return Err(ServiceError::InProgress),
                TaskStatus::Pending => {}
            }
            record.status = TaskStatus::Probing;
            (record.mode, record.targets.clone())
        };

        let started_at = Utc::now();
        let results = probe_targets(observed_ip, &targets, self.connect_timeout).await;
        let finished_at = Utc::now();
        let result = build_result(
            probe_id,
            tenant_id,
            env_id,
            agent_id,
            &self.vantage_id,
            mode,
            observed_ip,
            results,
            started_at,
            finished_at,
        );

        let mut inner = self.inner.lock().expect("lock tasks");
        if let Some(record) = inner.tasks.get_mut(probe_id) {
            record.status = TaskStatus::Done;
            record.result = Some(result.clone());
        }
        Ok(result)
    }
}

/// 清理过期较久的任务，避免无限增长；刚过期的保留一段时间让认领得到 `Expired` 语义。
fn purge_old(inner: &mut Inner, now: DateTime<Utc>) {
    let keep_after = now - ChronoDuration::minutes(5);
    inner
        .tasks
        .retain(|_, record| record.expires_at >= keep_after);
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
    use crate::model::{Family, Protocol, TargetOutcome};
    use std::net::Ipv4Addr;

    fn service() -> Service {
        Service::new("vantage-test-1".into(), &ProbeConfig::default())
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
        let registered = svc.register("tenant-a", request(1), now).expect("register");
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

        let registered = svc.register("tenant-a", request(1), now).expect("register");
        svc.revoke("tenant-a", &registered.probe_id, now)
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
    }

    #[test]
    fn register_validates_targets_and_ttl() {
        let svc = service();
        let now = Utc::now();
        let mut bad = request(443);
        bad.targets.clear();
        assert!(matches!(
            svc.register("tenant-a", bad, now),
            Err(ServiceError::InvalidInput(_))
        ));
        let mut bad = request(0);
        assert!(matches!(
            svc.register("tenant-a", bad.clone(), now),
            Err(ServiceError::InvalidInput(_))
        ));
        bad = request(443);
        bad.ttl_seconds = Some(10_000);
        assert!(matches!(
            svc.register("tenant-a", bad, now),
            Err(ServiceError::InvalidInput(_))
        ));
    }
}
