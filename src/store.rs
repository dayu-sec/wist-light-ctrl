//! 任务账本：内存（联调/测试）与 Postgres（生产默认）。
//!
//! 账本只保存短期任务与结果（用于幂等重试与生命周期）；过期任务在保留期后清理。
//! 关键状态迁移用原子条件更新，避免并发认领重复探测。

use std::collections::HashMap;
use std::sync::Mutex;

use async_trait::async_trait;
use chrono::{DateTime, Utc};

use crate::model::{ExternalAddress, ExternalTargetPolicy, ProbeMode, ProbeResult, ProbeTarget};

/// 任务状态（闭集）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskStatus {
    Pending,
    Probing,
    Done,
}

impl TaskStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Probing => "probing",
            Self::Done => "done",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "pending" => Some(Self::Pending),
            "probing" => Some(Self::Probing),
            "done" => Some(Self::Done),
            _ => None,
        }
    }
}

impl ProbeMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ExistingListener => "existing_listener",
            Self::TestListener => "test_listener",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "existing_listener" => Some(Self::ExistingListener),
            "test_listener" => Some(Self::TestListener),
            _ => None,
        }
    }
}

/// 一条探测任务记录。
#[derive(Debug, Clone)]
pub struct TaskRecord {
    pub probe_id: String,
    pub tenant_id: String,
    pub env_id: String,
    pub agent_id: String,
    /// 目标 agent 所属网关（中心许可里的 `gateway_id`；旧许可为空 = 不启用网关绑定核对）。
    pub gateway_id: String,
    pub mode: ProbeMode,
    /// 许可携带的单任务端口上限（已按灯塔本地安全上限夹紧）。
    pub max_targets: usize,
    pub targets: Vec<ProbeTarget>,
    pub token_hash: [u8; 32],
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub status: TaskStatus,
    pub result: Option<ProbeResult>,
    /// 许可携带的客户外部地址（旧数据为空）。
    pub external_addresses: Vec<ExternalAddress>,
    /// 许可携带的外部目标策略（旧数据 / 无地址时为 `None`）。
    pub external_target_policy: Option<ExternalTargetPolicy>,
}

impl TaskRecord {
    pub fn is_revoked(&self) -> bool {
        self.revoked_at.is_some()
    }
}

/// 单租户 / 单 agent 的未完成任务计数（配额用）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ActiveTaskCounts {
    pub tenant: u64,
    pub agent: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartOutcome {
    /// 本次调用把任务从 pending 原子地切到 probing，开始探测。
    Started,
    /// 任务已经完成，幂等返回既有结果。
    AlreadyDone(Box<ProbeResult>),
    /// 另一个认领正在探测中。
    InProgress,
    Missing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevokeOutcome {
    Revoked,
    NotFound,
}

#[async_trait]
pub trait TaskStore: Send + Sync {
    fn kind(&self) -> &'static str;

    async fn insert(&self, record: TaskRecord) -> anyhow::Result<()>;

    async fn get(&self, probe_id: &str) -> anyhow::Result<Option<TaskRecord>>;

    /// 最近的任务记录（按 `created_at` 降序，最多 `limit` 条），供只读运维控制台展示。
    async fn list_recent(&self, limit: usize) -> anyhow::Result<Vec<TaskRecord>>;

    /// 统计尚未完成（pending/probing）、未撤销、未过期的任务数。
    async fn active_task_counts(
        &self,
        tenant_id: &str,
        agent_id: &str,
        now: DateTime<Utc>,
    ) -> anyhow::Result<ActiveTaskCounts>;

    /// 原子迁移 pending → probing；已完成返回既有结果；探测中返回 InProgress。
    async fn try_start(&self, probe_id: &str, now: DateTime<Utc>) -> anyhow::Result<StartOutcome>;

    async fn complete(
        &self,
        probe_id: &str,
        result: &ProbeResult,
        now: DateTime<Utc>,
    ) -> anyhow::Result<()>;

    /// 仅任务所属租户可撤销。
    async fn revoke(
        &self,
        tenant_id: &str,
        probe_id: &str,
        now: DateTime<Utc>,
    ) -> anyhow::Result<RevokeOutcome>;

    /// 清理 `expires_at < keep_before` 的任务，返回清理条数。
    async fn purge(&self, keep_before: DateTime<Utc>) -> anyhow::Result<u64>;
}

/// 内存账本：单测 / 未配置 `[storage] database_url` 时使用。
#[derive(Debug, Default)]
pub struct MemoryStore {
    tasks: Mutex<HashMap<String, TaskRecord>>,
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl TaskStore for MemoryStore {
    fn kind(&self) -> &'static str {
        "memory"
    }

    async fn insert(&self, record: TaskRecord) -> anyhow::Result<()> {
        let mut tasks = self.tasks.lock().expect("lock tasks");
        tasks.insert(record.probe_id.clone(), record);
        Ok(())
    }

    async fn get(&self, probe_id: &str) -> anyhow::Result<Option<TaskRecord>> {
        let tasks = self.tasks.lock().expect("lock tasks");
        Ok(tasks.get(probe_id).cloned())
    }

    async fn list_recent(&self, limit: usize) -> anyhow::Result<Vec<TaskRecord>> {
        let tasks = self.tasks.lock().expect("lock tasks");
        let mut records: Vec<TaskRecord> = tasks.values().cloned().collect();
        records.sort_by_key(|left| std::cmp::Reverse(left.created_at));
        records.truncate(limit);
        Ok(records)
    }

    async fn active_task_counts(
        &self,
        tenant_id: &str,
        agent_id: &str,
        now: DateTime<Utc>,
    ) -> anyhow::Result<ActiveTaskCounts> {
        let tasks = self.tasks.lock().expect("lock tasks");
        let mut counts = ActiveTaskCounts::default();
        for record in tasks.values() {
            let active = record.status != TaskStatus::Done
                && record.revoked_at.is_none()
                && record.expires_at >= now;
            if !active {
                continue;
            }
            if record.tenant_id == tenant_id {
                counts.tenant += 1;
            }
            if record.tenant_id == tenant_id && record.agent_id == agent_id {
                counts.agent += 1;
            }
        }
        Ok(counts)
    }

    async fn try_start(&self, probe_id: &str, now: DateTime<Utc>) -> anyhow::Result<StartOutcome> {
        let mut tasks = self.tasks.lock().expect("lock tasks");
        let Some(record) = tasks.get_mut(probe_id) else {
            return Ok(StartOutcome::Missing);
        };
        match record.status {
            TaskStatus::Pending => {
                record.status = TaskStatus::Probing;
                Ok(StartOutcome::Started)
            }
            TaskStatus::Done => match &record.result {
                Some(result) => Ok(StartOutcome::AlreadyDone(Box::new(result.clone()))),
                None => Ok(StartOutcome::Missing),
            },
            TaskStatus::Probing => {
                let _ = now;
                Ok(StartOutcome::InProgress)
            }
        }
    }

    async fn complete(
        &self,
        probe_id: &str,
        result: &ProbeResult,
        _now: DateTime<Utc>,
    ) -> anyhow::Result<()> {
        let mut tasks = self.tasks.lock().expect("lock tasks");
        if let Some(record) = tasks.get_mut(probe_id) {
            record.status = TaskStatus::Done;
            record.result = Some(result.clone());
        }
        Ok(())
    }

    async fn revoke(
        &self,
        tenant_id: &str,
        probe_id: &str,
        now: DateTime<Utc>,
    ) -> anyhow::Result<RevokeOutcome> {
        let mut tasks = self.tasks.lock().expect("lock tasks");
        let Some(record) = tasks.get_mut(probe_id) else {
            return Ok(RevokeOutcome::NotFound);
        };
        if record.tenant_id != tenant_id {
            return Ok(RevokeOutcome::NotFound);
        }
        record.revoked_at = Some(now);
        Ok(RevokeOutcome::Revoked)
    }

    async fn purge(&self, keep_before: DateTime<Utc>) -> anyhow::Result<u64> {
        let mut tasks = self.tasks.lock().expect("lock tasks");
        let before = tasks.len();
        tasks.retain(|_, record| record.expires_at >= keep_before);
        Ok((before - tasks.len()) as u64)
    }
}

#[cfg(feature = "pg")]
mod pg {
    use super::*;

    use sqlx::PgPool;
    use sqlx::postgres::PgPoolOptions;

    pub struct PgStore {
        pool: PgPool,
    }

    impl PgStore {
        pub async fn connect(database_url: &str, max_connections: u32) -> anyhow::Result<Self> {
            let pool = PgPoolOptions::new()
                .max_connections(max_connections)
                .connect(database_url)
                .await
                .map_err(|err| anyhow::anyhow!("connect postgres: {err}"))?;
            Ok(Self { pool })
        }

        pub async fn migrate(&self) -> anyhow::Result<()> {
            sqlx::migrate!("./migrations")
                .run(&self.pool)
                .await
                .map_err(|err| anyhow::anyhow!("migrate: {err}"))
        }
    }

    #[derive(sqlx::FromRow)]
    struct TaskRow {
        probe_id: String,
        tenant_id: String,
        env_id: String,
        agent_id: String,
        gateway_id: String,
        mode: String,
        max_targets: i32,
        targets: serde_json::Value,
        token_hash: Vec<u8>,
        created_at: DateTime<Utc>,
        expires_at: DateTime<Utc>,
        revoked_at: Option<DateTime<Utc>>,
        status: String,
        result: Option<serde_json::Value>,
        external_addresses: serde_json::Value,
        external_target_policy: Option<serde_json::Value>,
    }

    fn row_to_record(row: TaskRow) -> anyhow::Result<TaskRecord> {
        let mode = ProbeMode::parse(&row.mode)
            .ok_or_else(|| anyhow::anyhow!("unknown task mode in database: {}", row.mode))?;
        let status = TaskStatus::parse(&row.status)
            .ok_or_else(|| anyhow::anyhow!("unknown task status in database: {}", row.status))?;
        let targets: Vec<ProbeTarget> = serde_json::from_value(row.targets)
            .map_err(|err| anyhow::anyhow!("decode task targets: {err}"))?;
        let token_hash: [u8; 32] = row.token_hash.try_into().map_err(|_| {
            anyhow::anyhow!(
                "stored token hash for task {} has wrong length",
                row.probe_id
            )
        })?;
        let result = match row.result {
            Some(value) => Some(
                serde_json::from_value(value)
                    .map_err(|err| anyhow::anyhow!("decode task result: {err}"))?,
            ),
            None => None,
        };
        let external_addresses: Vec<ExternalAddress> =
            serde_json::from_value(row.external_addresses)
                .map_err(|err| anyhow::anyhow!("decode task external addresses: {err}"))?;
        let external_target_policy = row
            .external_target_policy
            .map(serde_json::from_value::<ExternalTargetPolicy>)
            .transpose()
            .map_err(|err| anyhow::anyhow!("decode task external policy: {err}"))?;
        Ok(TaskRecord {
            probe_id: row.probe_id,
            tenant_id: row.tenant_id,
            env_id: row.env_id,
            agent_id: row.agent_id,
            gateway_id: row.gateway_id,
            mode,
            max_targets: row.max_targets.max(1) as usize,
            targets,
            token_hash,
            created_at: row.created_at,
            expires_at: row.expires_at,
            revoked_at: row.revoked_at,
            status,
            result,
            external_addresses,
            external_target_policy,
        })
    }

    #[async_trait]
    impl TaskStore for PgStore {
        fn kind(&self) -> &'static str {
            "postgres"
        }

        async fn insert(&self, record: TaskRecord) -> anyhow::Result<()> {
            let targets = serde_json::to_value(&record.targets)?;
            let external_addresses = serde_json::to_value(&record.external_addresses)?;
            let external_target_policy = record
                .external_target_policy
                .as_ref()
                .map(serde_json::to_value)
                .transpose()?;
            sqlx::query(
                "insert into light_probe_task \
                 (probe_id, tenant_id, env_id, agent_id, gateway_id, mode, max_targets, targets, token_hash, \
                  created_at, expires_at, revoked_at, status, result, external_addresses, external_target_policy, updated_at) \
                 values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)",
            )
            .bind(&record.probe_id)
            .bind(&record.tenant_id)
            .bind(&record.env_id)
            .bind(&record.agent_id)
            .bind(&record.gateway_id)
            .bind(record.mode.as_str())
            .bind(record.max_targets as i32)
            .bind(targets)
            .bind(record.token_hash.to_vec())
            .bind(record.created_at)
            .bind(record.expires_at)
            .bind(record.revoked_at)
            .bind(record.status.as_str())
            .bind(
                record
                    .result
                    .as_ref()
                    .map(serde_json::to_value)
                    .transpose()?,
            )
            .bind(external_addresses)
            .bind(external_target_policy)
            .bind(record.created_at)
            .execute(&self.pool)
            .await?;
            Ok(())
        }

        async fn get(&self, probe_id: &str) -> anyhow::Result<Option<TaskRecord>> {
            let row = sqlx::query_as::<_, TaskRow>(
                "select probe_id, tenant_id, env_id, agent_id, gateway_id, mode, max_targets, targets, token_hash, \
                 created_at, expires_at, revoked_at, status, result, external_addresses, external_target_policy \
                 from light_probe_task where probe_id = $1",
            )
            .bind(probe_id)
            .fetch_optional(&self.pool)
            .await?;
            row.map(row_to_record).transpose()
        }

        async fn list_recent(&self, limit: usize) -> anyhow::Result<Vec<TaskRecord>> {
            let rows = sqlx::query_as::<_, TaskRow>(
                "select probe_id, tenant_id, env_id, agent_id, gateway_id, mode, max_targets, targets, token_hash, \
                 created_at, expires_at, revoked_at, status, result, external_addresses, external_target_policy \
                 from light_probe_task order by created_at desc limit $1",
            )
            .bind(limit as i64)
            .fetch_all(&self.pool)
            .await?;
            rows.into_iter().map(row_to_record).collect()
        }

        async fn active_task_counts(
            &self,
            tenant_id: &str,
            agent_id: &str,
            now: DateTime<Utc>,
        ) -> anyhow::Result<ActiveTaskCounts> {
            let row: (i64, i64) = sqlx::query_as(
                "select \
                   count(*) filter (where tenant_id = $1), \
                   count(*) filter (where tenant_id = $1 and agent_id = $2) \
                 from light_probe_task \
                 where status <> 'done' and revoked_at is null and expires_at >= $3",
            )
            .bind(tenant_id)
            .bind(agent_id)
            .bind(now)
            .fetch_one(&self.pool)
            .await?;
            Ok(ActiveTaskCounts {
                tenant: row.0.max(0) as u64,
                agent: row.1.max(0) as u64,
            })
        }

        async fn try_start(
            &self,
            probe_id: &str,
            now: DateTime<Utc>,
        ) -> anyhow::Result<StartOutcome> {
            let updated = sqlx::query(
                "update light_probe_task set status = 'probing', updated_at = $2 \
                 where probe_id = $1 and status = 'pending' and revoked_at is null",
            )
            .bind(probe_id)
            .bind(now)
            .execute(&self.pool)
            .await?;
            if updated.rows_affected() == 1 {
                return Ok(StartOutcome::Started);
            }
            let row = sqlx::query_as::<_, TaskRow>(
                "select probe_id, tenant_id, env_id, agent_id, gateway_id, mode, max_targets, targets, token_hash, \
                 created_at, expires_at, revoked_at, status, result, external_addresses, external_target_policy \
                 from light_probe_task where probe_id = $1",
            )
            .bind(probe_id)
            .fetch_optional(&self.pool)
            .await?;
            let Some(row) = row else {
                return Ok(StartOutcome::Missing);
            };
            let record = row_to_record(row)?;
            match record.status {
                TaskStatus::Done => match record.result {
                    Some(result) => Ok(StartOutcome::AlreadyDone(Box::new(result))),
                    None => Ok(StartOutcome::Missing),
                },
                TaskStatus::Probing => Ok(StartOutcome::InProgress),
                TaskStatus::Pending => Ok(StartOutcome::InProgress),
            }
        }

        async fn complete(
            &self,
            probe_id: &str,
            result: &ProbeResult,
            now: DateTime<Utc>,
        ) -> anyhow::Result<()> {
            let result = serde_json::to_value(result)?;
            sqlx::query(
                "update light_probe_task set status = 'done', result = $2, updated_at = $3 \
                 where probe_id = $1",
            )
            .bind(probe_id)
            .bind(result)
            .bind(now)
            .execute(&self.pool)
            .await?;
            Ok(())
        }

        async fn revoke(
            &self,
            tenant_id: &str,
            probe_id: &str,
            now: DateTime<Utc>,
        ) -> anyhow::Result<RevokeOutcome> {
            let updated = sqlx::query(
                "update light_probe_task set revoked_at = $3, updated_at = $3 \
                 where probe_id = $1 and tenant_id = $2",
            )
            .bind(probe_id)
            .bind(tenant_id)
            .bind(now)
            .execute(&self.pool)
            .await?;
            if updated.rows_affected() == 0 {
                Ok(RevokeOutcome::NotFound)
            } else {
                Ok(RevokeOutcome::Revoked)
            }
        }

        async fn purge(&self, keep_before: DateTime<Utc>) -> anyhow::Result<u64> {
            let deleted = sqlx::query("delete from light_probe_task where expires_at < $1")
                .bind(keep_before)
                .execute(&self.pool)
                .await?;
            Ok(deleted.rows_affected())
        }
    }
}

#[cfg(feature = "pg")]
pub use pg::PgStore;
