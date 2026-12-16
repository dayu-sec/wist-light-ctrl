-- wist-light-ctrl 任务账本：短期保存探测任务与结果（幂等重试 + 生命周期）。
--
-- 状态闭集：pending / probing / done。过期后保留 storage.retention_after_expiry_secs
-- 再清理；结果列存 ProbeResult JSON（与 API 返回同形状）。

create table if not exists light_probe_task (
  probe_id    text        primary key,
  tenant_id   text        not null,
  env_id      text        not null,
  agent_id    text        not null,
  mode        text        not null,
  targets     jsonb       not null,
  token_hash  bytea       not null,
  created_at  timestamptz not null,
  expires_at  timestamptz not null,
  revoked_at  timestamptz,
  status      text        not null,
  result      jsonb,
  updated_at  timestamptz not null
);

create index if not exists light_probe_task_tenant_active
  on light_probe_task (tenant_id, expires_at)
  where status <> 'done';

create index if not exists light_probe_task_agent_active
  on light_probe_task (tenant_id, agent_id, expires_at)
  where status <> 'done';

create index if not exists light_probe_task_expires
  on light_probe_task (expires_at);
