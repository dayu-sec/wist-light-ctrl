-- P2：任务账本保存许可携带的客户外部地址与外部目标策略（旧行默认空）。
alter table light_probe_task
  add column if not exists external_addresses jsonb not null default '[]'::jsonb;
alter table light_probe_task
  add column if not exists external_target_policy jsonb;
