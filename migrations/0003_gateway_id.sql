-- A 方案身份绑定：任务记录里保存许可指定的目标网关 id（中心 A 方案签发时带）。
-- 旧数据为空串：不启用网关中间 CA 的 gateway_id 核对（兼容旧任务）。
alter table light_probe_task
  add column if not exists gateway_id text not null default '';
