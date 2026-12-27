-- 单任务端口上限默认值与灯塔安全上限对齐到 256。
alter table light_probe_task
  alter column max_targets set default 256;
