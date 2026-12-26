-- 许可携带的单任务端口上限（发现模式下使用；缺省 = 灯塔本地 max_targets_per_task）。
alter table light_probe_task
  add column if not exists max_targets integer not null default 16;
