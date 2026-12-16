# CHANGELOG

## [0.1.0] - 2026-12-16

- 初始化 `wist-light-ctrl` 骨架：配置加载、`/livez`、`/healthz`。
- 多租户 mTLS：agent 按租户 CA 信任锚验链、center 服务身份 + 租户 scope。
- 任务登记/撤销/认领与 TCP IPv4 探测；PG 账本（sqlx 迁移）与内存账本。
- 每租户 / 每 agent 限流与配额。
- 设计依据：`wist-design/doc/design/center/exposure-reachability-lighthouse.md`。
