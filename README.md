# wist-light-ctrl

灯塔服务控制面（`wist-light` 套件）：多租户共享的暴露面可达性探测服务。

- 设计文档：`dayu-sec/wist-design` → `doc/design/center/exposure-reachability-lighthouse.md`
- 配套仓库：`wist-light-web`（运维控制台）、`wist-light-stack`（部署栈）

## 当前状态

骨架阶段：

- 配置加载（TOML，参数或 `WIST_LIGHT_CONFIG`，缺省 `/etc/wist-light/wist-light-ctrl.toml`）
- `GET /livez`（匿名最小存活）
- `GET /healthz`（`status` / `version` / `vantage_id`）

后续按设计文档实现：center 任务登记/取结果/撤销、agent mTLS 认领（租户 CA 信任锚 + token + `agent_id` 绑定）、TCP IPv4 探测执行器、任务生命周期与短期存储、按租户限流/配额。

## 配置

示例见 `wist-light-ctrl.example.toml`。

## 构建 / 检查

```bash
gx run build -e debug     # 版本同步 + cargo build + cargo test + 复制到 ~/bin
gx run lint
gx run test
```

## 镜像

二进制由 release 流水线按平台编译；`docker/Dockerfile` 只负责打包（与 `wist-hub-ctrl` 同一套方式）。
