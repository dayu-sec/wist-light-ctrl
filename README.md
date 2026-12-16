# wist-light-ctrl

灯塔服务控制面（`wist-light` 套件）：多租户共享的暴露面可达性探测服务。

- 设计文档：`dayu-sec/wist-design` → `doc/design/center/exposure-reachability-lighthouse.md`
- 配套仓库：`wist-light-web`（运维控制台）、`wist-light-stack`（部署栈）

## 当前状态

已实现：

- 配置加载与 `${SEC_...}` 展开（TOML，参数或 `WIST_LIGHT_CONFIG`，缺省 `/etc/wist-light/wist-light-ctrl.toml`）
- 多租户 mTLS：agent 证书按其 URI SAN 租户选 CA 验链（`spiffe://<tenant>/<env>/agent/<id>`）；
  center 服务证书走独立 CA-I，按 `wist://service/<name>` 登记表限定租户与 scope
- center 任务登记/撤销、agent 认领与 TCP IPv4 握手即断探测（`probe-tasks` / `probe-tasks:claim`）
- 任务生命周期：一次性 token、过期/撤销、幂等重复认领、身份绑定
- 账本：Postgres（`[storage] database_url`，含迁移）或内存
- 每租户 / 每 agent 限流与并发/未完成任务配额
- `GET /livez`、`GET /healthz`（可独立部署明文探活监听 `server.health_listen_addr`）

后续：`test_listener` agent 侧配合、多 vantage 运维面、web 控制台任务视图等。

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
