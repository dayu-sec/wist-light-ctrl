# wist-light-ctrl

灯塔服务控制面（`wist-light` 套件）：多租户共享的暴露面可达性探测服务。

- 设计文档：`dayu-sec/wist-design` → `doc/design/center/exposure-reachability-lighthouse.md` / `exposure-reachability-lighthouse-plan.md`
- 配套控制台：`wist-gateway-web` 的「灯塔探测」页（经网关管理面代理）；`wist-light-stack`（部署栈）

## 当前状态

已实现：

- 配置加载与 `${SEC_...}` 展开（TOML，参数或 `WIST_LIGHT_CONFIG`，缺省 `/etc/wist-light/wist-light-ctrl.toml`）
- 多租户 agent mTLS：agent 证书按其 URI SAN 租户选 CA 验链（`spiffe://<tenant>/<env>/agent/<id>`）
- 向中心拉取测试许可（`[center]`，复用 gateway 节点 mTLS 认证）：启动注册灯塔节点，周期性拉取发给自己的许可
- agent 认领与 TCP IPv4 握手即断探测（`probe-tasks:claim`）；结果带 `vantage_id` / `vantage_kind`
- 任务生命周期：一次性 token、过期、幂等重复认领、身份绑定
- 账本：Postgres（`[storage] database_url`，含迁移）或内存
- 每租户 / 每 agent 限流与并发/未完成任务配额
- `GET /livez`、`GET /healthz`（可独立部署明文探活监听 `server.health_listen_addr`）
- 内部明文只读 API（同 `health_listen_addr`，不对外发布）：`GET /api/v1/admin/probe-records?limit=50`，由 `wist-gateway` 管理面代理（`GET /api/v1/admin/light/probe-records`）给 `wist-gateway-web` 的「灯塔探测」页展示（不包含取件号 / token 摘要）；需要 `Authorization: Bearer <server.admin_token>`，未配置令牌则接口关闭（fail-closed）

后续：`test_listener` agent 侧配合、多 vantage 运维面等。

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
