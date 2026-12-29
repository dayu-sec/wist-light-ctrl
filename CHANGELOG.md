# CHANGELOG

## [0.8.2-alpha] - 2026-12-29

### 新增

- `ClaimRequest` 新增可选 `probe_marker { ttl_base, tos_base }`（agentd 下发基准）；
  外部探测按目标序号派生逐目标唯一 DSCP（`ttl = ttl_base`，`dscp = (tos_base + index) % 63 + 1`），
  IPv4 探测 socket 设置 `IP_TTL` / `IP_TOS`。
- `ExternalTargetResult` 回传可选 `source_ip` 与 `probe_marker { ttl, tos }`：
  agentd 可优先按源 IP+源端口匹配，NAT 改写源元组时用 TTL/DSCP 信标归属。
- `probe_marker.ttl_base = 0` 在状态切换前拒绝（`invalid input`）。

### 修复

- `source_ip` 改为通过路由选路获取，不再返回 bind 后的 `0.0.0.0`。

## [0.8.1-alpha] - 2026-12-28

### 修复

- 外部目标探测为每个 socket 绑定独立本地源端口，并在 `ExternalTargetResult` 回传可选
  `source_port`：并发探测多个外部 IP 时不再复用同一源端口，agentd 可据此把本机入站 SYN
  唯一归属到对应外部目标（旧 agentd 忽略该字段）。

## [0.8.0-alpha] - 2026-12-28

### 新增

- **周期同步客户外部地址并后台扫描**：`CenterPullClient` 拉取 `GET /api/v1/gateway/lighthouse/external-addresses`，
  按 `[external_scan].sync_interval_seconds`（默认 60s）同步清单；注册表按清单全量替换（消失的 IP 停扫并清缓存），
  同步后异步触发后台扫描。新增配置项 `sync_interval_seconds`。
- **claim 不再同步冷扫描**：claim 只读扫描缓存；缓存缺失/过期时快速返回 `external_targets` 与
  `scan.state=pending`、`results=[]`，不再因 16 地址冷扫描拖过 agentd 15s 认领超时；后台扫描加防重入，
  成功结果命中 `scan_cache`，失败/不完整保留 `partial`/`failed`。

## [0.7.0-alpha] - 2026-12-28

### 新增

- **外部目标端口实测（P3）**：claim 时对 `external_targets[]` 中扫描/提示得到的每个端口做 TCP
  握手即断探测，填充 `results[]`（`outcome` / `latency_ms` / `detail` / 逐目标 `started_at` /
  `finished_at` 时间窗）；结果按端口升序，幂等写入任务账本。
- `ExternalTarget` 新增可选 `port_mappings[]`（来自客户外部地址快照，供 agentd 做本机端口
  匹配提示）；外部探测共享 `[external_scan].concurrency` 并发上限，受 `max_external_targets`
  预算截断并在 `scan.truncated` 显式标记。

## [0.6.0-alpha] - 2026-12-28

### 新增

- **客户外部地址开放端口扫描（P2）**：`PulledTask` 新增可选 `external_addresses` /
  `external_target_policy`（兼容旧载荷）；`ProbeResult` 新增可选 `external_targets[]`，
  claim 时按策略给出 `atlas_hint`（`port_scan_enabled=false` + `port_hints`）/
  `scan_cache`（未过期缓存）/
  `scan_fresh`（同步有界扫描：TCP connect 握手即断；截断记 `partial`+`truncated`，失败记 `failed`，
  不写「未暴露」）；P2 的 `results` 为空。
- 新增 `[external_scan]` 配置（候选端口 `ports`/`profile`、并发、超时、单地址上限、后台周期；
  无 `enabled` 开关）与 `external_scan` 模块：按 `tenant + ip` 登记/合并地址、扫描缓存 TTL、
  后台周期扫描（仅扫授权窗口内地址，过期清理）。
- 任务账本（内存/PG）保存 `external_addresses` / `external_target_policy`（迁移 `0005`）。
- 只读运维 API 新增 `GET /api/v1/admin/external-scan`（admin bearer；返回配置摘要、地址登记表与
  扫描缓存，不含 token）。

## [0.5.1-alpha] - 2026-12-28

### 修复

- 互联网灯塔（`kind = "internet"`）不再上报灯塔侧网段：`[vantage].network` 仅对 `internal`
  灯塔生效，internet 灯塔解析时忽略该字段并打告警（兼容旧配置）；`CenterPullClient` 注册请求体
  也不携带 `network`。避免云主机默认路由网卡私网被显示成
  `internet（灯塔侧 10.168.0.0/24 → 本机 …）`。

## [0.5.0-alpha] - 2026-12-28

### 新增

- 灯塔 `[vantage]` 新增可选 `network`（CIDR）：向中心注册节点时一并上报灯塔侧网段，
  调查命令随 `lighthouses[]` 下发，报告与 Atlas 可明确「与哪个网络之间可出/可入」。
- 网段支持 IPv4 / IPv6 CIDR 校验；未配置时不上报该字段，兼容旧中心。

## [0.4.0-alpha] - 2026-12-27

### 变更

- 单任务目标端口上限默认提升到 256：`probe.max_targets_per_task` 默认 256、发现端口输入上限
  100 → 256，迁移 `0004_max_targets_default_256.sql` 同步数据库默认值；许可 `max_targets` 超过
  本地安全上限（256）时夹紧。一次调查最多可测 256 个监听端口。
- 观测源 IP 支持双栈监听的 IPv4-mapped IPv6 地址（`::ffff:a.b.c.d`）归一为 IPv4：
  `observed_source_ip` 与探测 / 路径绑定口径一致，agentd 可正确判定 `direct_interface`。

## [0.3.0-alpha] - 2026-12-27

### 新增

- 支持以中心网关客户端 CA 作为唯一信任锚（`identity.gateway_agent_ca_root_path`）：
  agent 客户端证书可携带中心签发的中间 CA 链，灯塔从中间 CA 的
  `wist://gateway/<gateway_id>` 读取网关身份；共享互联网灯塔只需信任中心 CA 根，
  不再依赖网关侧固定的 `tenant-default`。旧租户 CA 模式保持兼容。
- 测试许可新增 `gateway_id` 字段并写入任务记录（迁移 `0003_gateway_id.sql`）；
  认领时优先按 `gateway_id` 核对网关身份，办公灯塔兼容存量无中间证书链的旧 leaf。

## [0.2.0-alpha] - 2026-12-26

### 新增

- 测试许可改由灯塔出站向中心拉取：新增 `[center]` 配置（`endpoint` / 客户端证书或
  `credential_json_path` / `ca_file` / `poll_interval_seconds` / `timeout_seconds` /
  `register_on_start` / `public_endpoint` / `public_ca_path`）；启动时向中心注册灯塔节点
  （`POST /api/v1/gateway/lighthouse/nodes`），按周期拉取发给自己的许可并落账；
  移除 center 服务直连登记接口与旧 `identity.centers` 配置（agent 多租户 mTLS 保留）。
- 支持 `[vantage].kind`（`internet` / `internal`）与 `lighthouse_id`；探测结果带
  `vantage_id` / `vantage_kind`，vantage 类型随许可校验。
- 发现端口式认领（路线 A）：`ClaimRequest` 新增可选 `ports`，只探测 agentd 提交的发现端口
  （跳过 0、去重、输入上限 100、按许可 `max_targets` 与本地 `probe.max_targets_per_task`
  取小截断）；空列表拒绝认领。**不再兼容许可预置 `targets`**（入账即拒）。
- 许可携带 `max_targets`（中心 `[light].max_targets` 随拉取响应下发；新增迁移
  `0002_max_targets.sql`）；`max_targets=0` 拒绝，超过本地安全上限时夹紧。
- 只读运维 API（内部明文 `health_listen_addr`，不对外发布）：`GET /api/v1/admin/probe-records?limit=`
  （需 `server.admin_token` Bearer，未配置 fail-closed；不返回取件号 / token 摘要；pending 不展示
  targets，done 回填实测 targets）。
- 路径绑定验证（binding）：`ClaimRequest` 新增可选 `binding: {port, nonce}`；灯塔从认证会话
  观测到的源 IP 连该端口做一次性 HMAC-SHA256 挑战应答，结果写入
  `ProbeResult.binding: {port, outcome}`（`verified` / `unauthenticated` / `unreachable` /
  `timeout` / `unsupported`）；非法 `binding`（port 0 / nonce 非 16..=128 hex）在状态切换前拒收，
  验证失败不影响端口探测本身。

### 安全

- 认领路由请求体上限 8KB；认领限流前移到任何存储访问（purge / get）之前；
  `probe-records` 响应 `Cache-Control: no-store`。

### 测试

- 新增中心拉取 / 灯塔注册 / 发现端口认领与截断 / 固定 targets 拒收 / 过期与撤销 /
  限流与配额 / 超大请求体 / 运维只读 API 鉴权与令牌脱敏等测试。
- 新增路径绑定验证测试：挑战应答成功（verified）/ 答复不匹配（unauthenticated） /
  验证端口无监听（unreachable/timeout）/ 非法 binding 在状态切换前拒绝且任务仍可认领。

## [0.1.0] - 2026-12-16

- 初始化 `wist-light-ctrl` 骨架：配置加载、`/livez`、`/healthz`。
- 多租户 mTLS：agent 按租户 CA 信任锚验链、center 服务身份 + 租户 scope。
- 任务登记/撤销/认领与 TCP IPv4 探测；PG 账本（sqlx 迁移）与内存账本。
- 每租户 / 每 agent 限流与配额。
- 设计依据：`wist-design/doc/design/center/exposure-reachability-lighthouse.md`。
