//! `wist-light-ctrl` —— 灯塔服务控制面（wist-light 套件）。
//!
//! 设计依据：`wist-design/doc/design/center/exposure-reachability-lighthouse.md`
//!
//! 当前已实现：
//! - 配置加载与 `${SEC_...}` 展开（`config`）
//! - 多租户 mTLS 身份：agent 按租户 CA 验链、center 服务 CA + 租户 scope（`identity`、`tls`）
//! - 任务生命周期与账本（`service`、`store`：内存 / PG）
//! - 每租户 / 每 agent 限流与配额（`service`）
//! - TCP IPv4 探测执行器（`probe`）
//! - center 任务登记/撤销、agent 认领/探测 API（`api`）

pub mod api;
pub mod config;
pub mod identity;
pub mod model;
pub mod probe;
pub mod service;
pub mod store;
pub mod tls;
