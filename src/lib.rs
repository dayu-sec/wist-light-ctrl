//! `wist-light-ctrl` —— 灯塔服务控制面（wist-light 套件）。
//!
//! 设计依据：`wist-design/doc/design/center/exposure-reachability-lighthouse.md`
//!
//! 当前已实现：
//! - 配置加载（`config`）
//! - 任务生命周期与内存账本（`service`）
//! - TCP IPv4 探测执行器（`probe`）
//! - center 任务登记/撤销、agent 认领/探测 API（`api`）
//!
//! 待实现：多租户 CA 信任锚 / center 服务身份的真实认证、持久化存储、多 vantage 运维面等。

pub mod api;
pub mod config;
pub mod model;
pub mod probe;
pub mod service;
