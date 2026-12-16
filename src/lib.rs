//! `wist-light-ctrl` —— 灯塔服务控制面（wist-light 套件）。
//!
//! 当前为骨架：配置加载 + `/livez` / `/healthz`；任务登记/认领/探测等逻辑按
//! `wist-design/doc/design/center/exposure-reachability-lighthouse.md` 逐步落地。

pub mod api;
pub mod config;
