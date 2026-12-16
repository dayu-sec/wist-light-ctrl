//! 服务配置：配置文件路径来自参数或 `WIST_LIGHT_CONFIG`，缺省 `/etc/wist-light/wist-light-ctrl.toml`。
//!
//! 只解析当前骨架需要的字段；多租户 CA 信任锚、center 服务身份等按设计文档后续补。

use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub server: ServerConfig,
    pub vantage: VantageConfig,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// 面板/API 监听地址；公网入口与管理口分离在 stack 层做。
    pub listen_addr: String,
    /// 对外基址（OpenAPI servers / 探活用）。
    #[serde(default)]
    pub public_base_url: String,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct VantageConfig {
    /// 这个实例的 vantage 身份（多 vantage 时每个实例唯一）。
    pub id: String,
}

impl Config {
    pub fn load(path: Option<&Path>) -> anyhow::Result<Self> {
        let path = match path {
            Some(path) => path.to_path_buf(),
            None => default_config_path(),
        };
        let text = std::fs::read_to_string(&path)
            .with_context(|| format!("read config {}", path.display()))?;
        Self::parse(&text).with_context(|| format!("parse config {}", path.display()))
    }

    pub fn parse(text: &str) -> anyhow::Result<Self> {
        let config: Config = toml::from_str(text).context("decode toml")?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        if self.server.listen_addr.trim().is_empty() {
            bail!("server.listen_addr is required");
        }
        self.server
            .listen_addr
            .parse::<std::net::SocketAddr>()
            .with_context(|| format!("invalid server.listen_addr: {}", self.server.listen_addr))?;
        if self.vantage.id.trim().is_empty() {
            bail!("vantage.id is required");
        }
        Ok(())
    }
}

pub fn default_config_path() -> PathBuf {
    std::env::var_os("WIST_LIGHT_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/etc/wist-light/wist-light-ctrl.toml"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: &str = r#"
[server]
listen_addr = "127.0.0.1:19500"
public_base_url = "https://light.example.com"

[vantage]
id = "vantage-dev-1"
"#;

    #[test]
    fn parses_minimal_config() {
        let config = Config::parse(EXAMPLE).expect("parse");
        assert_eq!(config.server.listen_addr, "127.0.0.1:19500");
        assert_eq!(config.vantage.id, "vantage-dev-1");
    }

    #[test]
    fn rejects_blank_vantage_id() {
        let text = EXAMPLE.replace("vantage-dev-1", " ");
        assert!(Config::parse(&text).is_err());
    }

    #[test]
    fn rejects_unknown_fields() {
        let text = format!("{EXAMPLE}\nunknown = 1\n");
        assert!(Config::parse(&text).is_err());
    }
}
