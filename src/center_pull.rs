//! 向中心拉取测试许可（复用 gateway 节点的 mTLS 认证）。
//!
//! 简单模型：灯塔作为中心纳管的 gateway 节点，启动时向中心注册自己的灯塔节点
//! （地址 / vantage / kind），随后周期性地拉取发给自己的、未过期的测试许可，写入本地账本；
//! agentd 再拿着调查命令里的取件号来灯塔认领。

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail};
use chrono::{DateTime, Utc};
use serde::Deserialize;

use crate::config::CenterPullConfig;
use crate::model::{ExternalAddressesSyncResponse, PulledTask, VantageKind};
use crate::service::{IngestOutcome, Service};

/// 加载本节点的 mTLS 身份 PEM（证书 + 私钥）。
///
/// 支持两种来源：gwlinkd 的 `credential.json`（`bundle.certificate` + `private_key_pem`），
/// 或分离的 cert/key PEM 文件（两者都配置时优先 `credential_json_path`）。
fn load_identity_pem(config: &CenterPullConfig) -> anyhow::Result<String> {
    if let Some(path) = config
        .credential_json_path
        .as_deref()
        .filter(|path| !path.as_os_str().is_empty())
    {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("read center credential json {}", path.display()))?;
        let parsed: StoredCredentialFile = serde_json::from_str(&raw)
            .with_context(|| format!("parse center credential json {}", path.display()))?;
        return Ok(format!(
            "{}\n{}\n",
            parsed.bundle.certificate.trim_end(),
            parsed.private_key_pem.trim_end()
        ));
    }
    let cert_path = config
        .client_cert_path
        .as_deref()
        .filter(|path| !path.as_os_str().is_empty())
        .context("center.client_cert_path is required")?;
    let key_path = config
        .client_key_path
        .as_deref()
        .filter(|path| !path.as_os_str().is_empty())
        .context("center.client_key_path is required")?;
    let cert = std::fs::read_to_string(cert_path)
        .with_context(|| format!("read center client certificate {}", cert_path.display()))?;
    let key = std::fs::read_to_string(key_path)
        .with_context(|| format!("read center client private key {}", key_path.display()))?;
    Ok(format!("{}\n{}\n", cert.trim_end_matches('\n'), key))
}

#[derive(Debug, Deserialize)]
struct StoredCredentialFile {
    bundle: StoredCredentialBundle,
    private_key_pem: String,
}

#[derive(Debug, Deserialize)]
struct StoredCredentialBundle {
    certificate: String,
}

#[derive(Debug, Deserialize)]
struct PullTasksResponse {
    tasks: Vec<PulledTask>,
}

/// 中心网关面客户端：`POST /api/v1/gateway/lighthouse/nodes` / `GET /api/v1/gateway/lighthouse/tasks`。
#[derive(Debug, Clone)]
pub struct CenterPullClient {
    http: reqwest::Client,
    endpoint: String,
    lighthouse_id: String,
    vantage_id: String,
    kind: VantageKind,
    /// 灯塔侧网段（可选；入命令 `lighthouses[]` 供报告明确「与哪个网络之间」）。
    network: Option<String>,
}

impl CenterPullClient {
    pub fn new(
        config: &CenterPullConfig,
        lighthouse_id: &str,
        vantage_id: &str,
        kind: VantageKind,
        network: Option<&str>,
    ) -> anyhow::Result<Self> {
        let combined = load_identity_pem(config)?;
        let identity = reqwest::Identity::from_pem(combined.as_bytes())
            .context("load center client identity")?;
        let mut builder = reqwest::Client::builder()
            .timeout(Duration::from_secs(config.timeout_seconds))
            .connect_timeout(Duration::from_secs(3))
            // 中心不应把节点身份 / 许可数据重定向到另一个地址：不跟随重定向。
            .redirect(reqwest::redirect::Policy::none())
            .identity(identity);
        if let Some(path) = config.ca_file.as_ref() {
            let pem = std::fs::read(path)
                .with_context(|| format!("read center CA {}", path.display()))?;
            let certificate = reqwest::Certificate::from_pem(&pem)
                .with_context(|| format!("parse center CA {}", path.display()))?;
            builder = builder.add_root_certificate(certificate);
        }
        let http = builder.build().context("build center http client")?;
        Ok(Self::from_http(
            http,
            config.endpoint.trim(),
            lighthouse_id,
            vantage_id,
            kind,
        )
        .with_network(network))
    }

    /// 测试 / 自定义 HTTP 客户端入口。
    pub fn from_http(
        http: reqwest::Client,
        endpoint: impl Into<String>,
        lighthouse_id: impl Into<String>,
        vantage_id: impl Into<String>,
        kind: VantageKind,
    ) -> Self {
        Self {
            http,
            endpoint: endpoint.into().trim().trim_end_matches('/').to_string(),
            lighthouse_id: lighthouse_id.into(),
            vantage_id: vantage_id.into(),
            kind,
            network: None,
        }
    }

    /// 设置灯塔侧网段（仅 internal 生效；空白/None = 不上报）。
    pub fn with_network(mut self, network: Option<&str>) -> Self {
        self.network = if matches!(self.kind, VantageKind::Internet) {
            None
        } else {
            network
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_string)
        };
        self
    }

    /// 向中心注册 / 更新本灯塔节点（地址、vantage、kind）。
    pub async fn register_node(
        &self,
        public_endpoint: &str,
        ca_pem: Option<&str>,
    ) -> anyhow::Result<()> {
        let mut body = serde_json::json!({
            "lighthouse_id": self.lighthouse_id,
            "kind": self.kind.as_str(),
            "vantage_id": self.vantage_id,
            "endpoint": public_endpoint,
            "ca_pem": ca_pem,
        });
        // 旧中心请求体是 `deny_unknown_fields`：没有网段时不发这个键，保持兼容。
        if let Some(network) = self.network.as_deref() {
            body["network"] = serde_json::Value::String(network.to_string());
        }
        let url = format!("{}/api/v1/gateway/lighthouse/nodes", self.endpoint);
        let response = self
            .http
            .post(&url)
            .json(&body)
            .send()
            .await
            .context("register lighthouse node request")?;
        let status = response.status();
        if !status.is_success() {
            let text = response.text().await.unwrap_or_default();
            bail!(
                "register lighthouse node rejected ({status}): {}",
                text.trim()
            );
        }
        Ok(())
    }

    /// 拉取发给自己的、未过期的测试许可。
    pub async fn pull_tasks(&self) -> anyhow::Result<Vec<PulledTask>> {
        let url = format!("{}/api/v1/gateway/lighthouse/tasks", self.endpoint);
        let response = self
            .http
            .get(&url)
            .query(&[("lighthouse_id", self.lighthouse_id.as_str())])
            .send()
            .await
            .context("pull lighthouse tasks request")?;
        let status = response.status();
        let text = response.text().await.unwrap_or_default();
        if !status.is_success() {
            bail!("pull lighthouse tasks rejected ({status}): {}", text.trim());
        }
        let parsed: PullTasksResponse =
            serde_json::from_str(&text).context("decode lighthouse tasks response")?;
        Ok(parsed.tasks)
    }

    /// 拉取中心周期下发的客户外部地址清单（仅 internet 灯塔有内容）。
    pub async fn pull_external_addresses(&self) -> anyhow::Result<ExternalAddressesSyncResponse> {
        let url = format!(
            "{}/api/v1/gateway/lighthouse/external-addresses",
            self.endpoint
        );
        let response = self
            .http
            .get(&url)
            .query(&[("lighthouse_id", self.lighthouse_id.as_str())])
            .send()
            .await
            .context("pull lighthouse external addresses request")?;
        let status = response.status();
        let text = response.text().await.unwrap_or_default();
        if !status.is_success() {
            bail!(
                "pull lighthouse external addresses rejected ({status}): {}",
                text.trim()
            );
        }
        let parsed: ExternalAddressesSyncResponse =
            serde_json::from_str(&text).context("decode lighthouse external addresses response")?;
        Ok(parsed)
    }

    pub fn lighthouse_id(&self) -> &str {
        &self.lighthouse_id
    }

    pub fn vantage_id(&self) -> &str {
        &self.vantage_id
    }

    pub fn network(&self) -> Option<&str> {
        self.network.as_deref()
    }
}

/// 拉一次并写入本地账本（测试与轮询循环共用）。返回 `(新入账数, 已存在数)`。
pub async fn pull_once(
    service: &Service,
    client: &CenterPullClient,
    now: DateTime<Utc>,
) -> anyhow::Result<(usize, usize)> {
    let tasks = client.pull_tasks().await?;
    let mut inserted = 0usize;
    let mut skipped = 0usize;
    for task in tasks {
        match service.ingest_center_task(task, now).await {
            Ok(IngestOutcome::Inserted) => inserted += 1,
            Ok(IngestOutcome::AlreadyKnown) => skipped += 1,
            Err(err) => log::warn!(
                "ingest pulled lighthouse task failed: code={} message={}",
                err.code(),
                err.message()
            ),
        }
    }
    Ok((inserted, skipped))
}

/// 同步一次客户外部地址清单（测试与周期循环共用）。返回同步到的地址总数。
pub async fn sync_external_addresses_once(
    service: &Service,
    client: &CenterPullClient,
    now: DateTime<Utc>,
) -> anyhow::Result<usize> {
    let response = client.pull_external_addresses().await?;
    let count: usize = response
        .tenants
        .iter()
        .map(|tenant| tenant.addresses.len())
        .sum();
    service.apply_external_addresses_sync(&response.tenants, now);
    service.kick_external_scan();
    Ok(count)
}

/// 周期拉取循环：等身份材料就绪后注册灯塔节点，然后按 `interval` 拉许可，
/// 并按 `external_sync_interval` 周期同步客户外部地址清单（用于后台预热扫描缓存）。
///
/// 身份材料（gateway 节点证书）在 gateway-stack 里由 gwlinkd 接入时生成，
/// 所以这里容忍暂时缺失：构造失败时告警并重试，不退出进程。
#[allow(clippy::too_many_arguments)]
pub async fn run_loop(
    service: Arc<Service>,
    center_config: CenterPullConfig,
    lighthouse_id: String,
    vantage_id: String,
    kind: VantageKind,
    network: Option<String>,
    interval: Duration,
    external_sync_interval: Duration,
    public_endpoint: String,
    ca_pem: Option<String>,
    register_on_start: bool,
) {
    let mut client: Option<CenterPullClient> = None;
    let mut need_register = register_on_start;
    let mut last_external_sync: Option<std::time::Instant> = None;
    loop {
        if client.is_none() {
            match CenterPullClient::new(
                &center_config,
                &lighthouse_id,
                &vantage_id,
                kind,
                network.as_deref(),
            ) {
                Ok(ready) => {
                    log::info!(
                        "center pull client ready: endpoint={} lighthouse_id={} vantage_id={} kind={} network={}",
                        center_config.endpoint.trim(),
                        lighthouse_id,
                        vantage_id,
                        kind.as_str(),
                        network.as_deref().unwrap_or("-")
                    );
                    client = Some(ready);
                }
                Err(err) => {
                    log::warn!("center pull client not ready: {err}");
                    tokio::time::sleep(interval).await;
                    continue;
                }
            }
        }
        let ready = client.as_ref().expect("client ready");
        if need_register {
            match ready
                .register_node(&public_endpoint, ca_pem.as_deref())
                .await
            {
                Ok(()) => {
                    log::info!(
                        "lighthouse node registered: lighthouse_id={} vantage_id={} endpoint={} network={}",
                        ready.lighthouse_id(),
                        ready.vantage_id(),
                        public_endpoint,
                        ready.network().unwrap_or("-")
                    );
                    need_register = false;
                }
                Err(err) => log::warn!("register lighthouse node failed: {err}"),
            }
        }
        match pull_once(&service, ready, Utc::now()).await {
            Ok((inserted, skipped)) => {
                if inserted > 0 || skipped > 0 {
                    log::debug!("pulled lighthouse tasks: inserted={inserted} skipped={skipped}");
                }
            }
            Err(err) => log::warn!("pull lighthouse tasks failed: {err}"),
        }
        if matches!(kind, VantageKind::Internet)
            && last_external_sync.is_none_or(|last| last.elapsed() >= external_sync_interval)
        {
            match sync_external_addresses_once(&service, ready, Utc::now()).await {
                Ok(count) => log::debug!(
                    "event=ExternalAddressesSynced addresses={count} lighthouse_id={}",
                    ready.lighthouse_id()
                ),
                Err(err) => log::warn!("sync lighthouse external addresses failed: {err}"),
            }
            last_external_sync = Some(std::time::Instant::now());
        }
        tokio::time::sleep(interval).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{CenterPullConfig, Config};
    use crate::store::MemoryStore;
    use chrono::Duration as ChronoDuration;
    use std::net::IpAddr;
    use std::net::Ipv4Addr;

    async fn one_shot_http(
        status: &'static str,
        body: String,
    ) -> (String, tokio::sync::oneshot::Receiver<String>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buffer = vec![0u8; 16 * 1024];
                let mut collected = Vec::new();
                loop {
                    let read = socket.read(&mut buffer).await.unwrap_or(0);
                    if read == 0 {
                        break;
                    }
                    collected.extend_from_slice(&buffer[..read]);
                    if let Some(header_end) = collected.windows(4).position(|w| w == b"\r\n\r\n") {
                        let header = String::from_utf8_lossy(&collected[..header_end]);
                        let content_length = header
                            .lines()
                            .find_map(|line| {
                                let (name, value) = line.split_once(':')?;
                                name.eq_ignore_ascii_case("content-length")
                                    .then(|| value.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        if collected.len() >= header_end + 4 + content_length {
                            break;
                        }
                    }
                }
                let _ = tx.send(String::from_utf8_lossy(&collected).to_string());
                let response = format!(
                    "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.flush().await;
            }
        });
        (format!("http://{addr}"), rx)
    }

    #[test]
    fn identity_pem_loads_from_gwlinkd_credential_json() {
        let dir = std::env::temp_dir().join(format!(
            "wist-light-cred-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        let key = rcgen::KeyPair::generate().expect("key");
        let params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).expect("params");
        let cert = params.self_signed(&key).expect("cert");
        let cred_path = dir.join("credential.json");
        std::fs::write(
            &cred_path,
            serde_json::json!({
                "bundle": {"certificate": cert.pem(), "gateway_id": "gw-1"},
                "private_key_pem": key.serialize_pem(),
            })
            .to_string(),
        )
        .expect("write");
        let config = CenterPullConfig {
            endpoint: "https://center.example".into(),
            client_cert_path: None,
            client_key_path: None,
            credential_json_path: Some(cred_path),
            ca_file: None,
            poll_interval_seconds: 2,
            timeout_seconds: 10,
            register_on_start: false,
            public_endpoint: None,
            public_ca_path: None,
        };
        let pem = load_identity_pem(&config).expect("identity pem");
        assert!(pem.contains("BEGIN CERTIFICATE"));
        assert!(pem.contains("PRIVATE KEY"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn register_node_posts_lighthouse_identity_and_endpoint() {
        let (endpoint, rx) = one_shot_http("200 OK", "{}".to_string()).await;
        let client = CenterPullClient::from_http(
            reqwest::Client::new(),
            endpoint,
            "internal-gw-001",
            "internal-gw-001",
            VantageKind::Internal,
        )
        .with_network(Some("10.168.0.0/24"));
        client
            .register_node(
                "https://internal.example:19500",
                Some("-----BEGIN CERTIFICATE-----\nX\n-----END CERTIFICATE-----\n"),
            )
            .await
            .expect("register");
        let request = rx.await.expect("captured");
        assert!(
            request.starts_with("POST /api/v1/gateway/lighthouse/nodes "),
            "{request}"
        );
        let body = request.split("\r\n\r\n").nth(1).expect("body");
        let value: serde_json::Value = serde_json::from_str(body).expect("json");
        assert_eq!(value["lighthouse_id"], "internal-gw-001");
        assert_eq!(value["vantage_id"], "internal-gw-001");
        assert_eq!(value["kind"], "internal");
        assert_eq!(value["endpoint"], "https://internal.example:19500");
        assert_eq!(value["network"], "10.168.0.0/24");
        assert!(
            value["ca_pem"]
                .as_str()
                .unwrap()
                .contains("BEGIN CERTIFICATE")
        );
    }

    #[tokio::test]
    async fn register_node_omits_network_for_internet_kind() {
        let (endpoint, rx) = one_shot_http("200 OK", "{}".to_string()).await;
        let client = CenterPullClient::from_http(
            reqwest::Client::new(),
            endpoint,
            "internet",
            "internet",
            VantageKind::Internet,
        )
        .with_network(Some("10.168.0.0/24"));
        assert!(client.network().is_none());
        client
            .register_node("https://light.example:19500", None)
            .await
            .expect("register");
        let request = rx.await.expect("captured");
        let body = request.split("\r\n\r\n").nth(1).expect("body");
        let value: serde_json::Value = serde_json::from_str(body).expect("json");
        assert_eq!(value["kind"], "internet");
        assert!(
            value.get("network").is_none(),
            "internet lighthouse must not report vantage network: {value}"
        );
    }

    #[tokio::test]
    async fn register_node_omits_network_when_unset() {
        let (endpoint, rx) = one_shot_http("200 OK", "{}".to_string()).await;
        let client = CenterPullClient::from_http(
            reqwest::Client::new(),
            endpoint,
            "internal-gw-001",
            "internal-gw-001",
            VantageKind::Internal,
        );
        client
            .register_node("https://internal.example:19500", None)
            .await
            .expect("register");
        let request = rx.await.expect("captured");
        let body = request.split("\r\n\r\n").nth(1).expect("body");
        let value: serde_json::Value = serde_json::from_str(body).expect("json");
        assert!(value.get("network").is_none(), "{value}");
    }

    #[tokio::test]
    async fn pull_tasks_non_success_is_an_error() {
        let (endpoint, rx) = one_shot_http(
            "404 Not Found",
            r#"{"error":{"code":"lighthouse_node_not_found"}}"#.to_string(),
        )
        .await;
        let client = CenterPullClient::from_http(
            reqwest::Client::new(),
            endpoint,
            "internal-gw-001",
            "internal-gw-001",
            VantageKind::Internal,
        );
        let err = client.pull_tasks().await.expect_err("must reject 404");
        assert!(err.to_string().contains("404"), "{err}");
        let request = rx.await.expect("captured");
        assert!(
            request
                .starts_with("GET /api/v1/gateway/lighthouse/tasks?lighthouse_id=internal-gw-001 "),
            "{request}"
        );
    }

    #[tokio::test]
    async fn pull_once_reports_invalid_tasks_without_aborting_the_batch() {
        let now = Utc::now();
        let expires = (now + chrono::Duration::seconds(60)).to_rfc3339();
        let body = serde_json::json!({
            "tasks": [
                {
                    "probe_id": "prb_wrong_lighthouse",
                    "lighthouse_id": "other-lighthouse",
                    "vantage_id": "internet",
                    "kind": "internet",
                    "tenant_id": "tenant-a",
                    "env_id": "env-default",
                    "agent_id": "agent-1",
                    "mode": "existing_listener",
                    "targets": [],
                    "probe_token": "plt_shared",
                    "created_at": now.to_rfc3339(),
                    "expires_at": expires,
                },
                {
                    "probe_id": "prb_ok",
                    "lighthouse_id": "internet",
                    "vantage_id": "internet",
                    "kind": "internet",
                    "tenant_id": "tenant-a",
                    "env_id": "env-default",
                    "agent_id": "agent-1",
                    "mode": "existing_listener",
                    "targets": [],
                    "probe_token": "plt_shared",
                    "created_at": now.to_rfc3339(),
                    "expires_at": expires,
                }
            ]
        })
        .to_string();
        let (endpoint, _rx) = one_shot_http("200 OK", body).await;
        let client = CenterPullClient::from_http(
            reqwest::Client::new(),
            endpoint,
            "internet",
            "internet",
            VantageKind::Internet,
        );
        let config = Config::parse(
            r#"
[server]
listen_addr = "127.0.0.1:19500"

[vantage]
id = "internet"
kind = "internet"
"#,
        )
        .expect("config");
        let service = Service::new(&config, Arc::new(MemoryStore::new()));
        let (inserted, skipped) = pull_once(&service, &client, now).await.expect("pull once");
        assert_eq!((inserted, skipped), (1, 0));
    }

    #[tokio::test]
    async fn pull_tasks_and_ingest_makes_claim_work() {
        let now = Utc::now();
        let expires = (now + chrono::Duration::seconds(60)).to_rfc3339();
        let body = serde_json::json!({
            "tasks": [{
                "probe_id": "prb_1",
                "lighthouse_id": "internet",
                "vantage_id": "internet",
                "kind": "internet",
                "tenant_id": "tenant-a",
                "env_id": "env-default",
                "agent_id": "agent-1",
                "mode": "existing_listener",
                "targets": [],
                "probe_token": "plt_shared",
                "created_at": now.to_rfc3339(),
                "expires_at": expires,
            }]
        })
        .to_string();
        let (endpoint, rx) = one_shot_http("200 OK", body).await;
        let client = CenterPullClient::from_http(
            reqwest::Client::new(),
            endpoint,
            "internet",
            "internet",
            VantageKind::Internet,
        );
        let config = Config::parse(
            r#"
[server]
listen_addr = "127.0.0.1:19500"

[vantage]
id = "internet"
kind = "internet"
"#,
        )
        .expect("config");
        let service = Service::new(&config, Arc::new(MemoryStore::new()));
        let (inserted, skipped) = pull_once(&service, &client, now).await.expect("pull once");
        assert_eq!((inserted, skipped), (1, 0));

        let request = rx.await.expect("captured");
        assert!(
            request.starts_with("GET /api/v1/gateway/lighthouse/tasks?lighthouse_id=internet "),
            "{request}"
        );

        let result = service
            .claim(
                "tenant-a",
                "env-default",
                "agent-1",
                "prb_1",
                "plt_shared",
                &[1],
                None,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                now,
            )
            .await
            .expect("claim");
        assert_eq!(result.vantage_id, "internet");
        assert_eq!(result.vantage_kind, VantageKind::Internet);
        assert_eq!(result.tenant_id, "tenant-a");
    }

    #[tokio::test]
    async fn sync_external_addresses_replaces_registry_and_uses_center_policy() {
        let now = Utc::now();
        let body = serde_json::json!({
            "lighthouse_id": "internet",
            "generated_at": now.to_rfc3339(),
            "tenants": [{
                "tenant_id": "tenant-a",
                "observed_at": "2026-12-27T16:31:01Z",
                "received_at": "2026-12-28T16:31:19Z",
                "truncated": false,
                "addresses": [{
                    "ip": "203.0.113.10",
                    "family": "v4",
                    "kind": "eip",
                    "sharing": "dedicated",
                    "port_hints": [443]
                }],
                "policy": {
                    "scan_ttl_seconds": 120,
                    "max_addresses": 4,
                    "max_ports_per_address": 8,
                    "max_external_targets": 16,
                    "port_scan_enabled": true
                }
            }]
        })
        .to_string();
        let (endpoint, rx) = one_shot_http("200 OK", body).await;
        let client = CenterPullClient::from_http(
            reqwest::Client::new(),
            endpoint,
            "internet",
            "internet",
            VantageKind::Internet,
        );
        let config = Config::parse(
            r#"
[server]
listen_addr = "127.0.0.1:19500"

[vantage]
id = "internet"
kind = "internet"
"#,
        )
        .expect("config");
        let service = Service::new(&config, Arc::new(MemoryStore::new()));
        let count = sync_external_addresses_once(&service, &client, now)
            .await
            .expect("sync");
        assert_eq!(count, 1);
        let request = rx.await.expect("captured");
        assert!(
            request.starts_with(
                "GET /api/v1/gateway/lighthouse/external-addresses?lighthouse_id=internet "
            ),
            "{request}"
        );
        let summary = service.external_scan_summary(now);
        assert_eq!(summary.registry.len(), 1);
        assert_eq!(summary.registry[0].ip, "203.0.113.10");
        assert_eq!(summary.registry[0].tenant_id, "tenant-a");
        assert_eq!(
            summary.registry[0].expires_at,
            now + ChronoDuration::seconds(120)
        );
        assert_eq!(summary.config.sync_interval_seconds, 60);
    }
}
