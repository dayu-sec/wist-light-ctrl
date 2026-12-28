//! `wist-light-ctrl` 进程入口。
//!
//! 配置了 `[identity]` 时以严格 mTLS 服务（只接受按租户 CA 验链的 agent 证书）；
//! 配置了 `[center]` 时启动后台拉取任务：先向中心注册灯塔节点，再周期拉取发给自己的测试许可。

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use axum::extract::ConnectInfo;
use hyper_util::rt::TokioIo;
use tokio_rustls::TlsAcceptor;
use wist_light_ctrl::api::{AppState, health_router, router};
use wist_light_ctrl::center_pull::run_loop;
use wist_light_ctrl::config::Config;
use wist_light_ctrl::model::VantageKind;
use wist_light_ctrl::service::Service;
use wist_light_ctrl::store::{MemoryStore, TaskStore};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();

    let config_path = std::env::args().nth(1);
    let config = Config::load(config_path.as_deref().map(Path::new))?;
    let listen_addr = config.server.listen_addr.clone();

    let store = build_store(&config).await?;
    log::info!("task store: {}", store.kind());
    if matches!(config.vantage.kind, VantageKind::Internet) && config.vantage.network.is_some() {
        log::warn!(
            "[vantage].network is ignored for kind=internet (internet lighthouse has no private vantage network)"
        );
    }
    let service = Arc::new(Service::new(&config, store));
    // 外部地址后台周期扫描（只扫授权窗口内的注册地址；无地址时为空转）。
    let scan_service = service.clone();
    let scan_interval = Duration::from_secs(config.external_scan.interval_seconds.max(1));
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(scan_interval);
        ticker.tick().await;
        loop {
            ticker.tick().await;
            let scanned = scan_service.run_external_scan_tick().await;
            if scanned > 0 {
                log::info!("event=ExternalScanTick scanned={scanned}");
            }
        }
    });
    let state = AppState::new(
        service.clone(),
        config.vantage.id.clone(),
        config.vantage.kind,
        env!("CARGO_PKG_VERSION"),
        config.server.admin_token.clone(),
    );

    if let Some(center) = config.center.as_ref() {
        let public_endpoint = center
            .public_endpoint
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| config.server.public_base_url.trim().to_string());
        let ca_pem = match center.public_ca_path.as_ref() {
            Some(path) => match std::fs::read_to_string(path) {
                Ok(pem) => Some(pem),
                Err(err) => {
                    log::warn!("read lighthouse public CA {} failed: {err}", path.display());
                    None
                }
            },
            None => None,
        };
        let interval = Duration::from_secs(center.poll_interval_seconds);
        let external_sync_interval =
            Duration::from_secs(config.external_scan.sync_interval_seconds.max(1));
        let register_on_start = center.register_on_start;
        log::info!(
            "center pull enabled: endpoint={} lighthouse_id={} vantage_id={} kind={} network={} interval={}s register_on_start={}",
            center.endpoint.trim(),
            config.vantage.lighthouse_id(),
            config.vantage.id,
            config.vantage.kind.as_str(),
            config.vantage.network().unwrap_or("-"),
            center.poll_interval_seconds,
            register_on_start
        );
        tokio::spawn(run_loop(
            service,
            center.clone(),
            config.vantage.lighthouse_id().trim().to_string(),
            config.vantage.id.clone(),
            config.vantage.kind,
            config.vantage.network().map(str::to_string),
            interval,
            external_sync_interval,
            public_endpoint,
            ca_pem,
            register_on_start,
        ));
    } else {
        log::warn!("[center] not configured: lighthouse will not pull test permits");
    }

    let listener = tokio::net::TcpListener::bind(&listen_addr)
        .await
        .with_context(|| format!("bind {listen_addr}"))?;
    if let Some(health_addr) = config.server.health_listen_addr.clone() {
        let health_listener = tokio::net::TcpListener::bind(&health_addr)
            .await
            .with_context(|| format!("bind health listener {health_addr}"))?;
        let health_app = health_router(state.clone());
        log::info!("health endpoints on {health_addr}");
        tokio::spawn(async move {
            if let Err(err) = axum::serve(health_listener, health_app).await {
                log::error!("health listener exited: {err}");
            }
        });
    }
    let app = router(state);
    log::info!(
        "wist-light-ctrl starting: listen={listen_addr} vantage={} kind={} version={} mtls={}",
        config.vantage.id,
        config.vantage.kind.as_str(),
        env!("CARGO_PKG_VERSION"),
        config.identity.is_some(),
    );

    match &config.identity {
        Some(identity) => {
            let tls_config = wist_light_ctrl::tls::build_server_config(identity)
                .context("build mTLS server config")?;
            serve_tls(listener, app, tls_config, &listen_addr).await
        }
        None => {
            log::warn!(
                "identity not configured: serving plain HTTP; all API calls will be rejected \
                 because no verified client identity is present"
            );
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async {
                let _ = tokio::signal::ctrl_c().await;
            })
            .await
            .context("server exited")
        }
    }
}

async fn build_store(config: &Config) -> anyhow::Result<Arc<dyn TaskStore>> {
    match config.storage.database_url.as_deref() {
        Some(url) if !url.trim().is_empty() => build_pg_store(url.trim()).await,
        _ => {
            log::warn!(
                "no [storage] database_url: in-memory task store (tasks are lost on restart)"
            );
            Ok(Arc::new(MemoryStore::new()))
        }
    }
}

#[cfg(feature = "pg")]
async fn build_pg_store(url: &str) -> anyhow::Result<Arc<dyn TaskStore>> {
    let store = wist_light_ctrl::store::PgStore::connect(url, 10).await?;
    store.migrate().await?;
    Ok(Arc::new(store))
}

#[cfg(not(feature = "pg"))]
async fn build_pg_store(_url: &str) -> anyhow::Result<Arc<dyn TaskStore>> {
    anyhow::bail!("this build has no `pg` feature: rebuild with --features pg or drop database_url")
}

async fn serve_tls(
    listener: tokio::net::TcpListener,
    app: axum::Router,
    tls_config: rustls::ServerConfig,
    listen_addr: &str,
) -> anyhow::Result<()> {
    let acceptor = TlsAcceptor::from(Arc::new(tls_config));
    log::info!("serving mTLS on {listen_addr}");
    let mut shutdown = std::pin::pin!(tokio::signal::ctrl_c());
    loop {
        tokio::select! {
            _ = &mut shutdown => {
                log::info!("shutting down");
                return Ok(());
            }
            accepted = listener.accept() => {
                let (stream, peer_addr) = match accepted {
                    Ok(pair) => pair,
                    Err(err) => {
                        log::warn!("accept failed: {err}");
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                        continue;
                    }
                };
                let acceptor = acceptor.clone();
                let app = app.clone();
                tokio::spawn(async move {
                    let tls_stream = match acceptor.accept(stream).await {
                        Ok(stream) => stream,
                        Err(err) => {
                            log::warn!("mTLS handshake failed from {peer_addr}: {err}");
                            return;
                        }
                    };
                    let agent = match wist_light_ctrl::tls::peer_identity(tls_stream.get_ref().1) {
                        Ok(agent) => agent,
                        Err(err) => {
                            log::warn!(
                                "verified client certificate from {peer_addr} has no usable agent identity: {err}"
                            );
                            return;
                        }
                    };
                    let io = TokioIo::new(tls_stream);
                    let service = hyper::service::service_fn(
                        move |mut request: hyper::Request<hyper::body::Incoming>| {
                            let app = app.clone();
                            let agent = agent.clone();
                            async move {
                                request.extensions_mut().insert(ConnectInfo(peer_addr));
                                request.extensions_mut().insert(agent);
                                tower::ServiceExt::oneshot(app, request).await
                            }
                        },
                    );
                    if let Err(err) = hyper::server::conn::http1::Builder::new()
                        .serve_connection(io, service)
                        .await
                    {
                        log::warn!("http connection error from {peer_addr}: {err}");
                    }
                });
            }
        }
    }
}
